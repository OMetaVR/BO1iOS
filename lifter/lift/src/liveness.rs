//! Backward liveness of the eight GPRs (for `ecx`) and the sixteen vector registers (xmm0-7, mm0-7).

use crate::emit::vr_bit;
use ir::*;
use std::collections::HashMap;

pub fn gpr_mask(p: &Place) -> u8 {
    match p {
        Place::Gpr(g) => 1 << (*g as u8),
        _ => 0,
    }
}

fn opnd_vr(o: &Opnd) -> u16 {
    match o {
        Opnd::P(p) => vr_bit(p),
        Opnd::Imm(_) => 0,
    }
}

/// Apply backward transfer for one non-Call IR instruction to `(lo, hi)` liveness masks.
///
/// Tracking low-lane (`lo`) and upper-lane (`hi`) liveness separately is 100% sound for both packed
/// and scalar SSE:
/// - Scalar ops (`cvtsi2ss`/`cvtss2sd`/`sqrtss`/`movss_rr`) overwrite `lo` and preserve `hi`.
/// - Lane-wise ops (`Mov`, `and`/`or`/`xor`/`andn`, packed arithmetic) only demand `hi` of their
///   inputs when `hi` of their destination is actually live afterward (MSVC routinely uses `movaps`
///   and `andps`/`orps`/`xorps` on scalar floats for copy/fabs/negate/floor!).
fn step_vr_backward(op: &Op, lo: &mut u16, hi: &mut u16) {
    let mut defs = 0u16;
    op.visit_defs(&mut |p| defs |= vr_bit(&p));
    match op {
        Op::Mov { d, a, .. } => {
            let db = vr_bit(d);
            if db != 0 {
                let d_lo = (*lo & db) != 0;
                let d_hi = (*hi & db) != 0;
                *lo &= !db;
                *hi &= !db;
                let ua = opnd_vr(a);
                if d_lo {
                    *lo |= ua;
                }
                if d_hi {
                    *hi |= ua;
                }
            }
        }
        Op::V { f, d, a, b, .. } => {
            let name = f.0;
            let db = vr_bit(d);
            // Self-cancelling idioms produce a value independent of `a`/`b` across all 128 bits.
            if a == b
                && matches!(
                    name,
                    "xor" | "pcmpeqb" | "pcmpeqw" | "pcmpeqd" | "psubb" | "psubw" | "psubd" | "psubq"
                )
            {
                *lo &= !db;
                *hi &= !db;
                return;
            }
            // Lane-wise binary ops: `lo` of `d` depends only on `lo` of `a,b`; `hi` only on `hi`.
            if matches!(
                name,
                "and"
                    | "andn"
                    | "or"
                    | "xor"
                    | "addps"
                    | "subps"
                    | "mulps"
                    | "divps"
                    | "minps"
                    | "maxps"
                    | "cmpps_i"
                    | "addpd"
                    | "subpd"
                    | "mulpd"
                    | "divpd"
                    | "minpd"
                    | "maxpd"
                    | "cmppd_i"
                    | "paddb"
                    | "paddw"
                    | "paddd"
                    | "paddq"
                    | "psubb"
                    | "psubw"
                    | "psubd"
                    | "psubq"
                    | "pcmpeqb"
                    | "pcmpeqw"
                    | "pcmpeqd"
                    | "pcmpgtb"
                    | "pcmpgtw"
                    | "pcmpgtd"
            ) {
                let d_lo = (*lo & db) != 0;
                let d_hi = (*hi & db) != 0;
                *lo &= !db;
                *hi &= !db;
                let u = opnd_vr(a) | opnd_vr(b);
                if d_lo {
                    *lo |= u;
                }
                if d_hi {
                    *hi |= u;
                }
                return;
            }
            // Lane-wise unary ops whose helper ignores `a`.
            if matches!(name, "sqrtps" | "sqrtpd" | "rcpps" | "rsqrtps" | "cvtdq2ps" | "cvttps2dq" | "cvtps2dq") {
                let d_lo = (*lo & db) != 0;
                let d_hi = (*hi & db) != 0;
                *lo &= !db;
                *hi &= !db;
                let ub = opnd_vr(b);
                if d_lo {
                    *lo |= ub;
                }
                if d_hi {
                    *hi |= ub;
                }
                return;
            }
            // Full-register unary ops whose helper ignores `a` (may move across lanes).
            if matches!(
                name,
                "movq_rr"
                    | "cvtdq2pd"
                    | "cvtpd2ps"
                    | "cvtps2pd"
                    | "cvtpd2dq"
                    | "cvttpd2dq"
                    | "cvtps2pi"
                    | "cvttps2pi"
                    | "pshufd_i"
                    | "pshuflw_i"
                    | "pshufhw_i"
                    | "pshufw_i"
                    | "vfrom32"
            ) {
                let ub = opnd_vr(b);
                *lo = (*lo & !db) | ub;
                *hi = (*hi & !db) | ub;
                return;
            }
            // Scalar unary/move ops: overwrite low lane of `d` from low lane of `b`, preserve upper lanes of `d`.
            if matches!(
                name,
                "cvtsi2ss"
                    | "cvtsi2sd"
                    | "cvtss2sd"
                    | "cvtsd2ss"
                    | "sqrtss"
                    | "sqrtsd"
                    | "rcpss"
                    | "rsqrtss"
                    | "movss_rr"
                    | "movsd_rr"
            ) {
                let d_lo = (*lo & db) != 0;
                *lo &= !db;
                if d_lo {
                    *lo |= opnd_vr(b);
                }
                return;
            }
            // Scalar binary ops: read low lanes of `a` and `b`, write low lane of `d`, preserve upper lanes of `d`.
            if matches!(
                name,
                "addss"
                    | "subss"
                    | "mulss"
                    | "divss"
                    | "minss"
                    | "maxss"
                    | "cmpss_i"
                    | "addsd"
                    | "subsd"
                    | "mulsd"
                    | "divsd"
                    | "minsd"
                    | "maxsd"
                    | "cmpsd_i"
            ) {
                let d_lo = (*lo & db) != 0;
                *lo &= !db;
                if d_lo {
                    *lo |= opnd_vr(a) | opnd_vr(b);
                }
                return;
            }
            // Scalar-to-int / scalar compare ops: read only low lane(s), write GPR/tmp.
            if matches!(
                name,
                "comiss" | "comisd" | "cvttss2si" | "cvtss2si" | "cvttsd2si" | "cvtsd2si" | "vto32" | "vto64"
            ) {
                *lo |= opnd_vr(a) | opnd_vr(b);
                return;
            }
            // All other vector ops (cross-lane shuffles, packs, unpacks, etc.): full 128-bit def & use.
            let mut uses = 0u16;
            op.visit_uses(&mut |p| uses |= vr_bit(&p));
            *lo = (*lo & !defs) | uses;
            *hi = (*hi & !defs) | uses;
        }
        Op::VLd { w, zx, .. } => {
            if *zx || *w == 16 {
                *lo &= !defs;
                *hi &= !defs;
            } else {
                // Partial load preserving upper lanes (`movlps`/`movlpd`): kills lo, preserves hi.
                *lo &= !defs;
            }
        }
        Op::VSt { w, a, .. } => {
            let ua = opnd_vr(a);
            if *w < 16 {
                *lo |= ua;
            } else {
                *lo |= ua;
                *hi |= ua;
            }
        }
        _ => {
            let mut uses = 0u16;
            op.visit_uses(&mut |p| uses |= vr_bit(&p));
            *lo = (*lo & !defs) | uses;
            *hi = (*hi & !defs) | uses;
        }
    }
}

pub struct VrLiveness {
    /// Vector registers live immediately after each `Op::Call` at `(blk, idx)`.
    pub live_after_calls: HashMap<(u32, u32), u16>,
    /// Vector registers live on entry to block 0 (low lane, upper lanes).
    pub entry_live_lo: u16,
    pub entry_live_hi: u16,
    /// `(callee_addr, lo_mask, hi_mask)` where lanes are live after a direct call and may be written by `callee_addr`.
    pub direct_demand: Vec<(u32, u16, u16)>,
    /// Union of vector registers live after any indirect call in this function.
    pub indirect_demand: u16,
}

/// Backward liveness of the 16 vector registers (`xmm0-7` = bits 0..7, `mm0-7` = bits 8..15).
/// `callee_vr(target)` returns `(vr_in_lo, vr_in_hi, vr_written)` for direct/HLE calls (`None` for indirect calls).
pub fn vr_liveness(
    func: &Func,
    me_vr_out_lo: u16,
    me_vr_out_hi: u16,
    callee_vr: &dyn Fn(&CallTarget) -> Option<(u16, u16, u16)>,
) -> VrLiveness {
    let nb = func.blocks.len();
    let mut live_in_lo = vec![0u16; nb];
    let mut live_in_hi = vec![0u16; nb];
    let succs: Vec<Vec<u32>> = func.blocks.iter().map(|b| b.term.succs()).collect();
    let term_live = |t: &Term| -> (u16, u16) {
        match t {
            Term::Ret { .. } => (me_vr_out_lo, me_vr_out_hi),
            Term::TailCall(ct) => match callee_vr(ct) {
                Some((cin_lo, cin_hi, cwr)) => (cin_lo | (me_vr_out_lo & !cwr), cin_hi | (me_vr_out_hi & !cwr)),
                None => (me_vr_out_lo, me_vr_out_hi),
            },
            _ => (0, 0),
        }
    };
    let mut changed = true;
    while changed {
        changed = false;
        for b in (0..nb).rev() {
            let (mut lo, mut hi) = term_live(&func.blocks[b].term);
            for &s in &succs[b] {
                lo |= live_in_lo[s as usize];
                hi |= live_in_hi[s as usize];
            }
            for ins in func.blocks[b].insts.iter().rev() {
                if let Op::Call { target, .. } = &ins.op {
                    if let Some((cin_lo, cin_hi, cwr)) = callee_vr(target) {
                        lo = (lo & !cwr) | cin_lo;
                        hi = (hi & !cwr) | cin_hi;
                    }
                } else {
                    step_vr_backward(&ins.op, &mut lo, &mut hi);
                }
            }
            if lo != live_in_lo[b] || hi != live_in_hi[b] {
                live_in_lo[b] = lo;
                live_in_hi[b] = hi;
                changed = true;
            }
        }
    }
    let mut live_after_calls = HashMap::new();
    let mut direct_demand = Vec::new();
    let mut indirect_demand = 0u16;
    for b in 0..nb {
        let (mut lo, mut hi) = term_live(&func.blocks[b].term);
        for &s in &succs[b] {
            lo |= live_in_lo[s as usize];
            hi |= live_in_hi[s as usize];
        }
        for (ii, ins) in func.blocks[b].insts.iter().enumerate().rev() {
            if let Op::Call { target, .. } = &ins.op {
                let live = lo | hi;
                if live != 0 {
                    live_after_calls.insert((b as u32, ii as u32), live);
                }
                match target {
                    CallTarget::Direct(a) => {
                        if let Some((cin_lo, cin_hi, cwr)) = callee_vr(target) {
                            let dlo = lo & cwr;
                            let dhi = hi & cwr;
                            if (dlo | dhi) != 0 {
                                direct_demand.push((*a, dlo, dhi));
                            }
                            lo = (lo & !cwr) | cin_lo;
                            hi = (hi & !cwr) | cin_hi;
                        }
                    }
                    CallTarget::Hle(_) => {}
                    CallTarget::Indirect(_) => {
                        indirect_demand |= live;
                    }
                }
            } else {
                step_vr_backward(&ins.op, &mut lo, &mut hi);
            }
        }
    }
    VrLiveness {
        live_after_calls,
        entry_live_lo: if nb > 0 { live_in_lo[0] } else { 0 },
        entry_live_hi: if nb > 0 { live_in_hi[0] } else { 0 },
        direct_demand,
        indirect_demand,
    }
}

/// Returns, for every `Op::Call` (blk, idx), the set of GPRs live immediately after the call, treating `ecx` as
/// preserved by the call (so a read of `ecx` after the call keeps it live before the call).
pub fn live_after_calls(func: &Func, ecx_use: &dyn Fn(&CallTarget) -> bool) -> (Vec<((u32, u32), u8)>, u8) {
    let nb = func.blocks.len();
    let mut live_in = vec![0u8; nb];
    let mut changed = true;
    let succs: Vec<Vec<u32>> = func.blocks.iter().map(|b| b.term.succs()).collect();
    let term_uses = |t: &Term| -> u8 {
        let mut m = 0u8;
        t.visit_uses(&mut |p| m |= gpr_mask(&p));
        match t {
            Term::Ret { .. } => m & !(1 << Gpr::Ecx as u8),
            _ => m,
        }
    };
    while changed {
        changed = false;
        for b in (0..nb).rev() {
            let mut live = 0u8;
            for &s in &succs[b] {
                live |= live_in[s as usize];
            }
            live |= term_uses(&func.blocks[b].term);
            for ins in func.blocks[b].insts.iter().rev() {
                let mut defs = 0u8;
                let mut uses = 0u8;
                ins.op.visit_defs(&mut |p| defs |= gpr_mask(&p));
                ins.op.visit_uses(&mut |p| uses |= gpr_mask(&p));
                if let Op::Call { target, .. } = &ins.op {
                    defs &= !(1 << Gpr::Ecx as u8);
                    if !ecx_use(target) {
                        uses &= !(1 << Gpr::Ecx as u8);
                    }
                }
                live = (live & !defs) | uses;
            }
            if live != live_in[b] {
                live_in[b] = live;
                changed = true;
            }
        }
    }
    let mut out = Vec::new();
    for b in 0..nb {
        let mut live = 0u8;
        for &s in &succs[b] {
            live |= live_in[s as usize];
        }
        live |= term_uses(&func.blocks[b].term);
        for (ii, ins) in func.blocks[b].insts.iter().enumerate().rev() {
            if matches!(ins.op, Op::Call { .. }) {
                out.push(((b as u32, ii as u32), live));
            }
            let mut defs = 0u8;
            let mut uses = 0u8;
            ins.op.visit_defs(&mut |p| defs |= gpr_mask(&p));
            ins.op.visit_uses(&mut |p| uses |= gpr_mask(&p));
            if let Op::Call { target, .. } = &ins.op {
                defs &= !(1 << Gpr::Ecx as u8);
                if !ecx_use(target) {
                    uses &= !(1 << Gpr::Ecx as u8);
                }
            }
            live = (live & !defs) | uses;
        }
    }
    (out, live_in[0])
}
