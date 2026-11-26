# BO1iOS Plan (Solo Zombies First)

Goal: run Call of Duty: Black Ops (`BlackOps.exe`, Solo Zombies across all 11 maps, with Campaign available in the same binary) natively on iPhone 13 (A15, 4 GB RAM, SideStore + LiveContainer, Backbone One + touch) via static x86-to-C recompilation and the Direct3D 9 to Metal runtime.

Work is ordered by dependency and technical risk.

## Phase 0: Scaffold, Lifter Bring-Up, and Static Audit
- **Scope:**
  - Seed repo structure from `DiOShonored` (lifter, Win32 HLE runtime, Metal/ASTC/MetalFX D3D9 backend, iOS shell, CI workflow) with zero game bytes.
  - Configure `lifter/config/bo1.toml` for `BlackOps.exe` (`0x400000`) and `binkw32.dll` (`0x18000000`).
  - Run `lifter` on `BlackOps.exe` + `binkw32.dll` and inspect function discovery (notably handling the absence of `.reloc` in `BlackOps.exe`), static CRT overrides (`memcpy`/`memmove`, `_ftol2`, `_CI*`), EH/SEH continuation coverage, unsupported instruction sites, and missing HLE imports (`d3dx9_43.dll`, `WS2_32.dll`/`WSOCK32.dll`, `DSOUND.dll`/`XAudio2`, `steam_api.dll`).
  - Verify Linux runtime unit tests (`ctest`) and GitHub Actions CI (Linux + macOS iOS shell IPA) pass cleanly.
- **Exit criteria:**
  - Lifter produces clean C shards for `BlackOps.exe` + `binkw32.dll` that compile for both `x86_64-linux` and `arm64-apple-ios15.0`.
  - Full gap report of missing HLE imports and lifter overrides documented.
  - Public GitHub repo CI green for Linux runtime/recompiler and macOS `BO1iOS-shell.ipa`.

## Phase 1: Linux Boot to Main Menu (DXVK-Native)
- **Scope:**
  - Implement/verify BO1-specific HLE gaps discovered in Phase 0:
    - `d3dx9_43.dll` (6 imports: check which are actually hit at runtime vs shader metadata helpers).
    - Audio path: verify whether BO1 uses `DirectSound` (`DSOUND.dll` @6/@11) or `XAudio2` via `CoCreateInstance`, and wire cleanly to SDL3 audio.
    - `steam_api.dll` + offline Demonware/Winsock handling so the game enters offline mode cleanly without stalling on network timeouts and recognizes installed Zombies DLC fastfiles.
    - Any static CRT `memcpy`/`memmove`/`_ftol2`/`_CI*` overrides and SEH/EH continuations hit during startup.
  - Boot recompiled `BlackOps.exe` on Linux under DXVK-native through intro movies to the main menu and Zombies menu.
- **Exit criteria:**
  - Recompiled Linux build boots cleanly to the main menu and navigates to Zombies without faults or unresolved calls.

## Phase 2: Playable Solo Zombies on Linux
- **Scope:**
  - Load into Kino der Toten (`zombie_theater`) and verify gameplay loop: rendering, shaders, weapon viewmodels, HUD, audio, controller input (XInput), pausing, restarting, and saving config/profile.
  - Test additional Zombies maps (Five, Ascension, Call of the Dead, Shangri-La, Moon, WaW maps, Dead Ops Arcade) to catch any map-specific shader, asset, or DLC-check edge cases.
- **Exit criteria:**
  - Kino der Toten and DLC Zombies maps load, render accurately, play audio, and accept gamepad input cleanly on Linux.

## Phase 3: iPhone Bring-Up (Metal Backend)
- **Scope:**
  - Cross-compile `BO1iOS.ipa` (using local xtool SDK or macOS CI shell) and deploy via Tailscale server to iPhone 13 (LiveContainer).
  - Verify D3D9-to-Metal rendering correctness on BO1's IW/T5 shaders (MojoShader translation, depth/shadow passes, post-processing, ASTC texture transcoding, HUD/font rendering, resolution sync with `config.cfg`).
  - Verify Backbone One controller + touch controls and shader preparation screen.
- **Exit criteria:**
  - Kino der Toten boots and is playable on iPhone 13 with accurate visuals, working audio, and responsive Backbone One controls.

## Phase 4: Performance, Memory, and Polish
- **Scope:**
  - Profile frame times (CPU + Metal GPU), memory footprint (staying safely under iOS jetsam limits on 4 GB RAM), shader compile hitches, and thermal behavior.
  - Tune internal resolution / MetalFX upscaling and target smooth 60 fps (with thermal pacing fallback if needed).
  - Verify all 11 Zombies maps and clean up release packaging / documentation.
- **Exit criteria:**
  - Smooth, crash-free Solo Zombies across maps on iPhone 13 within memory budget, with clean reproducible BYO-copy build instructions.
