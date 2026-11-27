#!/bin/sh
# Fast dev loop: compile a generated tree at -O1 (parallel), link it with the runtime objects of RT_DIR, run the Linux host.
# usage: devrun.sh [gendir] [seconds] [-gdb] [-- extra game args...]
set -e
R=$(cd "$(dirname "$0")/../.." && pwd)
G=${1:-${OUT_DIR:-$HOME/.cache/bo1ipa-build/generated}}
SECS=${2:-60}
MODE=${3:-}
RT=${RT_DIR:-$HOME/.cache/bo1ipa-build/rt}
GD=${GAME_DIR:-$(for d in \
  "$HOME/Games/Call of Duty - Black Ops" \
  "$HOME/.var/app/com.valvesoftware.Steam/.local/share/Steam/steamapps/common/Call of Duty Black Ops" \
  "$HOME/.local/share/Steam/steamapps/common/Call of Duty Black Ops"; do
  [ -d "$d" ] && echo "$d" && break
done)}
O=${DEVRUN_OBJ:-$HOME/.cache/bo1ipa-build/dev-obj}
BIN=${DEVRUN_BIN:-$HOME/.cache/bo1ipa-build/bo1_dev}
SAVE=${DEVRUN_SAVE:-$HOME/.cache/bo1ipa-build/save}
DXVK=${DISH_DXVK_LIB:-/mnt/sda2/PROJECTS/reversing/dishonoredipa/third_party/dxvk/install-linux/lib/libdxvk_d3d9.so.0}
mkdir -p "$O" "$SAVE"
cd "$G"
FL="-std=c11 -ffreestanding -O1 -fno-strict-aliasing -fwrapv -fno-math-errno -ffp-contract=off -fvisibility=hidden -march=x86-64-v2"
ls */shard_*.c dispatch.c program.c trace.c lx_hooks.c 2>/dev/null | nice -n 10 xargs -P 4 -I{} sh -c "o=$O/\$(echo {} | tr / _).o; if [ ! -f \$o ] || [ {} -nt \$o ]; then clang $FL -I. -I$R/include -c {} -o \$o; fi"
cd "$RT"
CMD=$(ninja -t commands dishonored_linux | tail -1 | sed 's/^: && //; s/ && :$//')
CMD=$(echo "$CMD" | tr ' ' '\n' | grep -v "dish_generated.dir" | sed "s|-o host/linux/dishonored_linux||" | tr '\n' ' ')
sh -c "$CMD $O/*.o -o $BIN" 2>&1 | tail -5
cd "$R"
if [ "$MODE" = "-build" ]; then
  echo "built $BIN"
  exit 0
fi
if [ "$MODE" = "-gdb" ]; then
  DISH_DXVK_LIB="$DXVK" timeout 300 gdb -batch -ex "handle SIGSEGV stop nopass" -ex "handle SIGALRM nostop noprint" -ex run -ex "bt 12" --args "$BIN" --game-root "$GD" --save-dir "$SAVE" --log info 2>&1 | grep -E "^#" | sed 's/ at \/mnt.*//' | cut -c1-240
else
  env DISH_DXVK_LIB="$DXVK" $DEVRUN_ENV timeout "$SECS" "$BIN" --game-root "$GD" --save-dir "$SAVE" --log info > /tmp/bo1_run.log 2>&1 || echo "exit $?"
  grep -v "^\[" /tmp/bo1_run.log | head -15 | cut -c1-200
  grep -E "info|warn|error|UNIMPL|FAULT|TRAP|UNRES" /tmp/bo1_run.log | tail -20 | cut -c1-200
fi
grep -o "(+0x[0-9a-f]*)" /tmp/bo1_run.log 2>/dev/null | tr -d '()+' | while read o; do printf "%s " "$o"; addr2line -f -e "$BIN" "$o" | head -1; done | grep "g_" | head -8 || true
