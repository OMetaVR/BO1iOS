#!/bin/bash
# Cross-builds the Black Ops iOS app on Linux (clang + ld64.lld + the iPhoneOS SDK that xtool extracts) and packs an UNSIGNED
# .ipa into ${BUILD_ROOT:-<repo>/build}/BO1iOS.ipa. SideStore / LiveContainer sign it on install. There is no Frameworks/ folder.
#
#   ios/game/scripts/build_ipa.sh [--with-generated] [--debug] [--skip-deps] [--with-d3d9test]
#
# Environment overrides:
#   BUILD_ROOT         NVMe build/stage/output directory (default: <repo>/build)
#   DISH_GENERATED_DIR Lifter output directory (default: <repo>/generated)
#   DISH_DEV_FILE_SERVER  Optional host:port of tools/dev/game_files_server.py
#   SDL3_ROOT          Prebuilt static SDL3 for iOS (default: <repo>/third_party/sdl3-ios-static-install)
#   JOBS               Parallel ninja jobs (default: 4)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
. "$root/tools/spikes/ios_cross/env.sh"
gen=OFF; type=Release; deps=1; d3d9test=OFF
for a in "$@"; do
  case "$a" in
    --with-generated) gen=ON;;
    --debug) type=RelWithDebInfo;;
    --skip-deps) deps=0;;
    --with-d3d9test) d3d9test=ON;;
  esac
done

sdl="${SDL3_ROOT:-$root/third_party/sdl3-ios-static-install}"
if [ $deps = 1 ] && [ ! -f "$sdl/lib/libSDL3.a" ]; then "$root/tools/spikes/ios_cross/build_sdl3_ios_static.sh"; fi
"$root/tools/spikes/ios_cross/build_rt_shim.sh" >/dev/null

broot="${BUILD_ROOT:-$root/build}"
b="$broot/ios-game"
extra_cmake=()
if [ -n "${DISH_GENERATED_DIR:-}" ]; then extra_cmake+=("-DDISH_GENERATED_DIR=$DISH_GENERATED_DIR"); fi
if [ -n "${DISH_DEV_FILE_SERVER:-}" ]; then extra_cmake+=("-DDISH_DEV_FILE_SERVER=$DISH_DEV_FILE_SERVER"); fi
cmake -S "$root/ios/game" -B "$b" -G Ninja -DCMAKE_TOOLCHAIN_FILE="$root/tools/spikes/ios_cross/ios-arm64.cmake" \
  -DCMAKE_BUILD_TYPE=$type -DSDL3_DIR="$sdl/lib/cmake/SDL3" -DDISH_USE_GENERATED=$gen \
  -DDISH_BUILD_D3D9TEST=$d3d9test "${extra_cmake[@]}"
nice -n 10 cmake --build "$b" -- -j "${JOBS:-4}"

stage="$broot/ios-game-stage"; rm -rf "$stage"; mkdir -p "$stage/Payload"
cp -R "$b/BlackOps.app" "$stage/Payload/BlackOps.app"
ipa="$broot/BO1iOS.ipa"; rm -f "$ipa"
(cd "$stage" && zip -qry "$ipa" Payload)
echo "built $ipa ($(du -h "$ipa" | cut -f1))"
app="$stage/Payload/BlackOps.app"
llvm-otool -l "$app/BlackOps" | grep -A4 LC_BUILD_VERSION | grep -E "platform|minos|sdk" | tr '\n' ' '; echo
echo "app bundle contents:"; (cd "$app" && find . -type f | sort)
if llvm-otool -L "$app/BlackOps" | tail -n +2 | grep -vE "/usr/lib/|/System/Library/"; then echo "ERROR: non-system dylib dependency"; exit 1; fi
echo "links only system libraries (SDL3 static, no Frameworks/)"

if [ -d "$b/D3D9Test.app" ]; then
  tstage="$broot/ios-d3d9test-stage"; rm -rf "$tstage"; mkdir -p "$tstage/Payload"
  cp -R "$b/D3D9Test.app" "$tstage/Payload/D3D9Test.app"
  tipa="$broot/d3d9test.ipa"; rm -f "$tipa"
  (cd "$tstage" && zip -qry "$tipa" Payload)
  if llvm-otool -L "$tstage/Payload/D3D9Test.app/D3D9Test" | tail -n +2 | grep -vE "/usr/lib/|/System/Library/"; then echo "ERROR: d3d9test links a non-system dylib"; exit 1; fi
  echo "built $tipa ($(du -h "$tipa" | cut -f1))"
fi
