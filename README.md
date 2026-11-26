<div align="center">

<img src="ios/game/icon/AppIcon1024.png" width="128" alt="BO1iOS icon">

# BO1iOS

**Call of Duty: Black Ops (2010) on iPhone (Zombies-first), from your own copy of the PC game.**

[![Build](https://img.shields.io/github/actions/workflow/status/OMetaVR/BO1iOS/build.yml?branch=main&label=build)](https://github.com/OMetaVR/BO1iOS/actions/workflows/build.yml)
![Platform](https://img.shields.io/badge/iOS-15%2B-black)
![Status](https://img.shields.io/badge/status-early%20dev-orange)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

</div>

> [!IMPORTANT]
> **Unofficial fan project.** BO1iOS is not affiliated with, endorsed by, or connected to Treyarch or Activision.
> *Call of Duty: Black Ops* and all related names, art, and code are their property.
> **This repository contains no game code and no game data, and it never will.** To play, you need your own copy of
> Call of Duty: Black Ops for PC; the app runs that copy.

## What this is

BO1iOS statically recompiles the 32-bit x86 Windows executable of Call of Duty: Black Ops (`BlackOps.exe`, which contains
Solo Zombies and Campaign) to native ARM64 for iOS, paired with a Win32 compatibility runtime and a Direct3D 9 to Metal renderer.
The architecture is seeded from [DiOShonored](https://github.com/OMetaVR/DiOShonored).

- **Recompiler** (`lifter/`, Rust): translates `BlackOps.exe` and `binkw32.dll` into freestanding C compiled for ARM64. Runs locally on your own copy.
- **Runtime** (`runtime/`, C++20): Win32 HLE (files, threads, memory, synchronization, DirectSound/SDL3 audio, XInput/gamepad + touch, offline Steam), plus a Direct3D 9 to **Metal** backend with ASTC texture transcoding and MetalFX upscaling.
- **iOS app** (`ios/game/`): unsigned IPA for SideStore / LiveContainer (no `Frameworks/` folder), verifies user-supplied game files by SHA-256, and launches the recompiled game.

### Bring your own copy

| Distributed here | Not distributed, ever |
| --- | --- |
| The recompiler, runtime, Metal D3D9 backend, iOS app shell, tools, docs | `BlackOps.exe`, `binkw32.dll`, `steam_api.dll`, or any code translated from them |
| An app shell IPA that cannot play anything by itself | Game data: `.ff` fastfiles, `.iwd` archives, `.bik` movies, configs, saves |

## Status

Early bring-up. Primary v1 target is **Solo Zombies** (all 11 maps offline, Backbone One controller + touch) on an iPhone 13 (A15, 4 GB RAM, SideStore + LiveContainer). Campaign runs from the same `BlackOps.exe` binary.

See [PLAN.md](PLAN.md) for the phase order and exit criteria.

## Build the playable app

You need your own copy of **Call of Duty: Black Ops (PC)**, a Mac with Xcode, CMake, Ninja, and Rust:

```sh
brew install cmake ninja rustup && rustup-init -y
git clone https://github.com/OMetaVR/BO1iOS && cd BO1iOS
ci/build_ios.sh --game "/path/to/Call of Duty - Black Ops"
# -> build/BO1iOS.ipa (contains code translated from your BlackOps.exe: keep it to yourself)
```

For Linux cross-builds against an extracted Xcode iPhoneOS SDK, see `ios/game/scripts/build_ipa.sh`.

## Credits

- Built on the static recompiler, Win32 runtime, and D3D9-to-Metal renderer from [DiOShonored](https://github.com/OMetaVR/DiOShonored).
- [SDL 3](https://libsdl.org) (zlib)
- [MojoShader](https://github.com/icculus/mojoshader) (zlib)
- [DXVK](https://github.com/doitsujin/dxvk) (zlib)
- [iced-x86](https://github.com/icedland/iced) (MIT)

## License

MIT licensed (see [LICENSE](LICENSE)). Vendored third-party code keeps its own license. This license covers only this repository's code and grants nothing in Call of Duty: Black Ops.
