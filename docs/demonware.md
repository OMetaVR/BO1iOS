# Demonware emulation

Black Ops on PC gates the Zombies menu (even solo play) behind a Demonware (DW) sign-in: choosing Zombies sets the dvar
`onlinegame` 1, and the disconnect handler (0x468df0) raises `EXE_DEMONWARE_DISCONNECT` while DW is not connected. The runtime
therefore serves Demonware in-process. The game's own libbd client code runs unchanged; nothing reaches the host network.

Protocol reference: the community emulators for this title, in particular BGamerT5's `bgT5lms.dll` (a .NET Demonware server,
decompiled for reference only; no code or data of it is shipped).

## Pieces

| Layer | File | Role |
|---|---|---|
| Steam | `runtime/hle/steam_api.cpp` | One local account (`dw::kLocalSteamId`). `RequestEncryptedAppTicket(data)` returns a call handle; `SteamAPI_RunCallbacks` delivers `EncryptedAppTicketResponse_t` (OK) to the registered `CCallResult` (vtable slot 0 = `Run(pv, bIOFailure, hCall)`, MSVC reverse overload order); `GetEncryptedAppTicket` returns the included data unencrypted. |
| Winsock | `runtime/hle/net.cpp` | Virtual sockets. `*.demonware.net` resolves to `dw::kVirtualIp` (10.74.87.1); TCP connections there become `dw::Session`s; other names do not resolve, other connections are refused, UDP is accepted and dropped. |
| Server | `runtime/hle/dw_server.cpp` | Framing, sign-in, LSG services. |
| Crypto | `runtime/hle/dw_crypto.cpp` | Tiger-192 (original 0x01 padding, as libtomcrypt) and 3DES-EDE-CBC. Tested in `runtime/tests/test_dw.cpp`. |

## Wire format

Every message is `u32 length` + payload (length 0 = keep-alive, echoed). The lobby connection starts with an 8-byte hello
`c8000000 ffff0000`. Payload byte 0 is the encryption flag:

- `0`: `u8 type`, then the body.
- `1`: `u32 seed`, then 3DES-CBC data (key: the connection's session key; IV: first 8 bytes of Tiger-192 over the little-endian
  seed). Decrypted: `u32` (checksum, not verified), `u8 type`, body (zero padded to 8 bytes). Replies use the same layout with
  `0xDEADBEEF` as the leading u32.

Bodies are bit buffers (sign-in, lobby connect; least significant bit first, optional 5-bit type tags) or byte buffers (services;
1-byte type tags: bool 1, u8 3, i32 7, u32 8, i64 9, u64 10, float 13, string 16, blob 19).

## Sign-in (`cod7-steam-auth.live.demonware.net:3074`)

1. The game builds an 88-byte blob (24-byte random key, 64-byte name) and asks Steam to include it in an encrypted app ticket.
2. Type 28 (plain): flag bit, then tagged `u32 random`, `u32 title`, `u32 n`, and the `n`-byte ticket.
3. Reply type 29 (plain, untagged bits): `false`, `u32 700` (no error), `u32 seed`, the 128-byte game ticket 3DES-encrypted with
   the blob's key (magic `DE AD BD EF`, license, title, Steam ID, name, the 24-byte session key), then the 128-byte LSG ticket
   (session key, Steam ID, user id, name).

## Lobby (`cod7-pc-live.lsg.mmp3.demonware.net:3074`)

Type 7 (plain): flag bit, tagged `u32 title`, `u32`, then the LSG ticket, whose first 24 bytes become the connection's key. After
that every request is encrypted; the message type is the service and the body starts with a tagged `u8` task id. Task replies are
message type 1: `u64` transaction id, `u32` error, then on success `u8` task, `u32` results, `u32` total, results.

| Service | Task | Handling |
|---|---|---|
| 12 title utilities | 6 getServerTime | current Unix time |
| 10 storage | 7 getPublisherFile | `<save>/demonware/publisher/<name>` or error 1000 |
| 10 storage | 3 getUserFile | `<save>/demonware/user/<owner id>/<name>` or error 1000 (the game then creates the file) |
| 10 storage | 1 uploadFile | written atomically to the user folder |
| 18 bandwidth test | sub 0 | message type 5 with test parameters; sub 1 (results) needs no answer |
| 23 counters | 2 getCounterTotals | every counter at the maximum |
| others | | logged, error 2 (e.g. messaging 6/14 during map load; the game continues) |

## Files the user provides

`getPublisherFile` asks for `online_tu14_sp_english.wad` (motd, `playlists_sp.info`, `restrict_access_wad_sp.csv`). Like the game
files it is not part of this project: copy it into `<save>/demonware/publisher/`. Without it the menus still come up, but the
Zombies menu stays on "Connecting...".
