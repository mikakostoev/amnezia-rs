# Third-party notices

AmneziaRust itself is licensed under the Apache License, Version 2.0 (see
`LICENSE`). It is an unofficial project and is not affiliated with or endorsed
by the AmneziaVPN authors.

## Vendored AmneziaWG engine

`vendor/amneziawg-rs/` is a vendored copy of
[AmneziaWG-RS](https://github.com/RunaRoo/AmneziaWG-RS) (crate `nblib_awg`,
package `Wireguard-W-RS`, version 1.0.1, upstream commit
`05b5d993b768aa634bb28ed35bc0e8202b33a1a6`), licensed under the Apache License,
Version 2.0. Its license text is in `vendor/amneziawg-rs/LICENSE`.

This copy has been modified by AmneziaRust. Modified files carry a notice
comment at the top and are summarized here (Apache-2.0 section 4(b)):

- `src/core/peer.rs` — CPS tag parsing: `rc`/`rd` matched before generic `r`;
  odd-length `<b HEX>` handled without panic (patch P1).
- `src/core/amnezia.rs` — `clamp_padding_to_mtu` accounts for `S4 + 32`
  framing (patch P2); RandomTrailers handshake decode fix.
- `src/core/node.rs` — `Node::try_new` fails fast when a peer endpoint address
  family has no bound UDP socket (patch P7).
- The stale duplicate file `src/core/device.rs` was removed.

Details and the remaining open engine work (P3/P4/P5) are in
`docs/ENGINE_PATCHES.md`.

## Rust dependencies

Other Rust dependencies are fetched from crates.io at build time (see
`app/Cargo.lock` and `utun-proto/Cargo.lock`). Principal direct dependencies
include `objc2`, `objc2-foundation`, `objc2-app-kit`, `objc2-core-foundation`,
`security-framework`, `rfd`, `serde`, `serde_json`, `base64`, `libc`, `smol`,
and the dependencies of the vendored engine (`socket2`, `x25519-dalek`,
`chacha20poly1305`, `dashmap`, `rand`, `bytes`, `chrono`, etc.). Each crate is
distributed under its own license; consult its crate metadata before
redistributing binaries.

## System frameworks

The macOS app and helper link against system frameworks (AppKit, Foundation,
Security, CoreFoundation, IOKit) provided by macOS. No Apple SDK files are
redistributed in this repository.

## Protocol notes

AmneziaWG is a fork of WireGuard. WireGuard is a registered trademark of Jason
A. Donenfeld. This project is independent and does not include WireGuard
trademark rights.
