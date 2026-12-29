# Pre-publication audit

Date: 2026-12-29. Scope: prepare the repository for a public GitHub release
without changing the working tunnel behavior.

## Verdict

The project is ready to publish as a **source build** (no binary release / no
notarization yet). All tests pass, the one-command installer has been tested
locally in both checkout mode and downloaded-archive mode, and personal/test
data has been removed from files that will be committed.

## What was checked

- **Build and tests**: `utun-proto` (lib + config/ipc/journal/netcfg/power
  tests), vendored `amneziawg-rs` lib tests, `app` tests, `app/make-app.sh`,
  shell syntax checks, `scripts/check_no_secrets.sh`, plist lint.
- **Signing**: `app/make-app.sh` now auto-detects a valid local Apple
  Development identity and produces a stable designated requirement (no
  `cdhash`); it falls back to ad-hoc signing with a warning when no identity
  exists (important for users installing the public repo on another Mac).
- **Installer**: `scripts/install.sh` tested with `--no-helper --no-open`
  (a) from a local checkout and (b) piped to `bash` with a simulated GitHub
  archive. Both built and signed `AmneziaRust.app` successfully.
- **Secret hygiene**: no `.conf`, key, token or real profile file exists in the
  tree; `.gitignore` excludes build artifacts, `.conf`, `.key`, `.pem`, logs
  and `.env`. `scripts/check_no_secrets.sh` passes.
- **Personal data**: hardcoded Apple ID/team/certificate in `make-app.sh` and
  documentation, real server/home IPs, hostnames and profile names in reports
  were replaced with placeholders. The nested `vendor/amneziawg-rs/.git`
  directory (with clone metadata/email) was removed.
- **Licensing**: root `LICENSE` (Apache-2.0), `THIRD_PARTY_NOTICES.md`, and
  Apache-2.0 §4(b) modification notices in modified vendored engine files were
  added. `docs/ENGINE_PATCHES.md` now reflects what is actually applied
  (P1, P2, RandomTrailers decode fix, P7 IPv6 socket fail-fast) and what is
  still open (P3, P4, P5, P6).

## Fixes made during this audit

| Finding | Fix |
| --- | --- |
| Personal Apple ID / team ID / certificate hardcoded in `app/make-app.sh` | Auto-detect first valid `Apple Development` identity; `AMNEZIARS_SIGN_IDENTITY` / `AMNEZIARS_SIGN_ADHOC` / `AMNEZIARS_SIGN_STRICT` overrides; no personal data in repo |
| Personal data, real IPs and profile names in `docs/` and a test path in `app/src/main.rs` | Replaced with placeholders (`<home-ip>`, `<server-ip>`, `example.conf`, etc.) |
| Nested `.git` inside `vendor/amneziawg-rs` | Removed; engine is a plain vendored snapshot |
| Missing Apache-2.0 modification notices in vendored files | Header notices added to `peer.rs`, `amnezia.rs`, `node.rs`; `THIRD_PARTY_NOTICES.md` added |
| `docs/ENGINE_PATCHES.md` claimed patches were not applied | Updated status section; added P7 section |
| No README / LICENSE / .gitignore / installer / CI | Added `README.md`, `LICENSE`, `.gitignore`, `scripts/install.sh`, `.github/workflows/ci.yml` |
| Installer needed interactive helper install | One-command installer supports `--no-helper`, `--no-open`, `--dir`, `--uninstall`, `AMNEZIARS_REPO`, `AMNEZIARS_INSTALL_DIR` |

## Remaining items before/after publishing

1. **GitHub repository URL**: `README.md` and `scripts/install.sh` assume
   `https://github.com/mikakostoev/amnezia-rs` with branch `main`. If the repo
   or owner name differs, update the default `REPO` in `scripts/install.sh`
   and the URL in `README.md` (or pass `AMNEZIARS_REPO=owner/repo`).
2. **Push is intentionally not done**: initialize/commit locally, then create
   the GitHub repo and push when ready (`gh repo create ... --source . --push`
   or via the web UI).
3. **Root license confirmation**: `LICENSE` is Apache-2.0 (consistent with the
   vendored engine). Confirm the copyright holder/wording you want before
   publishing.
4. **No binary release / notarization**: installation builds from source and
   needs Xcode Command Line Tools (Rust is installed automatically). A signed
   DMG is future work and requires a paid Developer ID.
5. **Known functional limitations** (documented in `README.md`): one tunnel at
   a time, address-only split tunneling, no automatic Wi-Fi/Ethernet change
   recovery, IPv6-only networks not live-verified, routes/DNS via fixed-argv
   `/sbin/route` and `/usr/sbin/networksetup`, open engine gaps P3/P4/P5, and
   no client code-signature pinning for IPC yet.
6. **Vendor warnings**: the vendored engine emits five dead-code warnings
   during release builds; they are harmless and pre-existing.
