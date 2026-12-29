# Keychain prompt fix report

Status: fixed and verified. Written in simple English.

## Problem

The menu bar app stores full `.conf` profiles in the login Keychain as generic
passwords under the service `dev.amneziars.menubar.profiles`.

`app/make-app.sh` used to ad-hoc sign `AmneziaRust.app` (`codesign --sign -`).
For an ad-hoc signed app, macOS builds the Keychain permission ("designated
requirement") from the binary's `cdhash`. The `cdhash` changes on every
rebuild. So after each rebuild, Keychain did not see the new app as the same
owner of the old stored item and showed a password prompt. Reading an old
ad-hoc item from the new app blocked on the prompt, and the new app could not
delete it either.

## Fix

### 1. Stable signing identity

`app/make-app.sh` now signs the app with the stable local Apple Development
identity in the login Keychain:

- Name: `Apple Development: <your-name> (<TEAMID>)`
- SHA-1: `<SHA1>`
- Team ID: `<TEAMID>`

The designated requirement now names the bundle id (`dev.amneziars.menubar`)
and that Apple Development certificate, not the `cdhash`. Rebuilding the app
at the same path with the same identity produces the same requirement, so
Keychain access stays prompt-free.

- The script checks for a valid identity before building. If the identity is
  missing, the build fails clearly instead of silently falling back to ad-hoc
  signing.
- You can override the identity with `AMNEZIARS_SIGN_IDENTITY`.
- `AMNEZIARS_SIGN_ADHOC=1` still exists as an explicit development-only
  fallback, but it brings the prompt back after rebuilds.
- The script verifies the signature (`codesign --verify --strict`) and rejects
  a `cdhash`-based requirement unless ad-hoc mode was explicitly requested.

### 2. New Keychain storage service

`app/src/keychain.rs` now uses the service
`dev.amneziars.menubar.profiles.v2`.

The app never reads, updates, or deletes the old v1 service
`dev.amneziars.menubar.profiles`. This matters because the old items keep the
old ad-hoc permission, so touching them could trigger a prompt or fail with
`-25244` (item owned by a different app).

### 3. One-time preferences migration

`app/src/prefs.rs` now stores `"storage_version": 2` in `prefs.json`. On first
launch, if the file has no `storage_version` or a version lower than 2, the
app clears the old profile names and selected profile, keeps the split
tunnel settings, sets version 2, and saves. It does this without reading the
old Keychain items.

`app/src/main.rs` shows a one-time notice in the menu:

> Re-import your .conf once (Keychain storage upgraded)

### 4. Documentation

- `docs/KEYCHAIN.md` explains the cause, the stable signing setup, the v2
  storage and migration, re-import, and optional manual cleanup of old items.
- `docs/MENUBAR.md` was updated to match.

## Verification results

All checks passed. No functional defects were found.

- `cargo test --manifest-path app/Cargo.toml`: 10 passed, 0 failed. Tests cover
  legacy prefs migration, keeping current v2 prefs, corrupt JSON handling,
  default version, CIDR normalization, and the menu notice.
- `cargo build --manifest-path app/Cargo.toml`: succeeded.
- Shell syntax check (`bash -n scripts/*.sh app/make-app.sh`): succeeded.
- `./app/make-app.sh` run twice: both succeeded. Both builds had the exact
  same designated requirement:
  `identifier "dev.amneziars.menubar" and anchor apple generic and certificate leaf[subject.CN] = "Apple Development: <your-name> (<TEAMID>)" and certificate 1[field.1.2.840.113635.100.6.2.1] /* exists */`
  No `cdhash` in the requirement.
- Both builds passed `codesign --verify --strict`, show
  `Identifier=dev.amneziars.menubar`, `TeamIdentifier=<TEAMID>`, and are not
  ad-hoc.
- The current `AmneziaRust.app` in the repo root has this stable requirement
  and passes strict verification.
- Missing identity check: with a fake identity name, the build failed with a
  clear error and did not damage the app.
- Isolated Keychain test (throwaway service
  `dev.amneziars.test.kc-prompt-...`, dummy data, same-path bundle re-signed
  with the same identity, every call under a timeout): set, read, update,
  read, and delete all succeeded in under 1.5 seconds with no prompt and no
  timeout. Final read returned `-25300` (not found), confirming cleanup.
- Startup migration test in an isolated temporary HOME: legacy profile names
  and selection were cleared, split settings were kept, and the app did not
  access the Keychain at startup.
- Secret scan (`scripts/check_no_secrets.sh`): passed.
- The app was checked with a synthetic fake `.conf`: it printed a sanitized
  config summary without secrets.

All isolated test services and temporary files were removed.

## Honest limits

- The fix does not remove the old v1 Keychain items. They stay orphaned and
  harmless in the login Keychain unless you delete them yourself in Keychain
  Access. Do not delete the `.v2` items.
- If the signing identity changes (new certificate, renewed certificate,
  different login Keychain, or another Mac), the requirement changes and the
  Keychain prompt may return. Re-import the `.conf` once with the new setup.
- If the build runs without the identity and uses the explicit ad-hoc fallback
  (`AMNEZIARS_SIGN_ADHOC=1`), the prompt will return after rebuilds.
- The app works correctly only at the same app path with the same identity.
  Moving or renaming the `.app` can affect delete permission.
- This is a local development setup: no Developer ID, no notarization, no Data
  Protection Keychain entitlement (the Data Protection Keychain returned
  `-34018` missing entitlement in testing, so it was not used).
- Tests did not touch the real user Keychain service or real `.conf` files.
  The final real-world check (re-import and connect with your own `.conf`) is
  yours to do below.

## What you need to do (owner steps)

1. **App already rebuilt? Rebuild and reopen.** The repo currently contains a
   freshly built `AmneziaRust.app` signed with the stable identity. To rebuild
   yourself, run `./app/make-app.sh` from the repo root, then reopen
   `AmneziaRust.app` (for example `open AmneziaRust.app`; quit the old running
   copy first from the menu if it is still open). The helper does not need to
   be reinstalled if its binary did not change; if in doubt, use the menu to
   check helper status / install it when asked.
2. **Re-import your profile once.** The old profile may be marked for
   re-import once (the menu shows "Re-import your .conf once (Keychain storage
   upgraded)" / profiles list is empty). Choose **Import .conf...** and pick
   `example.conf` again. The Keychain should NOT prompt for a password. Do not
   manually delete anything from the old service to make this work.
3. **Connect.** Press **Connect**. If the helper is already installed, it
   connects. If not, the admin prompt installs the helper (this is the helper
   install prompt, not a Keychain prompt).
4. **Verify traffic.** In Terminal run
   `curl --noproxy https://ifconfig.me` and check it shows the VPN exit IP.
5. **Future rebuilds.** Rebuilds with the same identity at the same app path
   keep Keychain access without prompts. Caveat: if the Apple Development
   identity is missing or unavailable and an ad-hoc fallback build is used,
   the Keychain prompt may return.

Optional cleanup: open **Keychain Access**, select the **login** keychain,
search for `dev.amneziars.menubar.profiles`, and delete the old orphaned v1
entries if you want. Leave the `.v2` entries alone. This is optional.
