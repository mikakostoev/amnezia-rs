# Keychain storage and stable app signing

## Why the Keychain password prompt happened

Profiles (the full `.conf` text) are stored as generic passwords in the login
Keychain. Each Keychain item records which app is allowed to read it using the
app's **designated requirement** from its code signature.

Older builds of `AmneziaRust.app` were ad-hoc signed (`codesign --sign -`).
For an ad-hoc app, macOS uses the binary's `cdhash` as the designated
requirement. The `cdhash` changes on every rebuild, so after rebuilding the app
macOS no longer recognized it as the same Keychain item owner and showed a
password prompt (or refused to let the new app delete the old item).

## Stable signing identity

`app/make-app.sh` tries to sign `AmneziaRust.app` with a local Apple
Development identity from the login Keychain:

1. If `AMNEZIARS_SIGN_IDENTITY` is set (name or SHA-1), that identity must be
   valid or the build stops with an error.
2. Otherwise the script picks the first valid `Apple Development` identity
   reported by `security find-identity -v -p codesigning`.
3. If no such identity exists (or the login Keychain is locked), the build
   falls back to ad-hoc signing with a warning. Ad-hoc builds work, but macOS
   may prompt for Keychain access after a later rebuild/update.

With a real signing identity the designated requirement contains the bundle
identifier `dev.amneziars.menubar` and that certificate, not the `cdhash`.
Rebuilding the app at the same path with the same identity therefore keeps the
same designated requirement and can read, update, and delete its own Keychain
items without a prompt.

Set `AMNEZIARS_SIGN_STRICT=1 ./app/make-app.sh` to fail instead of falling back
to ad-hoc, or `AMNEZIARS_SIGN_ADHOC=1 ./app/make-app.sh` to force ad-hoc for
throwaway local development (this reintroduces Keychain prompts after
rebuilds).

Keep the app at the same installation path (for example
`~/Applications/AmneziaRust/AmneziaRust.app`) and use the same identity between
rebuilds.

## Storage version 2 and one-time migration

The Keychain service name was bumped from:

- old (v1): `dev.amneziars.menubar.profiles`
- new (v2): `dev.amneziars.menubar.profiles.v2`

`prefs.json` now stores `"storage_version": 2`. On the first launch after this
update, if the saved preferences have no `storage_version` (or a version below
2), the app clears the old profile names and selected profile without reading
the old Keychain items. Split-tunneling preferences are kept (they are
non-secret). The app shows a one-time menu notice:

> Re-import your .conf once (Keychain storage upgraded)

The new app never reads, updates, or deletes items in the old
`dev.amneziars.menubar.profiles` service, because their ACL belongs to the old
ad-hoc app and touching them could block on a Keychain prompt.

## Re-importing your profile once

1. Launch the updated `AmneziaRust.app`.
2. Open the menu bar menu and choose **Import .conf...**.
3. Pick your AmneziaWG `.conf` file.

The profile is saved into `dev.amneziars.menubar.profiles.v2` under the stable
identity-signed app. Future rebuilds and relaunches at the same path with the
same identity read it without a Keychain prompt.

## Optional manual cleanup of old items

Old v1 items are left orphaned in the login Keychain; they are harmless and
the new app never touches them. To remove them manually:

1. Open **Keychain Access**.
2. Select the **login** keychain.
3. Search for `dev.amneziars.menubar.profiles`.
4. Delete the old entries (you may be asked to unlock the login Keychain or
   confirm access).

This is optional. Do not delete the `.v2` entries
(`dev.amneziars.menubar.profiles.v2`) if you want to keep your re-imported
profiles.

## Caveats

- Keychain access is tied to the signing certificate and the app path. If the
  Apple Development identity changes (for example a different certificate,
  renewed certificate, different login Keychain, or another Mac), the
  designated requirement changes and macOS may prompt for Keychain access
  again. In that case re-import the `.conf` once, or build and re-import with
  the matching identity.
- This is a local development setup; no Developer ID, notarization, or
  restricted entitlements are used.
- Do not use the old ad-hoc build to modify or delete v1 items if you want to
  avoid prompts; manual cleanup in Keychain Access is the simplest option.
