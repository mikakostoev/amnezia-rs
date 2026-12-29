# Recon: Keychain password prompt across app rebuilds

Host: macOS 26.7.3 (25G342) arm64, Xcode 27.3 (27C47), `security-framework`
3.7.0 / `security-framework-sys` 2.17.0.

Scope: recon only. This document is the only file written. No app source was
changed. No `sudo`, no real `dev.amneziars.menubar.profiles` item was read or
deleted, no real `~/Downloads/*.conf` was opened, and no config or secret bytes
were logged. All Keychain/`codesign` probes used per-command timeouts
(`perl -e 'alarm shift; exec @ARGV' <seconds> ...`) and isolated test services
`dev.amneziars.test.kc-prompt-{A..I}` with dummy payloads; all isolated items
were verified deleted (`-25300`) and `/tmp/kc-prompt-test` was removed.

---

## 0. Recommendation (one concrete approach)

1. **Sign every build with the stable Apple Development identity** in
   `app/make-app.sh` instead of ad-hoc. Fail the build if the identity is
   missing; never silently fall back to `-`.
2. **Move profile storage to a new Keychain service name**
   `dev.amneziars.menubar.profiles.v2` in `app/src/keychain.rs`. Do **not**
   read, update, or delete the old `dev.amneziars.menubar.profiles` service
   from the app.
3. **Add `storage_version: 2` to `prefs.json`** in `app/src/prefs.rs`. On load,
   if the field is missing / `< 2`, discard the old profile names and selected
   name (keep split preferences), set the version, and persist best-effort.
   The app then shows its normal empty state and the user re-imports the
   `.conf` once; nothing old is ever read from the Keychain.
4. **Leave old v1 items orphaned** in the login Keychain; the user can delete
   them manually in Keychain Access (search service
   `dev.amneziars.menubar.profiles`) if desired. Do not add automatic v1
   cleanup: mismatched `SecItemDelete` returns `errSecInvalidOwnerEdit`
   (`-25244`) and reading v1 blocks on a GUI prompt.

Why not keep the same service name: an old ad-hoc item's ACL is pinned to the
ad-hoc cdhash. Reading it from the new identity-signed app blocks on a prompt
(observed timeout), and even updating the value with the new app succeeds but
leaves the old ad-hoc ACL in place, so subsequent reads still prompt and the
new app cannot delete the item (`-25244`). A new service name removes every
legacy-ACL interaction.

Data Protection Keychain is not an option here: without a provisioning
profile/required entitlement, `kSecUseDataProtectionKeychain` operations fail
with `-34018` (`errSecMissingEntitlement`).

---

## 1. Current code / state (file:line references)

### `app/make-app.sh`

- `app/make-app.sh:42-45`:
  ```sh
  # Ad-hoc signature for local use only: ...
  codesign --force --sign - "$APP"
  codesign --verify --strict "$APP"
  ```
- Current built `AmneziaRust.app`:
  - `Identifier=dev.amneziars.menubar`
  - `Signature=adhoc`, `TeamIdentifier=not set`
  - `CDHash=3b1ed9cf45d8949763d3a31e7d7064e5ab880b6d`
  - `codesign -d -r - AmneziaRust.app`:
    `# designated => cdhash H"3b1ed9cf45d8949763d3a31e7d7064e5ab880b6d"`
- Because the designated requirement is the cdhash, every rebuild changes the
  ACL identity of the app and invalidates existing Keychain ACM authorizations.

### `app/src/keychain.rs`

- `app/src/keychain.rs:1-5`: module docs, service
  `dev.amneziars.menubar.profiles`.
- `app/src/keychain.rs:11`: `pub const KC_SERVICE: &str = "dev.amneziars.menubar.profiles";`
- `app/src/keychain.rs:18-20`: `save_profile` -> `set_generic_password(KC_SERVICE, ...)`
  (creates or updates).
- `app/src/keychain.rs:22-28`: `load_profile` -> `get_generic_password(KC_SERVICE, ...)`;
  `-25300` == not found -> `Ok(None)`.
- `app/src/keychain.rs:30-35`: `delete_profile` -> `delete_generic_password(KC_SERVICE, ...)`;
  `-25300` == already absent -> `Ok(())`.
- Uses login/file-based Keychain defaults; no `kSecUseDataProtectionKeychain`,
  no custom `SecAccess`/ACL, no entitlements.

### `app/src/prefs.rs`

- `app/src/prefs.rs:29-35`: `Prefs { profiles, selected, split }` with
  `#[derive(Default, Serialize, Deserialize)]`, `#[serde(default)]`.
- `app/src/prefs.rs:72-107`: `load_prefs()` reads
  `~/Library/Application Support/AmneziaRust/prefs.json`, defaults on missing
  file/parse error, dedupes profile names, validates `selected`, normalizes
  split CIDRs.
- `app/src/prefs.rs:109-148`: atomic `save_prefs()` (0600 temp file + rename).
- `app/src/prefs.rs:157` and `:168`: struct literals in tests need a new field
  if `storage_version` is added to `Prefs`.

### `app/src/main.rs` flow

- `app/src/main.rs:776-820` `do_import`: picks `.conf` via `rfd`, validates,
  `keychain::save_profile(&name, text.as_bytes())` at `:805`, then updates
  `state.prefs` and `prefs::save_prefs` at `:817`.
- `app/src/main.rs:823-843` `do_remove_current`:
  `keychain::delete_profile(&name)` at `:832`, then updates prefs at `:839`.
- `app/src/main.rs:845-854` `connect_worker`:
  `keychain::load_profile(name)` at `:846`; missing item returns sanitized
  `profile '<name>' not found in Keychain`.
- `app/src/main.rs:1004`: startup `let initial_prefs = prefs::load_prefs();`.
- Menu selection/persistence: `app/src/main.rs:193-208` saves `selected`; menu
  rebuild at `:486-...`; `prefs` loaded before UI creation.
- No startup Keychain read occurs; Keychain is only touched on import
  (`save`), connect (`load`), and remove (`delete`). Therefore clearing the
  old profile names in `load_prefs` is sufficient to guarantee no old v1 item
  is touched.

### `app/Cargo.toml`

- `security-framework = "3"` (lock resolves 3.7.0). The default safe API
  (`passwords::{set,get,delete}_generic_password`) writes/reads the login
  file-based Keychain and uses the app's code signature requirement in the
  item ACL. `OSX_10_15` feature (needed for
  `PasswordOptions::use_protected_keychain`) is not enabled by default.

---

## 2. Signing identities and designated requirements

Command (timeout 5 s, completed in 0.05 s, no prompt):

```sh
perl -e 'alarm shift; exec @ARGV' 5 security find-identity -v -p codesigning
```

Output:

```
  1) <SHA1> "Apple Development: <your-name> (<TEAMID>)"
     1 valid identities found
```

`codesign` with this identity did **not** prompt (0.06-0.08 s for a minimal
`.app` bundle, rc=0). Signing with the full identity name plus
`--timestamp=none` also succeeded in 0.08 s and produced the same requirement.

Test bundles built in `/tmp/kc-prompt-test` (minimal `.app` with
`CFBundleIdentifier=dev.amneziars.menubar`, same scheme as the real app):

| Bundle | Signing | CDHash | Designated requirement (`codesign -d -r -`) |
|---|---|---|---|
| `IdV1.app` | identity `<SHA1>...` | `96e3d99afa68c3294c87a707bec8e9667efa6cc4` | `identifier "dev.amneziars.menubar" and anchor apple generic and certificate leaf[subject.CN] = "Apple Development: <your-name> (<TEAMID>)" and certificate 1[field.1.2.840.113635.100.6.2.1] /* exists */` |
| `IdV2.app` | identity `<SHA1>...`, different binary | `ff19167a3933fdfe26cec2dc9f2a9eff8520eb76` | identical to IdV1 |
| `AdV1.app` | `-` ad-hoc | `4f31a0d4484a22d4428bd8efb4aca0f69493b181` | `# designated => cdhash H"4f31a0d4484a22d4428bd8efb4aca0f69493b181"` |
| `AdV2.app` | `-` ad-hoc, different binary | `91ac9f74fcf0cb6204ed77accf4ad898a7be1690` | `# designated => cdhash H"91ac9f74fcf0cb6204ed77accf4ad898a7be1690"` |

Identity-signed bundles also show `TeamIdentifier=<TEAMID>`; ad-hoc bundles
have no team identifier. The identity designated requirement contains the
bundle identifier and the Apple Development leaf certificate, **not** a
cdhash, so it is stable across rebuilds with the same certificate.
(`find-identity -v -p codesigning` output does not print the team ID; the
bundle/identity validation check must therefore match the full identity name
or hash.)

Caveat: the leaf certificate is part of the requirement. Rebuilding with the
same identity is stable; changing/renewing to a different certificate CN later
would change the requirement and can cause prompts for items created with the
old certificate.

---

## 3. Empirical Keychain ACL tests (isolated services)

Method: a throwaway Rust binary in `/tmp/kc-prompt-test` used the exact same
`security-framework` password API as `app/src/keychain.rs` (`set/get/delete`
generic password; dummy payload only, printed only status code and byte
length). Two builds with different compiled version constants (`VER=1/2`,
different CDHashes) were wrapped in minimal `.app` bundles with identifier
`dev.amneziars.menubar` and signed either identity or ad-hoc. Every call was
run under `perl -e 'alarm shift; exec @ARGV' <timeout> ...`; a timed-out call
has `rc=142` (SIGALRM) and means the SecurityAgent Keychain prompt blocked the
API call. All services were `dev.amneziars.test.kc-prompt-*`.

### Results matrix

| Test | Operation | Result | Wall time | Interpretation |
|---|---|---|---:|---|
| A | IdV1 `set` service A; IdV2 `get` A | set `ok`; get `ok len=18` | 1.38 s / 0.49 s | Same identity, different cdhash -> **no prompt**, stable designated requirement works |
| B | AdV1 `set` B; AdV2 `get` B | set `ok`; get **timed out** | 0.48 s / 6.04 s `rc=142` | Ad-hoc rebuild changes cdhash -> GUI Keychain prompt blocked |
| C | AdV1 `set` C; IdV1 `get` C | set `ok`; get **timed out** | 0.05 s / 6.04 s `rc=142` | Reading an old ad-hoc-owned item after switching to stable signing prompts |
| D | AdV1 `set` D; IdV1 `del` D | set `ok`; del `err -25244` "Invalid attempt to change the owner of this item." | 0.03 s / 0.02 s | Mismatched `SecItemDelete` does **not** prompt, returns `errSecInvalidOwnerEdit`, item remains; only creator can delete (`AdV1 del` 0.02 s) |
| E | IdV1 / AdV1 `setdp` / `deldp` / `getdp` | setdp/deldp `err -34018` "A required entitlement isn't present."; getdp `err -25300` | 0.02 s each | Data Protection Keychain unusable without provisioning profile/entitlement |
| F | AdV1 `set` F; IdV1 `set` F (update path) | both `ok` | 0.04 s / 0.06 s | `SecItemAdd` duplicate -> update succeeds without prompt, **but does not replace the old ACL** |
| G | AdV1 `set` G; IdV1 `set` G (update); IdV2 `get` G; IdV1 `del` G | update `ok`; get **timed out**; del `err -25244` | 0.04 / 0.05 / 5.03 s `rc=142` / 0.04 s | Confirms F: keeping same service/account and re-importing leaves item owned by old ad-hoc ACL; later reads still prompt; new app cannot delete it |
| H | IdV1 `set` H; IdV2 `set` H (different app path); IdV1 `get` H; IdV2 `del` H | get `ok`; IdV2 del `err -25244`; IdV1 creator del `ok` | 0.04 / 0.05 / 0.03 / 0.02 / 0.05 s | Same requirement grants read, but `SecItemDelete` owner check also depends on app path; creator/owner path succeeds |
| I | **Same path rebuild** `SamePath.app`: V1 `set` I -> overwrite/re-sign same path with V2 -> `get`/`set`(update)/`get`/`del` | all `ok`; final get `err -25300` | 1.18 / 0.46 / 0.06 / 0.03 / 0.03 / 0.02 s | Matches real `make-app.sh` (same `AmneziaRust.app` path): rebuild with same identity supports read, update, and delete with **no prompt** |

Noteworthy observations:

- First identity-signed `set` took ~1.2-1.4 s; subsequent operations were
  ~0.03-0.5 s. A 5-6 s timeout with `rc=142` was only seen when a Keychain
  prompt appeared (ad-hoc rebuild / cross-ACL read).
- `errSecItemNotFound = -25300` for clean reads/deletes after cleanup.
- `errSecInvalidOwnerEdit = -25244` for delete by a non-owner/mismatched app
  (different Acl/owner path), with no prompt.
- `errSecMissingEntitlement = -34018` for Data Protection Keychain without
  entitlement (`use_protected_keychain()` from security-framework with
  `OSX_10_15` feature enabled in the throwaway harness).
- Cleanup: every isolated service A-I was checked with both creator binaries
  and returned `-25300`; `/tmp/kc-prompt-test` was removed.

---

## 4. What happens to existing ad-hoc `dev.amneziars.menubar.profiles` items

Existing v1 items were created by ad-hoc-signed builds, so their ACL pins the
old cdhash. Based on the tests above:

- **(a) Keep the same service/account names**: rejected.
  - First `load_profile` / `get_generic_password` on an old item will block on
    a Keychain password prompt (Test C).
  - Re-importing with the new identity-signed app calls
    `set_generic_password`, which finds the duplicate and updates the value
    without prompt, but the item's ACL/owner remains the old ad-hoc app
    (Tests F/G). Subsequent reads still prompt, and `delete_profile` fails with
    `-25244`.
  - The old app binary could delete it, but the new app cannot; automatic
    cleanup from the new app is impossible.
- **(b) Switch to a new service name + prefs storage version**: recommended.
  - Old service is never referenced by the new code, so no old ACL is
    consulted and no prompt can appear at startup/import/connect/remove.
  - Old items remain orphaned in the login Keychain. Removing them is a manual
    user action in Keychain Access (search `dev.amneziars.menubar.profiles` and
    delete entries), or can be done with the old ad-hoc binary if still
    available. Do not call `SecItemDelete` on v1 from the new app: it returns
    `-25244` and leaves the item.
  - User re-imports `.conf` once through the existing `Import .conf...` menu;
    new write goes to `.v2` with the identity-signed ACL, and future rebuilds
    at the same app path with the same identity read/update/delete without
    prompts (Test I).
- **Data Protection Keychain**: rejected. Tested `kSecUseDataProtectionKeychain`
  with both identity and ad-hoc signatures: `set`/`delete` fail `-34018`
  (`errSecMissingEntitlement`) because the app has no provisioning profile /
  keychain-access-group entitlement; `get` returns `-25300`. Making it work
  would require a provisioning profile + entitlements, not appropriate for
  this local dev bundle.
- **`security` ACL trusted-apps / `kSecAttrAccess`**: not needed. The legacy
  file-based Keychain default ACL already uses the app's designated
  requirement when the app is identity-signed. Building a custom `SecAccess`
  with explicit trusted-app entries (or `security ... -T`) would require
  deprecated ACL APIs, could not retroactively fix v1 items without
  recreation/prompts, and offers no advantage over stable identity signing +
  fresh `.v2` service.

---

## 5. Exact recommended code changes

### 5.1 `app/make-app.sh`

Replace lines 42-45 with stable identity signing and a hard failure if the
identity is not valid (already tested with `--timestamp=none` and full name;
0.08 s, no prompt, same designated requirement):

```sh
# Stable local signing identity: the Keychain ACL pins this app's designated
# requirement (bundle identifier + Apple Development certificate), so rebuilds
# signed with the same identity keep access without prompts. Never fall back
# to ad-hoc: `-` makes the requirement a cdhash that changes every build.
SIGN_IDENTITY="${AMNEZIA_SIGN_IDENTITY:-Apple Development: <your-name> (<TEAMID>)}"
if ! security find-identity -v -p codesigning 2>/dev/null | grep -Fq "$SIGN_IDENTITY"; then
    echo "error: valid signing identity not found: $SIGN_IDENTITY" >&2
    echo "       unlock/login keychain or set AMNEZIA_SIGN_IDENTITY" >&2
    exit 1
fi
codesign --force --timestamp=none --sign "$SIGN_IDENTITY" "$APP"
codesign --verify --strict "$APP"
```

Optional guard to prevent accidental ad-hoc regression:

```sh
if codesign -d -r - "$APP" 2>&1 | grep -q 'cdhash'; then
    echo "error: ad-hoc/cdhash designated requirement; refusing build" >&2
    exit 1
fi
```

Keep the output app path stable (`$ROOT/AmneziaRust.app`): Test I showed
read/update/delete all work across same-path rebuilds, while deleting from a
different app path with the same requirement gave `-25244` (Test H).

### 5.2 `app/src/keychain.rs`

Change the service constant and docs; no fallback to v1 anywhere:

```rust
//! Service: `dev.amneziars.menubar.profiles.v2`
//! Account: profile name (config file stem)
//! Value:   full `.conf` bytes (never logged or included in errors)
//!
//! Do not read or delete the legacy `dev.amneziars.menubar.profiles` service:
//! items there were written by ad-hoc-signed builds and are owned by a cdhash
//! ACL, which would trigger a Keychain prompt (or -25244 on delete).
pub const KC_SERVICE: &str = "dev.amneziars.menubar.profiles.v2";
```

Everything else in `keychain.rs` (`save_profile`, `load_profile`,
`delete_profile`, error formatting) can remain unchanged.

### 5.3 `app/src/prefs.rs`

Add a storage version, default it to current, and migrate old JSON without
touching the Keychain. Replace the derived `Default` on `Prefs` with a manual
impl so fresh installs/corrupt JSON get version 2:

```rust
/// Bump together with the Keychain service version in `keychain.rs`.
pub const STORAGE_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    pub storage_version: u32,
    pub profiles: Vec<String>,
    pub selected: Option<String>,
    pub split: SplitPrefs,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            storage_version: STORAGE_VERSION,
            profiles: Vec::new(),
            selected: None,
            split: SplitPrefs::default(),
        }
    }
}
```

In `load_prefs`, after the existing profile/selected/split normalization and
before `prefs` is returned (`app/src/prefs.rs:105-107`):

```rust
    // Legacy prefs.json has no storage_version (serde defaults to 0). Drop
    // names from the old ad-hoc Keychain service and require one re-import;
    // never read the old service.
    if prefs.storage_version < STORAGE_VERSION {
        prefs.profiles.clear();
        prefs.selected = None;
        prefs.storage_version = STORAGE_VERSION;
        let _ = save_prefs(&prefs); // best effort; in-memory version already 2
    }
    prefs
```

Notes:
- With `#[serde(default)]` on the struct, a missing `storage_version` in an
  existing `prefs.json` deserializes to `0`, so migration triggers exactly
  once; a fresh/missing/corrupt file uses `Prefs::default()` with version `2`.
- Split preferences are non-secret and retained; only profile names/selection
  are cleared.
- Update the two test literals at `app/src/prefs.rs:157` and `:168` to include
  `storage_version: STORAGE_VERSION`, and add a test that legacy JSON lacking
  `storage_version` deserializes to `0`, while `Prefs::default()` is
  `STORAGE_VERSION`. (If desired, factor the migration block into a pure
  `fn migrate(prefs: Prefs) -> Prefs` so it can be unit-tested without writing
  to the real `$HOME` path.)

### 5.4 `app/src/main.rs`

No functional change is required:
- `app/src/main.rs:1004` `prefs::load_prefs()` returns migrated prefs with
  empty `profiles`/`selected`; existing UI (`MSG_NO_PROFILE`, Profiles menu,
  `Import .conf...`) directs the user to re-import once, and no Keychain call
  happens at startup.
- `app/src/main.rs:805` writes new profiles through `keychain::KC_SERVICE`
  (now `.v2`); `:817` saves prefs with `storage_version: 2`.
- `app/src/main.rs:846` loads from `.v2`; `:832` deletes from `.v2`.
- Optional cosmetic only: return a `migrated` flag or expose a notice so the
  first post-switch launch explicitly says "Profiles were reset after signing
  change; re-import .conf". Not required for prompt avoidance.

---

## 6. Verification method

### 6.1 Two consecutive rebuilds with stable identity

Run (each with timeout if desired; builds themselves do not prompt):

```sh
cd <repo>
perl -e 'alarm shift; exec @ARGV' 120 ./app/make-app.sh
perl -e 'alarm shift; exec @ARGV' 5 codesign -d -r - AmneziaRust.app 2>&1
perl -e 'alarm shift; exec @ARGV' 5 codesign -d --verbose=4 AmneziaRust.app 2>&1 | \
  grep -E 'CDHash=|TeamIdentifier=|Signature=|flags='
perl -e 'alarm shift; exec @ARGV' 120 ./app/make-app.sh
perl -e 'alarm shift; exec @ARGV' 5 codesign -d -r - AmneziaRust.app 2>&1
perl -e 'alarm shift; exec @ARGV' 5 codesign -d --verbose=4 AmneziaRust.app 2>&1 | \
  grep -E 'CDHash=|TeamIdentifier=|Signature=|flags='
```

Expected:
- Both designated requirement lines contain
  `identifier "dev.amneziars.menubar" and anchor apple generic and certificate leaf[subject.CN] = "Apple Development: <your-name> (<TEAMID>)"` and **no `cdhash`**.
- `Signature` is not `adhoc`; `TeamIdentifier=<TEAMID>`.
- `CDHash` differs between the two builds (code/binary changed), while the
  requirement stays identical.

### 6.2 Isolated Keychain round-trip across two signed builds (no prompt)

Use a throwaway `/tmp` Rust harness that imports the same
`security_framework::passwords` functions:
`set_generic_password`, `get_generic_password`, `delete_generic_password`
(dummy test payload, print only status code/length, never config bytes).
Compile two binaries with different code (e.g. `env!("VER")` = `1`/`2`),
wrap each in a minimal `.app` with `CFBundleIdentifier=dev.amneziars.menubar`,
and sign with the same identity via the same `codesign` command. Crucially,
for the rebuild simulation, overwrite/re-sign the **same** bundle path (as
`make-app.sh` does), e.g. `/tmp/kc-prompt-verify/SamePath.app`.

Run all calls with timeout and an isolated service:

```sh
SVC=dev.amneziars.test.kc-prompt-VERIFY-1
T='perl -e 'alarm shift; exec @ARGV' 5'
# 1) V1 bundle at same path:
$T SamePath.app/Contents/MacOS/kc set "$SVC" p1 dummy-test-payload
# 2) rebuild/overwrite same path with V2 binary, sign with same identity:
$T SamePath.app/Contents/MacOS/kc get "$SVC" p1
$T SamePath.app/Contents/MacOS/kc set "$SVC" p1 dummy-test-payload-2
$T SamePath.app/Contents/MacOS/kc get "$SVC" p1
# 3) delete from V2 build:
$T SamePath.app/Contents/MacOS/kc del "$SVC" p1
$T SamePath.app/Contents/MacOS/kc get "$SVC" p1
```

Expected: `set`/`get`/update/`del` all return status ok (observed timings:
first set 1.18-1.38 s, get 0.46-0.49 s, update 0.05-0.06 s, delete 0.02-0.03 s),
no `rc=142` timeout, final `get` is `err code=-25300`. Cleanup must be
verifiable via the final `-25300`; never leave test services behind and never
point the harness at `dev.amneziars.menubar.profiles` or `.v2` real profiles.

Negative control (optional, expected to block -> run only under timeout):
ad-hoc-signed V1 set + ad-hoc-signed V2 get at same path for another isolated
service; in our recon this timed out at 6.04 s (`rc=142`), confirming that a
prompt appeared. Kill via timeout and delete using the original ad-hoc V1
bundle (observed 0.04 s) so no isolated item remains.

### 6.3 Prefs migration and real app

- Run `cargo test --manifest-path app/Cargo.toml` for prefs unit tests
  (including legacy JSON `storage_version` default/migration; tests do not
  touch Keychain).
- After deploying the new build, launch the app with the existing prefs file:
  it should start with no profile selected and **no Keychain prompt**; verify
  old v1 item was not touched (do not script-read the real service; observe
  absence of prompt/UI).
- Import one `.conf` once via the menu; confirm profile appears and Connect
  works. Rebuild the app again at the same path, relaunch, and Connect the same
  profile: should succeed without prompt. (Do not use real user `.conf` files
  in automated tests; this is the manual user check.)

---

## 7. Old-item cleanup / user actions

- Old items at `dev.amneziars.menubar.profiles` are intentionally left alone.
  Document to the user: open Keychain Access -> login keychain -> search
  `dev.amneziars.menubar.profiles` -> delete those entries if they want to
  remove the orphaned copies. They may need to unlock the login keychain.
- Do not run `security delete-generic-password` against the real service from
  automation; it can prompt or interact with the real item. The new app never
  touches v1.
- User must re-import each `.conf` once after switching to the stable signing
  identity + `.v2` service; this is expected and prompt-free.
