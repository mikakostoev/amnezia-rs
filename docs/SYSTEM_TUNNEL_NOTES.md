# System tunnel — signing gate recon (this Mac)

Read-only recon for `docs/SYSTEM_TUNNEL_PLAN.md` Step 0. No `sudo`, no
`systemextensionsctl developer on`, no proxy/route changes, no `.conf` read.
Machine: macOS 26.7.3 (25G342) arm64, Xcode 27.3 (27C47) / SDK `macosx27.3`,
Rust 1.98.1, Swift 6.4.4.

## Verdict

- **Today: NO-GO for activation.** 0 codesigning identities, 0 provisioning
  profiles, current `AmneziaRust.app` is ad-hoc (`TeamIdentifier=not set`,
  `app/make-app.sh` uses `codesign --sign -`).
- **Free Personal Team identity: create it (2 min, below) — it is the gate-test
  prerequisite, but expected NOT sufficient on its own** to activate a
  `packet-tunnel-provider-systemextension` on this Mac with SIP on. That
  entitlement is delivered by a portal-issued provisioning profile for a paid
  Developer ID (or Mac App Store) App ID. Evidence below; final proof is the
  30-min gate test described at the end — do not assume either way until its
  exact error is recorded.
- **`systemextensionsctl developer on` is not a workaround.** Per its man page
  it only skips the version check when replacing an installed extension. And
  on this Mac the tool cannot even be queried while SIP is enabled (below).
  Enabling it would mean a Recovery-mode SIP change — owner-only decision,
  excluded by the hard constraints.

## Evidence on this Mac (read-only commands run)

| Check | Result |
|---|---|
| `security find-identity -v -p codesigning` | `0 valid identities found` |
| `security find-certificate -a -c "Apple Development"` | 0 matches |
| `xcodebuild -version` | Xcode 27.3, Build 27C47 |
| `xcrun --show-sdk-path` | `.../Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk` (27.3) — SDK newer than host OS; pin deployment target explicitly |
| Provisioning profiles: `~/Library/MobileDevice/Provisioning Profiles`, `/Library/MobileDevice/…`, `~/Library/Developer/Xcode/UserData/{Provisioning Profiles,ManagedProvisioningProfiles,ProvisioningProfiles}` | none of these dirs exist; `find ~/Library/Developer/Xcode -name "*.provisionprofile"` → none |
| `csrutil status` | System Integrity Protection: **enabled** |
| `systemextensionsctl list` | 4 extensions. Network Extension, `[activated enabled]`: `com.ipvanish.IPVanish.network-extension` (J6DC9F6B59), `com.databridges.privacy.v2RayTun.snextension` (2XZUN9L63Z), `ch.protonvpn.mac.Transparent-Proxy` (J6S6Q257EK). Plus 1 CMIO camera extension `[activated waiting for user]`. → The mechanism works on this Mac for properly signed extensions. |
| `systemextensionsctl developer` (no args) | exit 1, prints only: *"At this time, this tool cannot be used if System Integrity Protection is enabled…"* — **does not print on/off state.** Current developer-mode state is therefore unknown via read-only CLI while SIP is on. |
| `man systemextensionsctl` | `developer [on\|off]`: *"When developer mode is on, this version check is skipped"* (replacement check). Nothing about waiving signing/entitlement policy. Corroborated by `SystemExtensions.h`: with developer mode on, the replacement delegate callback always fires regardless of version. |
| Current repo app | `AmneziaRust.app`: ad-hoc, no Team ID; no `.xcodeproj`, `.entitlements`, `.systemextension` in repo yet |

## SDK headers (Xcode 27.3 / macOS 27.3 SDK)

- `NetworkExtension.framework/Headers` present, incl.
  `NEPacketTunnelProvider.h` (`packetFlow`, `startTunnel…`, `stopTunnel…`),
  `NEPacketTunnelFlow.h` (`readPackets…`/`writePackets…`),
  `NETunnelProviderManager.h`, `NETunnelProviderProtocol.h`
  (`providerBundleIdentifier`, `providerConfiguration`),
  `NEProvider.h` → `+startSystemExtensionMode` (macOS 10.15+).
- **There is no separate `OSSystemExtensionManager.h` in this SDK.** The API
  lives in the single umbrella header
  `SystemExtensions.framework/Versions/A/Headers/SystemExtensions.h`:
  `OSSystemExtensionManager.sharedManager` / `submitRequest:`,
  `OSSystemExtensionRequest.activationRequestForExtension:queue:` (+
  deactivation/properties requests), delegate protocol, error codes
  (`missingEntitlement=2`, `codeSignatureInvalid=8`, `forbiddenBySystemPolicy=10`, …),
  and `NSSystemExtensionUsageDescriptionKey`. The `.tbd` also exports
  `OSSystemExtensionCategoryIdentifierNetworkExtension`.
- Entitlement *strings* do **not** appear in NetworkExtension/SystemExtensions
  headers (grep empty). The provisioning profile, not the headers, is the
  source of truth for entitlement values.

## (b) Exact entitlement — empirical, from installed extensions

Read via `codesign -d --entitlements -` on the staged bundles in
`/Library/SystemExtensions/<uuid>/…` on this Mac (public commercial apps):

Packet-tunnel **system extension**, Developer ID signed (IPVanish):

```text
Authority=Developer ID Application: IPVanish, Inc. (J6DC9F6B59)   (hardened runtime)
com.apple.developer.networking.networkextension = ["packet-tunnel-provider-systemextension"]
com.apple.security.app-sandbox = true
com.apple.security.network.client = true
com.apple.security.network.server = true
com.apple.application-identifier   = J6DC9F6B59.<sysex bundle id>
com.apple.developer.team-identifier = J6DC9F6B59
```

Contrasts on the same disk — the value depends on signing/distribution type:

| Bundle | Entitlement value | Signing authority |
|---|---|---|
| IPVanish `.systemextension` (packet tunnel) | `packet-tunnel-provider-systemextension` | Developer ID Application |
| v2RayTun `.systemextension` (packet tunnel) | `packet-tunnel-provider` (no suffix) | Apple Mac OS Application Signing (App Store); also has `…application-groups` |
| Proton `.systemextension` (app-proxy) | `app-proxy-provider-systemextension` | Developer ID Application |
| `WireGuard.app/Contents/PlugIns/WireGuardNetworkExtension.appex` (app extension, **not** sysex) | `packet-tunnel-provider` | App Store path only on macOS (TN3134) |

Host (parent) app additionally needs, per Apple docs / `TECHNICAL_AUDIT.md`
§4.2 (not empirically readable here — the parent apps of the staged
extensions are not in `/Applications`; verify against the generated profile):

```text
com.apple.developer.system-extension.install = true
com.apple.developer.networking.networkextension = [<value granted by profile>]
```

→ Do not hand-pick the suffix. Use exactly the value in the profile Xcode /
the Developer portal generates for the chosen signing type (Developer ID
sysex ⇒ `packet-tunnel-provider-systemextension`).

## (c) Bundle layout + how activation is submitted

Embedding alone does nothing; the host app must submit an activation request.

```text
AmneziaRust.app/
  Contents/
    MacOS/amnezia-menubar
    Info.plist
    Library/SystemExtensions/                       ← header: "Extensions are bundles
      <sysex-bundle-id>.systemextension/               discovered from …/Contents/Library/SystemExtensions"
        Contents/
          Info.plist       CFBundlePackageType=SYSX
                           CFBundleExecutable=<exe>
                           CFBundleIdentifier=<sysex-bundle-id>   (dir name = this + ".systemextension")
                           NetworkExtension.NEProviderClasses =
                             {"com.apple.networkextension.packet-tunnel": "<SwiftModule>.<ProviderClass>"}
                           NSSystemExtensionUsageDescription="<why VPN needed>"   ← REQUIRED
                           # NEMachServiceName: present in v2RayTun/Proton, absent in IPVanish
                           # packet-tunnel → not universal; add only if template/profile requires
          MacOS/<exe>      same Team ID as host; first call NEProvider.startSystemExtensionMode()
          _CodeSignature/CodeResources
          embedded.provisionprofile   ← present in Developer ID examples, absent in App Store one
          Frameworks/, Resources/     ← optional
```

Observed `NEProviderClasses` on this Mac, e.g.
`{"com.apple.networkextension.packet-tunnel": "com_ipvanish_IPVanish_network_extension.PacketTunnelProvider"}`.
System copies the activated bundle to `/Library/SystemExtensions/<uuid>/…` —
never write there directly. Sign inside-out (Rust static lib → sysex → app),
same Team ID, hardened runtime.

Two independent steps in the host app:

1. **System-extension activation** (early, every launch):
   `OSSystemExtensionManager.shared.submitRequest(OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier:queue:))`
   with a delegate (`requestNeedsUserApproval`, replacement action,
   `didFinishWithResult`, `didFailWithError`). First activation stays pending
   (`activated waiting for user` in `systemextensionsctl list`) until the
   owner approves in System Settings → General → Login Items & Extensions →
   Network Extensions. Quitting the app cancels a pending request; resubmit
   next launch. This is separate from step 2's consent.
2. **Tunnel control**: `NETunnelProviderManager` (load/save preferences with
   `NETunnelProviderProtocol.providerBundleIdentifier = <sysex bundle id>` +
   `providerConfiguration`, then start/stop tunnel). Inside the extension,
   `NEPacketTunnelProvider` drives `packetFlow`.
   Deactivation: `deactivationRequest(...)`; may end in
   `terminated waiting for uninstall on reboot`.

## (a) Does a free Personal Team suffice? Is `developer on` relevant?

- Personal Team gives a free **Apple Development** identity — enough to sign
  and run ordinary apps locally. But the activation above needs a provisioning
  profile carrying `packet-tunnel-provider-systemextension`. Restricted
  Network Extension entitlements are issued by the portal for paid Developer
  ID / Mac App Store App IDs; a Personal Team cannot mint that profile.
  Consistent with all evidence on this disk: every activated NE system
  extension here is Developer ID or App Store signed, none Personal Team
  (see also `TECHNICAL_AUDIT.md` §4.1–4.2, §8 host row: "System Extension на
  этом хосте сегодня — NO-GO").
- `systemextensionsctl developer on`: relevance is only replacement
  version-check skipping (man page + header). It is **not** documented as a
  signing/entitlement waiver, and on this Mac it cannot be run or even queried
  with SIP enabled (`developer` with no args → SIP error, above). Treat the
  plan's "enable developer mode if needed" as **not a $0 fallback**. Turning
  it on would require disabling SIP in Recovery — explicitly out of scope.
- Honest caveat: policy on macOS 26.7.3/Xcode 27.3 can only be settled by the
  gate test below. If a Personal-Team-signed stub sysex reaches
  `activated waiting for user`, the free path is proven and this section gets
  corrected with that evidence.

## Exact 2-minute user steps: free Apple Development identity (owner does this)

GUI + Apple ID sign-in/2FA — the agent cannot do this. No money, do **not**
enroll in the paid program.

1. Open **Xcode** (27.3).
2. Menu **Xcode → Settings…** (⌘,), tab **Accounts**.
3. Bottom-left **+** → **Apple ID…** → sign in with your personal Apple ID,
   complete 2FA. (If prompted to enroll in Apple Developer Program, skip.)
4. Your team appears as **“\<Your Name\> (Personal Team)”**.
5. Click **Manage Certificates…** → bottom-left **+** → **Apple Development**
   → close the dialog. This mints `Apple Development: <email> (<TEAMID>)`
   into the login keychain.
6. Tell the agent **“identity created”**; verify with
   `security find-identity -v -p codesigning` → expect 1 valid identity.

Fallback if the button is missing in this Xcode UI: create a throwaway macOS
app project, in *Signing & Capabilities* select Team = your Personal Team with
automatic signing and build it once — Xcode creates the certificate/profile.
Delete the throwaway project afterwards.

## Gate test after the identity exists (owner present; still no SIP/developer changes)

1. Build a stub `.systemextension` (empty `NEPacketTunnelProvider`,
   drop packets) with the entitlement above, automatic signing =
   Personal Team, embedded at the layout in (c).
2. Submit the activation request from the host app; approve/observe in
   System Settings if prompted.
3. Record the exact outcome: Xcode provisioning error, or sysextd error
   (`missingEntitlement`, `codeSignatureInvalid`, `forbiddenBySystemPolicy`, …).
   - Reaches *waiting for user* → free path works on this Mac; proceed with
     plan Steps 1–3.
   - Refused → gate decision for the owner: **paid Apple Developer Program
     ($99/yr)** for a Developer ID Application certificate + portal profile
     carrying `packet-tunnel-provider-systemextension` (Apple may also require
     a Network Extension entitlement approval request; notarization only if
     distributing to other people's Macs, not for own-Mac use), **or** stay on
     the proxy variant.

## Blockers / unknowns summary

1. No identity, no profile, ad-hoc app today — fixed by the 2-min step above.
2. Likely paid Developer ID needed for the entitlement profile (unproven
   until gate test; evidence strongly against Personal Team sufficiency).
3. Developer-mode state unknown & tool unusable under SIP; not a signing
   waiver per man page; enabling = out-of-scope SIP change.
4. No sysex build/sign pipeline in repo yet (Rust `staticlib` + Swift shim,
   inside-out signing) — plan Steps 1–2, after the gate.
5. Unknown until device test: order of sysex approval vs `NETunnelProviderManager`
   consent prompt; exact profile entitlement set beyond the core key;
   whether Xcode 27 automatic signing for Personal Team strips/refuses the
   Network Extension entitlement (gate test answers this).

## Gate test result (2026-12-29): Personal Team REFUSED Network Extensions

Owner created a free Apple Development identity in Xcode (Personal Team).
Signing itself works after importing the WWDR G3 intermediate
(`AppleWWDRCA-2030.cer` from the Xcode bundle) into the login keychain
with trust (`security add-trusted-cert -r trustRoot`); before that,
codesign failed with "unable to build chain to self-signed root".

Definitive gate test: minimal Xcode project with a system-extension
target (`dev.amneziars.tunnel`, entitlement
`packet-tunnel-provider-systemextension`, automatic signing,
`-allowProvisioningUpdates`) fails with:

> Cannot create a Mac App Development provisioning profile for
> "dev.amneziars.tunnel". Personal development teams, including
> "<owner>", do not support the Network Extensions capability.

So a free Personal Team cannot obtain a profile carrying the packet
tunnel entitlement, on this or any Mac. The system tunnel therefore
requires a paid Apple Developer Program membership ($99/yr): portal
App ID with Network Extensions capability -> Developer ID certificate +
provisioning profiles for app and extension -> embed profiles, sign
with entitlements, submit activation, approve once. Until the owner
decides, the app keeps the proxy fallback path in Full mode.

Also learned: signing the host app with
`com.apple.developer.system-extension.install` but WITHOUT an embedded
provisioning profile makes AMFI kill the app at launch
(launchd spawn error 163) — entitlements are only applied when a
profile is embedded (handled conditionally in
`tunnel/make-system-extension.sh`).
