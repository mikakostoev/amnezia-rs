# Technical Audit — Amnezia Rust Client (macOS)

Версия документа: 1.0 (Stage 0, workflow-аудит)
Дата проверки хоста: 2026-12-29
Статус репозитория на момент аудита: `<repo>` — пустой каталог, не git-репозиторий, кода нет.

> **Главный вывод: CONDITIONAL GO только для ограниченного по времени Stage-0 spike.
> NO-GO для массовой реализации (Stages 1–7) до прохождения Stage-1 gate (раздел 11).**
> Ни один handshake и ни один байт трафика не проверены: реального Premium `.conf`,
> Developer ID и тестового устройства в окружении нет. Все «поддерживается» ниже —
> code-inspected, не wire-tested.

> **Решение владельца (пересмотр после аудита): распространение — GitHub / сборка из исходников,
> НЕ App Store и НЕ обязательный Developer ID в MVP.** Developer ID в ТЗ (§6.3) — это не App Store,
> а Apple-механизм дистрибуции *вне* магазина (без ревью); но для минималистичного MVP он не нужен:
> личная сборка — development/ad-hoc подпись на своей машине, без нотаризации. Ограничение:
> беспроблемная установка на чужих Mac без Developer ID Apple не гарантирует (Gatekeeper quarantine,
> активация sysex может отказать). Публичный one-click релиз — отдельное позднее решение.
> В этой редакции пункты gate/блокеры, требовавшие Developer ID, для MVP **не действуют**;
> нижележащие разделы — исторический аудит, при конфликте приоритет у этого блока.

---

## 1. Резюме решений по компонентам

| Компонент | Решение | Краткое обоснование |
|---|---|---|
| Движок AmneziaWG-RS | **HYBRID: REUSE (vendored fork @ `05b5d99`, v1.0.1) + BUILD патчи** | Upstream HEAD не компилируется; interop не доказан; нужен spike против `amneziawg-go` |
| Строгий парсер Premium `.conf` | **BUILD (clean-room)** | Все три официальных парсера либо lax (Qt), либо GPL-3.0/MPL-2.0 (NE Swift, daemon); ТЗ требует unknown ⇒ error |
| Delivery NE (packet tunnel) | **BUILD (spike на устройстве); System Extension only** | App Extension на macOS — только Mac App Store (TN3134); Developer ID нужен лишь для публичного frictionless релиза, не для MVP |
| Rust bindings / Swift shim | **SHIM** (минимальный Swift неизбежен как fallback; pure-Rust `objc2` — гипотеза для spike) | Подкласс `NEPacketTunnelProvider` из Rust никем публично не доказан |
| Keychain / доставка конфига в extension | **BUILD после device spike**; дизайн — `passwordReference` + Keychain, никогда `providerConfiguration` | Sysex работает в global context, не per-user; поведение `AfterFirstUnlock` до логина неверифицировано |
| UI / Iced | **BUILD** (только main app, никогда в extension) | Iced-аудит в workflow не дал верифицированного результата; нужен отдельный spike границы tokio/smol |
| Packaging / signing / install | **DEFERRED из MVP** | MVP: сборка из исходников / ad-hoc dev-подпись под GitHub; Developer ID + notarization — только если позже понадобится публичный one-click релиз. На хосте: 0 identities, 0 профилей |

### Явно разрешённые противоречия (не замалчиваются)

1. **Движок:** upstream HEAD — NO-GO vs структурное соответствие `amneziawg-go` → vendored
   patched fork, зафиксированный коммит, синтетический interop gate. Никогда не плавающий HEAD.
2. **Парсеры:** engine/Qt lax vs amneziawg-apple NE strict vs ТЗ «unknown ⇒ error» → свой
   парсер, NE-strict плюс строже (дубликаты, on/off, DNS, порт Endpoint).
3. **Форма NE:** WireGuard-apple macOS appex (`packet-tunnel-provider`, sandbox) vs TN3134:
   macOS App Extension = App Store only → **System Extension only**, entitlements appex не копировать.
4. **Суффикс entitlement:** Xcode sysex template/WireGuard = `packet-tunnel-provider` vs Apple docs
   Developer ID = `packet-tunnel-provider-systemextension` → **НЕ РАЗРЕШЕНО**. Источник правды —
   сгенерированный в портале provisioning profile; spike gate.
5. **MTU по умолчанию:** QML/engine 576..65535, engine 1420, Qt 1376/1280, NE 1280 или
   `tunnelOverheadBytes=80`, daemon 1420 → provisional-решение до реального `.conf` + device test (раздел 4.3).
6. **Асинхронность:** ТЗ tokio/Iced vs engine smol-only → Iced/tokio только main app;
   extension — dedicated smol thread, tokio в sysex не тащить.
7. **UDP:** engine hardwired REUSEPORT BSD vs `NWConnection` → сначала BSD `ListenPort=0` +
   excludedRoutes на устройстве; fallback — trait extraction только в `node.rs`.
8. **Лицензии:** engine Apache-2.0 vs amnezia-client/libagw GPL-3.0 (+ MPL-2.0 daemon) →
   vendoring engine с notices, clean-room факты, ноль копирования официального клиента.

---

## 2. Движок: RunaRoo/AmneziaWG-RS

Репозиторий: https://github.com/RunaRoo/AmneziaWG-RS
Зафиксированная точка: `05b5d99`, тег v1.0.1 (2026-12-22, 13 коммитов, 1 автор).
Лицензия: **Apache-2.0** (полный текст в `LICENSE`; в `Cargo.toml` поле `license` отсутствует).
Apache-2.0 разрешает закрытую дистрибуцию при условиях: включить лицензию/notices,
помечать модифицированные файлы (§4b), не использовать товарные знаки (§6), принять AS-IS/no-warranty (§7) — ответственность за crypto-interop ложится на нас.

### 2.1. Состояние upstream (верифицировано в scratch-копии)

- `cargo check` на HEAD **падает**: E0761, дублирующий `src/core/device.rs` vs `device/mod.rs`.
- После удаления stale-файла в scratch: `cargo test --lib --no-default-features --features amnezia` — PASS (15 тестов), но pqc-тесты не компилируются (отсутствуют `tests/pqc_vectors`), `bin/main.rs` содержит `compile_error!` для не-Linux/Windows.
- Нет: interop/roundtrip-тестов AWG, fuzzing, benchmarks, CI (`.github` отсутствует вопреки README/TESTING.md), `Cargo.lock`.
- ML-KEM (pqc) включён по умолчанию и **не нужен** Premium: собирать `--no-default-features --features amnezia`.

**Вывод: upstream как есть — NO-GO. Vendored patched fork после spike — условно да.**

### 2.2. Поддержка параметров AWG 3.1 (code-inspected vs amneziawg-go, NOT wire-tested)

| Параметр | Статус | Комментарий |
|---|---|---|
| Jc | supported | Jc junk-пакетов длиной ∈ [Jmin,Jmax] перед initiation и cookie-retry |
| Jmin/Jmax | supported | Валидация Jmin<=Jmax |
| S1/S2/S3/S4 | supported | Random prepend фиксированных размеров 148/92/64/32 |
| H1–H4 | supported | Случайное значение в диапазоне на initiation; range-check при decode |
| HeaderProtectionKey | supported-in-structure* | 32B; ChaCha20, nonce = первые 12B S-padding; S>=12 enforced. *Interop не тестировался |
| ContentPaddingAddition | **partial** | Нет clamp к udp_window/MTU с учётом S4+32B заголовка — wire-пакет может превысить MTU |
| RandomTrailers | **partial** | Размер trailer по наблюдаемому udp_window (первый handshake — вслепую); decode-правило для Response/Cookie |
| DisableCookies | supported (responder) | Для pure client почти no-op |
| I1–I5 | **partial with bug** | `<b>`,`<t>`,`<r N>` работают; лишний не-go `<c>`; `<rc>`/`<rd>` **недостижимы** (else-if `starts_with('r')` раньше rc/rd в peer.rs:953) → пустой payload; `<d>/<ds>/<dz>` отсутствуют; неизвестные теги **молча дропаются** (go — error) |
| MTU | supported | Default 1420, диапазон 576..65535 |
| DNS | **partial** | Только IpAddr; route-validation (`device/dns.rs`) вызывается только Linux/Windows `up()`, не `Library` — macOS-адаптер обязан сам |
| Address / AllowedIPs | supported | CIDR-векторы; patricia-роутинг + проверка source IP на входе |
| Endpoint | **partial** | Резолвится один раз в `to_socket_addrs().first()`; нет re-resolve/TTL; roaming обновляет после аутентификации |
| PersistentKeepalive | **partial** | Int или диапазон, но диапазон сэмплится **один раз** при создании Peer, не переролливается |
| PrivateKey/PublicKey/PresharedKey | supported | 32B b64, non-all-zero; дубликат PublicKey запрещён; PSK в Noise kdf3 |
| RekeyAfterTime/RekeyTimeout/RejectAfterTime | **partial** | Парсятся (range), сэмплятся один раз при Peer::new |
| KeepaliveTimeout | **missing/dead** | Парсится и хранится, но нигде не читается (grep) |
| MaxHandshakeAttempts | partial | Cookie-retry обходит лимит |
| PostUp/PostDown | **опасно** | Linux/Windows бэкенды исполняют через `sh -c`. Для macOS — **reject на импорте** |
| ListenPort | parsed | Node биндит его; client в NE должен форсить ephemeral |
| ML-KEM keys | extra | Не AWG; feature pqc default-on — отключить |

### 2.3. Архитектура TunDevice и швы

- Trait `TunDevice` (device/mod.rs): `name/mtu/read/write` + `up/down/run_command/protect_endpoint/reload_routes`.
- Бэкенды только Linux (`/dev/net/tun`, shell `ip`/`resolvectl`) и Windows (wintun.dll). macOS-бэкенда нет.
- Crypto/protocol файлы (`noise/cryptography/message/amnezia/routing/peer`) OS от reasonably свободны; `Node<Peer<D>>` generic над `D: TunDevice` — **криптографию переписывать не нужно**.
- Асинхронность: **smol везде, tokio — ноль**. Движок владеет циклом: `Node::start` спавнит UDP-receivers/handshake-workers/tun_reader; `AwgLibrary` дополнительно спавнит smoltcp netstack thread (1ms poll) — в extension желательно обойти через прямой `Node`.
- Прецедент канал-устройства уже есть: `LibraryTunDevice` (library.rs) на smol bounded channels (1024).
- **UDP-шов отсутствует**: `smol::UdpSocket` с REUSEPORT-группами hardcoded в `node.rs` (создание сокетов, `udp_receiver_loop`, `send_udp_packet`). Это единственная точка, требующая fork-патча при fallback на `NWConnection`.
- `dispatch_packet` — единственная точка входа входящих датаграмм; engine сначала пробует plain-WireGuard parse, потом obfuscated (**dual-mode accept**) — для ТЗ «не подменять AWG обычным WG» в client-mode этот путь надо config-gate отключить.
- Секреты: ключи — `Clone + Debug` String/Bytes, zeroize отсутствует (кроме ML-KEM); `ffi/native.rs` uapi() даже эмитит privatekey hex (Windows-only путь — на macOS обязан остаться cfg-excluded).

### 2.4. Предлагаемый macOS-адаптер (не написан, spike)

```text
MacNeTunDevice: TunDevice            (новый код в fork, канал-устройство)
  read()  = recv из smol bounded channel (нужен try-вариант для NEFlow callback)
  write() = send в канал, дренируемый Swift bridge -> NEPacketTunnelFlow.writePackets
  up()/down()/run_command() = no-op Ok (PostUp/PostDown запрещены на импорте)
  protect_endpoint()/reload_routes() = no-op (исключение endpoint делается
                                         Swift-сторонами в NETunnelNetworkSettings
                                         ДО старта движка)
```

Fork-патчи (каждый с тестом): удалить stale `device.rs`; gate бинарей для macOS;
добавить `staticlib` crate-type (сейчас rlib+cdylib); сгенерировать `Cargo.lock`;
фикс порядка CPS else-if (`<rc>/<rd>`) + reject неизвестных I-тегов на load;
clamp ContentPaddingAddition к udp_window с учётом S4+32B;
redact Debug на key/config типах + best-effort zeroize;
config-gate plain-WG dual-accept; контроль ListenPort=0 / workers=1 на сокет/семейство.

---

## 3. Конфигурационный формат Premium

Источники: https://github.com/amnezia-vpn/amnezia-client , https://github.com/amnezia-vpn/libagw
(только факты формата; Gateway API в MVP не реализуется, `libagw` для `.conf` бесполезен и GPL-3.0).

### 3.1. Что известно верифицированно

- Premium-конфиг в приложении — Gateway JSON; `.conf` существует только через
  `v1/native_config` `{config}` с подстановкой `$WIREGUARD_CLIENT_PRIVATE_KEY`, сохраняется как есть в `<country>.conf`.
  Идентичность этой строки тому, что отдаёт https://cp.amnezia.org/ — **неверифицировано** (серверная часть закрыта, handler'а в репозиториях нет).
- Авторитетная in-repo форма: `client/server_scripts/awg/template.conf`; пустые пары ключ=значение при генерации дропаются.
- AWG 3.1 добавляет к базе (Jc,Jmin,Jmax,S1–S4,H1–H4,I1–I5): `HeaderProtectionKey`, `ContentPaddingAddition`,
  `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts`,
  `RandomTrailers`, `DisableCookies` (всего 25 AWG-ключей в `configKeys.h`, маркер версии `awgV3='3.1'`).
- Defaults инсталлятора self-hosted: Jc rand 4..6, Jmin=10, Jmax=50, S1..S4=12, H1..H4=1..4,
  HeaderProtectionKey = свежий 32B, RekeyAfterTime=100-120, RekeyTimeout=3-7, RejectAfterTime=150-180,
  KeepaliveTimeout=5-15, MaxHandshakeAttempts=15-20, RandomTrailers=on, DisableCookies=on,
  ContentPaddingAddition объявлен 10-100, но инсталлятором **никогда не присваивается** (может отсутствовать).
  PersistentKeepalive: `25-35` при AWG3-маркерах, иначе `25`.
- UI-инварианты: H1–H4 попарно различны; `148+S1, 92+S2, 64+S3, 32+S4` попарно различны.
- MTU в шаблоне **отсутствует** (structured-only в официальном клиенте).

### 3.2. Три официальных парсера расходятся

1. **Qt importer** (`importController.cpp`): секциями игнорирует, дубликаты last-wins,
   неизвестные ключи игнорирует, значения не валидирует; Endpoint port default 51820;
   DNS регэкспом только 2×IPv4. **ТЗ-нарушающий.**
2. **Apple NE** (`TunnelConfiguration(fromWgQuickConfig:)`): strict — case-insensitive,
   unknown key ⇒ error, дубликат ⇒ error (кроме Address/DNS/AllowedIPs — concat),
   H/I и AWG3-range параметры хранит **raw strings без валидации**. Но это Swift/GPL-семейство файлов — копировать нельзя.
3. **Desktop daemon**: `.conf` вообще не перепарсивает, собирает JSON из structured-полей Qt-importer'а.

Плюс: Qt-импортер при ошибке логирует полный JSON конфига — **не повторять**.

### 3.3. Спецификация нашего парсера (BUILD, clean-room, hand-written line parser)

- Case-insensitive нормализация ключей/секций (семантика NE); section-aware;
  ровно `[Interface]` + MVP ровно 1 `[Peer]` (строже NE).
- **Reject**: unknown section/key, ключ не в своей секции, ключ вне секции, строка без `=`,
  пустой ключ/значение, NUL/control, файл >64 KiB, неразрешённый `$WIREGUARD_CLIENT_PRIVATE_KEY`,
  PostUp/PostDown и MLKEM-ключи (shell/не-AWG), дубликат **любого** ключа (строже NE-concat).
- Ключи 32B base64 ровно (PrivateKey/PublicKey/PresharedKey/HeaderProtectionKey).
- Числа decimal u16 (Jc/Jmin/Jmax/S1–S4/MTU), reject `-`/hex/`+`; Jmin<=Jmax; MTU 576..65535.
- H1–H4: decimal u32 или `lo-hi`, lo<=hi, уникальность по UI-инвариантам выше.
- AWG3 range-параметры: `^digits(-digits)?$`, lo<=hi. RandomTrailers/DisableCookies — **только on/off**.
- Address/AllowedIPs: валидные CIDR, ≥1, без trailing comma/дублей. DNS: только IP (не search-domain, расхождение с NE — осознанное).
- Endpoint: обязателен `host:port` 1..65535, IPv6 в скобках (provisional: pending реального файла; Qt-default 51820 не принимаем).
- Лексика: blank lines, trim, CRLF, BOM, full-line `#` only; `#` внутри значения — reject кроме I1–I5 (NE truncates at `#` — расхождение задокументировать).
- Ошибки: номер строки + имя ключа + вид ошибки, **никогда значения**.
- Версия: provisional-правило «≥1 AWG3-маркер ⇒ 3.1, pure-2.0 reject» (ТЗ no-downgrade), но
  **не замораживать** до diff с реальным файлом: если Premium дропает пустые AWG3-строки, возможен false-reject.

### 3.4. MTU (provisional)

MTU, отправляемый в `NEPacketTunnelNetworkSettings.mtu`, обязан совпадать с engine MTU
(`mtu` set ⇒ `tunnelOverheadBytes` игнорируется). До реального `.conf`: если MTU отсутствует —
согласованный engine+NE default (кандидат 1280 по NE-семантике macOS), заморозить после device size-теста.

---

## 4. macOS Network Extension: только System Extension

Источники: https://developer.apple.com/documentation/tn3134 ,
https://developer.apple.com/documentation/systemextensions ,
https://developer.apple.com/documentation/networkextension ,
referencе-паттерн https://github.com/wireguard/wireguard-apple (структура, не код для копирования).

### 4.1. Почему System Extension

- TN3134: Packet Tunnel **App Extension на macOS доступен только для Mac App Store**.
  Для прямой дистрибуции — **System Extension** (macOS 10.15+), entitlement
  `packet-tunnel-provider-systemextension`, Developer ID + notarization.
- Раскладка: `App.app/Contents/Library/SystemExtensions/<bundleId>.systemextension/`
  (имя файла == bundle id + `.systemextension`), тот же Team ID, `Info.plist` с
  `NEProviderClasses[com.apple.networkextension.packet-tunnel]`, `NEMachServiceName`,
  **`NSSystemExtensionUsageDescription` обязателен**, исполняемый файл первым делом вызывает
  `NEProvider.startSystemExtensionMode()`.

### 4.2. Entitlements и подпись (поток; точный набор — только с портала)

- Host app: `com.apple.developer.system-extension.install=true` +
  `com.apple.developer.networking.networkextension=[<значение из профиля>]`.
- Sysex: `com.apple.developer.networking.networkextension=[<значение из профиля>]`;
  sandbox/`network.*` — TBD из профиля и устройства, **не копировать appex-набор WireGuard**.
- Противоречие суффикса (`packet-tunnel-provider` vs `packet-tunnel-provider-systemextension`)
  разрешается **только** сгенерированным в Apple Developer portal профилем для Developer ID App ID.
- Подпись: Developer ID Application, hardened runtime ON для app+sysex, secure timestamp,
  без `get-task-allow`, подпись изнутри наружу (Rust artifact → sysex → app), тот же Team ID.
  Sysex **отказывает** в hardened-runtime exceptions (кроме allow-jit non-DEXT) ⇒
  `disable-library-validation` нельзя предполагать доступным: Rust — статически в sysex
  (`staticlib`) или dylib, подписанный тем же Team ID, груз через `@rpath`.
- Нотаризация: `notarytool submit --wait` (altool мёртв с 2023-11-01) → staple →
  verify (`codesign --verify --deep`, `spctl`, `stapler validate`).

### 4.3. Жизненный цикл установки/обновления (верифицировано по докам, не по устройству)

1. Первый запуск: `OSSystemExtensionManager.submitRequest(activationRequest)` **рано, при каждом запуске**.
2. Если не approved: `requestNeedsUserApproval` → pending в System Settings
   (`systemextensionsctl list` = `activated waiting for user`; `propertiesRequest.isAwaitingUserApproval` macOS 12+).
   Выход из приложения отменяет pending — resubmit при следующем запуске. Это **отдельно** от consent `NETunnelProviderManager`.
3. Обновление: **бампать обе** `CFBundleVersion` и `CFBundleShortVersionString` sysex каждый релиз,
   иначе delegate `actionForReplacingExtension` не вызовется и старый движок молча продолжит работу.
   Политика: `.replace`; возможен `.willCompleteAfterReboot`.
4. Удаление приложения удаляет sysex; `deactivationRequest` может требовать reboot и старый
   extension может ещё выглядеть рабочим (`terminated waiting for uninstall on reboot`) — UI обязан честно показывать pending-состояния.
5. Ошибки для поддержки: `missingEntitlement`, `codeSignatureInvalid`, `validationFailed`,
   `forbiddenBySystemPolicy`, `requestCanceled`, `duplicateExtensionIdentifier`, `extensionNotFound`.

### 4.4. Runtime API (что реально нужно)

- `startTunnel`: получить конфиг → построить `NEPacketTunnelNetworkSettings` → `setTunnelNetworkSettings`
  должен завершиться **до** `completionHandler(nil)` (WireGuard отмечает 5s-timeout workaround; в shim нужен свой timeout).
- Settings: `NEIPv4Settings`/`NEIPv6Settings` (addresses+subnet masks/prefix lengths, included/excluded routes),
  `NEDNSSettings` servers + `matchDomains=['']` только если DNS в туннеле по конфигу,
  `mtu` или `tunnelOverheadBytes`. Endpoint IP — **явно** в excludedRoutes (belt-and-braces; система и так авто-исключает сервер, но не полагаемся).
  Политики `includeAllNetworks` / `enforceRoutes` — решить явно и протестировать обе на устройстве.
- `NEPacketTunnelFlow`: `readPackets` цикл (re-arm каждый callback, один outstanding), `writePackets` (BOOL=false семантика — device TBD).
- `stopTunnel(with:)` / `cancelTunnelWithError` / `sleep`/`wake` (MVP — noop), путь сети — `NWPathMonitor` (только если устройство покажет stall).
- Статистики в NE SDK **нет**: считаем сами (rx/tx/handshake-age), отдаём pull-моделью через `handleAppMessage`/`sendProviderMessage`. На это нельзя полагаться в UI как на push.
- `NEHotspot*` не нужен. Параллельно активен только один enterprise VPN.

### 4.5. Неверифицированно на устройстве (load-bearing unknowns)

Порядок sysex-approval vs NETunnelProviderManager prompt; точный entitlement-набор;
BEHAVIOUR kill-9/crash/replace для остатков маршрутов/DNS (гарантии в доках не найдено;
WireGuard macOS делает `exit(0)` hack под Apple bug — не копировать без device evidence);
backpressure `writePackets` при false; пакеты > MTU от NEFlow; sleep/wake и смена сети;
cleanup маршрутов после crash. **Требуется Developer ID + физический Mac.**

---

## 5. Packet path (предлагаемый, не реализован)

```text
MAIN APP (Iced/tokio)
  loadAllFromPreferences + submitRequest(activation) рано при каждом запуске
  NETunnelProviderManager: save/start/stop (отдельный VPN consent)
        │
EXTENSION PROCESS (Swift sysex)
  main: NEProvider.startSystemExtensionMode() -> dispatchMain()
  PacketTunnelProvider.startTunnel(options)
    -> Keychain fetch по passwordReference
    -> Rust FFI ne_start(configBytes)          // ДО setTunnelNetworkSettings
    -> NETunnelNetworkSettings{Address, AllowedIPs-routes, excludedRoutes=[endpoint],
                               DNS{matchDomains=['']}, mtu}
    -> setTunnelNetworkSettings (timeout в shim) -> completion(nil)
        │
RUST EXTENSION THREAD (dedicated std thread, smol::block_on)
  Node<MacNeTunDevice>::start
        │
OUTBOUND: utun -> NEPacketTunnelFlow.readPackets (re-arm, thread-safe)
  -> Swift -> FFI ne_send_ip_packet (TRY, никогда не блокировать NEFlow callback;
     bounded channel, drop+counter при переполнении — политика TBD на устройстве)
  -> MacNeTunDevice.write -> Peer outbound (AllowedIPs lookup, NoiseIK encrypt,
     amnezia: Jc pre-initiation, S1–S4 pads, H1–H4, HeaderProtection ChaCha20,
     ContentPaddingAddition в plaintext, RandomTrailers, I-CPS pre-initiation)
  -> Node::send_udp_packet -> UDP transport (см. ниже)
INBOUND: UDP recv -> Node::dispatch_packet(raw, sender)   // единственная точка входа;
     // fork ОБЯЗАН config-gate отключить plain-WG dual-accept для client mode
  -> amnezia decode -> NoiseIK/cookie/replay2048 -> Peer decrypt
  -> MacNeTunDevice канал -> Swift callback
  -> NEPacketTunnelFlow.writePackets([IP], of: family по первому полубайту)
stopTunnel -> cancel -> FFI ne_stop -> Node shutdown -> join thread
sleep/wake: NEProvider hooks, MVP noop
```

**UDP transport — два стейджа:**

- **Stage A (сначала):** BSD `smol::UdpSocket` из коробки с fork-настройками:
  `ListenPort=None/0` (ephemeral), 1 сокет на семейство, без REUSEPORT-группы;
  выход наружу обеспечивает excludedRoutes endpoint'а. Проверка — packet capture на устройстве.
- **Stage B (fallback при loop/blackhole):** extract `trait UdpTransport { send_to, recv }`
  **только в `node.rs`**; Swift создаёт `NWConnection` (UDP) в provider,
  `dataReceived -> FFI on_udp_datagram -> Node::dispatch`; Rust send → Swift callback → `NWConnection.send`.
  Crypto/peer/amnezia не трогаем.

Никаких `sudo`, `wg-quick`, `awg-quick`, shell-`ip`, `resolvectl` нигде.

---

## 6. Config/secrets path (без plaintext и логов)

```text
1. Пользователь скачивает .conf с https://cp.amnezia.org/
2. Main app: strict parser in-memory. Ошибка -> UI line+key+kind ONLY (значения не эхоим).
3. OK -> одна Keychain-запись = канонические байты .conf
   (item generic password, AfterFirstUnlockThisDeviceOnly, Synchronizable=false;
    access group / SecAccess ACL — по outcome device spike)
4. NETunnelProviderProtocol.passwordReference = persistent ref на запись;
   providerConfiguration = ТОЛЬКО non-secret {configId, schemaVersion, uidScope}
5. Extension startTunnel: passwordReference -> SecItemCopyMatching -> Data
   -> FFI ne_start(Data) -> Rust RE-PARSE тем же strict парсером (defence in depth)
   -> Node; буфер дропнуть/zeroize best-effort после парсинга
6. Переимпорт: delete+replace Keychain item, restart туннеля (hot reload в MVP нет);
   orphan cleanup при loadAllFromPreferences (ref пропал -> удалить manager)
```

Запрещено: секреты в `providerConfiguration` (WireGuard legacy так делал и мигрировал оттуда),
в `serverAddress`, в start options, в App Group файлах открытым текстом, в логах,
в `stats.{device}.txt` движка (в NE-устройстве отключить), в JSON через FFI.

Логи в extension: только счётчики/handshake-age/семейство endpoint'а через FFI callback в `os_log`.

**Открытый load-bearing вопрос:** sysex работает в global context (не per-user).
Сможет ли запись, созданная приложением (`AfterFirstUnlockThisDeviceOnly`), читаться sysex
до разблокировки / при fast-switch / при другом пользователе? WireGuard macOS решает через
`SecAccessCreate` ACL на trusted applications (appex+main), iOS — через app-group access group;
для `.systemextension` **неверифицировано**. Spike обязан протестировать обе модели
(ACL vs `keychain-access-groups` на обоих бинарях, `kSecAttrAccessGroup`) и logout/fast-switch.
Fallback-класс доступности (`...WhenUnlocked...`) — документированный tradeoff, не молчаливый.

---

## 7. Rust-only vs минимальный Swift

### 7.1. Что точно только Rust (app сторона — верифицировано по поверхности API)

`NETunnelProviderManager`/`NETunnelProviderProtocol` (load/save/start/stop/status),
Keychain (`security-framework`), settings-конструирование (`NEPacketTunnelNetworkSettings`…),
`OSSystemExtensionManager` (~50 строк hand-written `extern_class`; крейта `objc2-system-extension` не существует),
`rfd` для file dialog, tray через `tray-icon`+`muda`/`objc2-app-kit` (у Iced своего menu-bar extra нет — это gap, закрывается tray-крейтами событийным каналом в Iced-сообщение).

### 7.2. Provider: механизм есть, интеграция не доказана

`objc2` `define_class!` умеет подклассить `NEPacketTunnelProvider` с ivars и override
`startTunnel/stopTunnel/handleAppMessage/sleep/wake`. Но публично доказанного примера нет, и висят вопросы:

- регистрация класса (`ClassType::class()`) **до** того, как `nesessionmanager` найдёт его по строке `NEProviderClasses` (имя без модуля?);
- что делает `NEProvider.startSystemExtensionMode()` в `main()` `.systemextension`-бинаря: входит в runloop или возвращается (header не документирует) — нужен fallback `dispatch_main()`/`CFRunLoopRun`.

**Spike-1:** минимальный signed `.systemextension` на чистом Rust: `define_class` provider,
`main()` регистрирует класс + `startSystemExtensionMode()`, `startTunnel` применяет только dummy settings и эхоит пакеты.
PASS = интерфейс появился и трафик эхоится. FAIL после name/registration/runloop фиксов ⇒ fallback ниже, решение зафиксировать письменно **до** массовой реализации.

### 7.3. Fallback: тонкий ObjC/Swift shim (~250 строк, доказанный паттерн shadowvpn-ios)

Только: sysex `main` (`startSystemExtensionMode` + `dispatch_main`), `PacketTunnelProvider`
(start/stop/sleep/wake/handleAppMessage, settings, один outstanding `readPackets`, epoch против stale completions,
egress `writePackets`), app-сторона (`OSSystemExtension` delegate + `NETunnelProviderManager` glue).
Rust `staticlib` C ABI: `awg_start(ctx, write_cb, cfg)`, `awg_ingest(ptr,len,af) -> 0/-EAGAIN`,
`awg_stop_blocking()`, `awg_stats()`, log-callback. Всё остальное (парсер, движок, роутинг, junk, таймеры) — Rust.

Правила моста в обоих вариантах:

- ingress: один outstanding read; на completion синхронно ingest всех `(NSData, NSNumber)`, re-arm сразу; bounded channel (~1024), при переполнении drop+counter (drop inner IP восстанавливаем);
- egress: Rust pump коалесцирует батчи (до 32–64 или ~1ms) в один FFI-вызов с дескрипторами `{ptr,len,af}`, указатели валидны только на время синхронного вызова; per-packet v1 допустим для MVP;
- writer-context освобождается shim'ом **только после** `awg_stop_blocking()` join'а egress task (use-after-free порядок из shadowvpn);
- **каждый** IMP/C callback обёрнут в `catch_unwind` (objc2 IMP — `extern "C-unwind"` без обёртки): паника ⇒ NSError completion / drop-counter, никогда unwind в NE. Для extension-профиля рассмотреть `panic=abort`;
- ivars provider'а — `Mutex`/atomics/channels, никаких `RefCell` через потоки; `Retained<...>::Send/Sync` ассертить в spike;
- runtime в extension выбирается по API движка (smol, см. раздел 2.3) — **не** tokio; приложение Iced живёт на своём executor'е отдельно. Мост между ними — только вышеописанные каналы/`NETunnelProviderManager`, executor через границу процесса не ходит.

### 7.4. Версии крейтов для пина в Cargo.lock при реализации (переверифицировать на момент Stage 1)

`iced 0.14.0 / iced_winit 0.14.1`, `objc2 0.6.5`, `objc2-{foundation,network-extension,app-kit} 0.3.2`,
`block2 0.6.2`, `security-framework 3.7.0` (фичи DataProtection keychain), `rfd 0.18.0`,
`tray-icon 0.29.0`/`muda 0.22`. `objc2-network-extension` покрывает менеджер и settings, но не всё:
`NWPathMonitor` не забинден (нужен hand C FFI или shim), NEFlow Send/Sync не доказан.

---

## 8. UI (Iced) — границы

- BUILD только в main app. `iced::daemon()` (без окна по умолчанию, живёт после закрытия окна) + `window::open` по действию из tray.
- Tray: `tray-icon`+`muda` (NSStatusItem) создаётся на главном потоке после инициализации NSApplication winit'ом; события форвардятся в Iced `Subscription`/channel. Риск конфликта activation policy winit vs `LSUIElement` — проверить на устройстве.
- Import flow: `rfd` async `pick_file` в `Task` ⇒ strict parser ⇒ typed error в UI (line+key) ⇒ Keychain ⇒ manager save ⇒ start.
- Статус VPN: поллинг `NEVPNConnection.status` через Subscription (KVO-binding не доказан), статистика — pull через `handleAppMessage` (приложение может не работать — не полагаться как на push).
- Sysex-approval UX: состояния pending/denied/willCompleteAfterReboot показаны честно, deep-link в System Settings (имя панели зависит от версии macOS — device TBD). Никакого спама resubmit.
- Gateway API / авторизации / `vpn://` в MVP нет (раздел 10 ТЗ).

---

## 9. Локальное окружение (верифицировано read-only)

| Что | Значение |
|---|---|
| Хосты | macOS 26.7.3 arm64 (M2), `rustc/cargo 1.98.1` stable `aarch64-apple-darwin`, rustup 1.29.0, clippy/rustfmt/rust-analyzer |
| Xcode | Полный Xcode 27.3 активен (SDK macosx27.3) + CLT 26.5 установлен неактивным; Swift 6.4.4, Apple clang 21 via xcrun; xcodegen 2.46.0, git 2.56.0 |
| Отсутствует | x86_64 rust std (добавляется `rustup target add x86_64-apple-darwin`, нужен network), cargo-audit/deny/nextest, **0 valid codesigning identities, 0 provisioning profiles, нет ASC/notary credentials** |
| Buildable здесь | `aarch64-apple-darwin` — да. universal2 через lipo возможен после target add; Rosetta2 выполняет x86_64 — smoke-test реален |
| Риски хоста | SDK 27.3 при хосте 26.7.3 → пинить `MACOSX_DEPLOYMENT_TARGET` явно; Homebrew clang в PATH шадовит Apple clang → пинить `DEVELOPER_DIR`/`CC` через `xcrun`; SIP on, `systemextensionsctl developer on` недоступен; на хосте уже включены чужие NE sysex (Proton/IPVanish/v2RayTun) — учитывать при device-тестах |

**Вывод: pure-Rust Stage 0/1 на arm64 — GO. Подписанный/нотаризованный/установленный
System Extension на этом хосте сегодня — NO-GO** (нет Developer ID cert, профиля и credentials).

Минимальная macOS: **12.0 provisional** (sysex ≥10.15; `propertiesRequest` ≥12; WireGuard mac deployment target = 12.0).
Собираемость таргетом 12.0 с Xcode 27.3 / Rust 1.98 и рантайм на macOS 12–14 **неверифицированы**.
Поднимать пол до 13/14 — только явно, если toolchain/устройство вынудит; обещать 12 в MVP-критериях до device-теста нельзя.

---

## 10. Риски (ранжировано)

1. **Нет interop-доказательства.** Совместимость AWG 3.1 на проводе (HeaderProtectionKey,
   ContentPaddingAddition, RandomTrailers-udp_window на первом handshake, CPS-теги, размеры сообщений)
   против реальных Premium-серверов и `amneziawg-go` — только code-inspected. Расхождение =
   handshake fail или fingerprintable.
2. **NE sysex unknowns — load-bearing:** entitlement-суффикс/набор, BSD-UDP bypass vs loop в utun,
   Keychain из global context до логина, smol/kqueue+REUSEPORT в sysex, NEFlow > MTU,
   порядок approval-промптов, cleanup маршрутов после crash. Всё — Developer ID + устройство.
3. **Upstream HEAD не компилируется**, +10k строк неревьюнутого single-author rewrite, нет CI/lock/bench/fuzz,
   доки заявляют несуществующий CI → скрытые регрессии. Pin, vendor, lockfile, license audit обязательны.
4. **Premium-эмиссия закрыта** (`v1/native_config` handler'а нет в репозиториях): parser по шаблону может
   false-reject реальные файлы (нет MTU, нет ContentPaddingAddition, hostname endpoint, диапазоны).
   Имена secret'ов в логе — см. раздел 3. Gear strictness vs usability гейтится реальным anonymized sample.
5. **AWG fidelity gaps даже при живом handshake:** CPS `<rc>/<rd>` мёртв, `<c>` лишний,
   unknown-I молча дропается, таймеры сэмплятся один раз, KeepaliveTimeout мёртв,
   cookie-retry обходит MaxHandshakeAttempts, ContentPaddingAddition может превысить MTU —
   деградация censorship-resistance.
6. **Endpoint:** резолвится один раз, первый результат resolver'а (не та семья / stale / leak);
   Qt default port 51820 vs AWG 55424; re-resolve на старте в NE. Provisional IP-literal+required-port может отклонить реальные hostname-конфиги.
7. **Секреты в движке:** Debug/Clone ключей, нет zeroize, JSON/C-string FFI пути, stats-file записи — патчить до закрытой дистрибуции.
8. **MTU triple-default** (1420/1280/overhead-80/Qt 1376) молча меняет fragmentation/path на macOS.
9. **Семейные баги официальных путей** (desktop `isIpv6=false` для custom AllowedIPs, hardcoded `fd58:baa6:dead::1`, NE clamp v6 /120) — не реплицировать; MVP IPv4-first, но v6 CIDR валидировать строго; claims про IPv6 без device-теста запрещены.
10. **GPL-3.0/MPL-2.0 контаминация** при любом копировании официального кода; Apache AS-IS сдвиг liability.

---

## 11. Stage-1 gate (все пункты обязательны до массовой реализации)

- [ ] **Fork hygiene:** vendored pin `05b5d99` собирается на macOS (`--no-default-features --features amnezia`, staticlib+rlib, бинари gated), stale `device.rs` удалён, `Cargo.lock` сгенерирован+закоммичен, license audit (`cargo-about`) записан.
- [ ] **Engine interop PASS:** synthetic AWG 3.1 suite против `amneziawg-go` сервера (loopback) — handshake+ping в обе стороны, покрыты S1–S4, H1–H4 single+range, Jc/Jmin/Jmax, I1–I5 `<b/t/r/rc/rd>` (`<c>` — expected-fail документирован), HeaderProtectionKey on/off, ContentPaddingAddition, RandomTrailers on/off, DisableCookies, PSK, PersistentKeepalive range, Rekey ranges; pre-handshake датаграммы захвачены и ассертятся. Провалы чинить в fork **с тестами** или waive с fingerprint-risk нотой.
- [ ] **TunDevice seam proof (без NE):** loopback канал-устройство двигает IP в обе стороны через `Node<Peer>` в Rust-тесте.
- [ ] **Parser spec заморожен:** golden-тесты по `template.conf` (REDACTED) + каждый reject-кейс; ошибки не эхоят значения; решения по версии/MTU/endpoint/DNS/`#` либо заморожены по real sample diff, либо подписан provisional waiver с false-reject риском.
- [ ] **Sysex spike PASS на устройстве (MVP — локальная dev/ad-hoc подпись):** app+sysex install+approval+start/stop+update-replace+uninstall наблюдены. Entitlement-профиль с портала и нотаризация обязательны только для публичного GitHub-релиза, не для личной сборки.
- [ ] **Keychain sysex PASS:** extension (global context) читает item приложения через logout/fast-switch (или принятый документированный tradeoff класса доступности).
- [ ] **UDP transport решён на устройстве:** BSD (ListenPort=0, 1 сокет/семейство, excludedRoutes) трафик идёт вне туннеля (capture) **или** собран NWConnection-fallback с замером.
- [ ] **Secrets hygiene:** Debug отредактированы, zeroize best-effort, секретов нет в логах/FFI/stats-files (grep-верифицировано), PostUp/PostDown/shell-пути недостижимы на macOS build.
- [ ] **macOS floor подтверждён** собираемостью выбранным toolchain'ом (12.0 provisional) и observed NEFlow packet-size/MTU на устройстве.
- [ ] **Iced boundary spike:** Iced/tokio lifecycle main app + ранний sysex submit сосуществуют; ни один executor не протекает в sysex, кроме dedicated smol thread.

### Немедленный timeboxed spike (~1–2 недели, оценка, не замер)

- Дни 1–2: fork hygiene + скелет strict parser + golden tests.
- Дни 3–5: interop harness vs `amneziawg-go` по всем параметрам; решения по CPS/CPA/timer патчам.
- Дни 6–8: `MacNeTunDevice` channel loopback без Apple-устройства + минимальный FFI.
- Дни 9–10: Developer ID sysex skeleton: ответ профиля по entitlement, install/approve/start, Keychain read из global context, BSD-UDP-vs-loop capture, MTU/NEFlow size probe.

**Stop/pivot критерии:** interop не чинится без переписывания крипты → boringtun-port vs Go-waiver (нужен waiver ТЗ);
BSD и NWConnection оба мертвы → BLOCKED, re-audit; Keychain-unlock невозможен → re-scope threat model/UX до любого билда.

### Порядок после gate (Stages 1–7 по ТЗ, с поправками аудита)

1. **Stage 1 Foundation:** workspace (упрощённая структура раздела 12), vendored engine, strict parser crate с golden tests, secret-типы, smol-runtime скелет extension.
2. **Stage 2 Engine hardening:** interop suite в CI, фиксы CPS/CPA/таймеров/endpoint, gate plain-WG-accept, контроли ListenPort/workers.
3. **Stage 3 NE System Extension:** Swift provider+settings+NEFlow bridge, `MacNeTunDevice`, stats/log/uninstall-состояния на устройстве.
4. **Stage 4 Transport final:** BSD vs NWConnection `UdpTransport`, политика re-resolve при смене пути/роуминге.
5. **Stage 5 Keychain+config lifecycle:** import/update/delete/orphan-cleanup, multi-user UID scoping, rotation-restart.
6. **Stage 6 Iced main app:** import UX/ошибки, список туннелей/start/stop, sysex-approval UX. Без Gateway/auth.
7. **Stage 7 Packaging:** профили, hardened runtime, notarize+staple, update-replace, license notices (Apache §4b/§6), redacted log audit, release candidate на чистых Mac и floor-версиях macOS.

MVP scope guard сквозной: single peer, IPv4-first, no hot-reload, нет split-tunnel UI сверх AllowedIPs конфига,
нет PostUp/ML-KEM/hostname-DNS до evidence с реального сэмпла.

---

## 12. Структура репозитория после аудита

Структура ТЗ (раздел 9) разрешает изменение после аудита. Границы крейтов должны следовать
реальному шву (Iced app ≠ sysex; engine FFI-шов ещё не заморожен spike'ом), поэтому Stage 1 —
**упрощённый скелет из 3 крейтов**, механически делимый позже:

```text
Cargo.toml                     # workspace, pin toolchain
rust-toolchain.toml            # 1.98.1 (явно; есть и stable, и explicit — не дрейфить)
crates/
  amnezia-config/              # strict .conf parser + модели + redacted secret-типы
  amnezia-app/                 # Iced бинарь: UI, Keychain, NETunnelProviderManager,
                               # OSSystemExtension активация (тонкий platform FFI модуль)
  amnezia-tunnel-ffi/          # Rust staticlib C ABI для sysex (ne_start/ne_stop/ingest/stats)
  vendor/amneziawg-rs/         # pinned 05b5d99 fork с патчами (или git-зависимость с rev=)
macos/
  app.entitlements  sysex.entitlements  Info.plists
  provider/                    # Swift/ObjC shim (только если spike-1 pure-Rust провалится)
  packaging/                   # скрипт inside-out signing + notarytool + staple + verify
tests/fixtures/                # REDACTED golden .conf (только после реального сэмпла — см. раздел 13)
docs/TECHNICAL_AUDIT.md        # этот документ
```

`git init` — только на implementation фазе; `.gitignore`: `target/`, `*.mobileprovision`,
signing-секреты, **реальные `.conf` никогда не коммитить** (импорт по пути файла в рантайме).

---

## 13. Что нужно от пользователя (без этого gate не пройти)

### (a) Реальный обезличенный Premium `.conf` — ПРЕДОСТАВИТЬ
Заредачить только значения `PrivateKey`/`PublicKey`/`PresharedKey`/`HeaderProtectionKey`,
сохранить имена ключей, порядок и остальные значения как есть. Нужно, чтобы заморозить:
точный набор ключей и порядок, наличие MTU, форму DNS, Address (один v4 /32 vs v6/multiple),
AllowedIPs, Endpoint (hostname vs IP, порт — 55424?), PersistentKeepalive (single vs range),
I1–I5 (композиция тегов `<rc>/<rd>/<c>/<d>`?), ContentPaddingAddition, RandomTrailers/DisableCookies,
ListenPort, число `[Peer]`, окончания строк/комментарии/inline-`#`.
Без него парсер — provisional по шаблону; **claim Premium compatibility запрещён**.

### (b) Developer ID + устройство — ПРЕДОСТАВИТЬ
Платный Apple Developer account (Team ID, портал для App ID app+sysex и профилей),
физический Mac(и) включая floor-версию macOS для тестов sysex approval / Keychain global context /
UDP bypass / нотаризации, решение по собственным Bundle ID / App Group / имени продукта
(без товарных знаков WireGuard/AmneziaWG в брендинге).

### (c) Engine spike — инженерная работа, не пользователь
Synthetic AWG 3.1 interop vs `amneziawg-go` (все параметры выше), `MacNeTunDevice` loopback,
верификация fork-патчей, поведение RandomTrailers udp_window на первом handshake,
корректность CPA clamp, ожидания сервера по CookieReply.
До запуска spike'а каждое «supported» в разделе 2.2 = только code-inspected.

### (d) Пробелы evidence
Синтез workflow видел обрезанный ввод по NE-аудиту (finding 1e обрезан); Iced/tokio-детали,
Security.framework FFI-прецеденты и UI-аудит не верифицированы — трактовать UI как BUILD-unverified
(gate пункт 10). Продуктовые решения: floor macOS 12.0 provisional; retention логов/статистики;
ожидания full-vs-split AllowedIPs.

---

## Приложение A. Ссылки на источники

- Движок: https://github.com/RunaRoo/AmneziaWG-RS (pin `05b5d99` v1.0.1, Apache-2.0)
- Эталон AWG: https://github.com/amnezia-vpn/amneziawg-go (`device/obf.go`, `send.go`, `receive.go`)
- Альтернативы при провале interop: WireSock boringtun fork (BSD-3; только S/H/J документированы), amneziawg-go (MIT, Go — нужен waiver ТЗ)
- Формат Premium: https://github.com/amnezia-vpn/amnezia-client (`client/server_scripts/awg/template.conf`, `configKeys.h`, `protocolConstants.h`, `importController.cpp`), https://github.com/amnezia-vpn/libagw (только Gateway transport, GPL-3.0)
- macOS NE: https://developer.apple.com/documentation/tn3134 , https://developer.apple.com/documentation/systemextensions , https://developer.apple.com/documentation/networkextension , https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution
- Reference-паттерны (структура, не код): https://github.com/wireguard/wireguard-apple (macOS appex ≠ sysex), shadowvpn-ios (Swift engine bridge shape)
- Личный кабинет: https://cp.amnezia.org/

*Handshake не тестировался. Трафик не тестировался. Это аудит, а не реализация.*
