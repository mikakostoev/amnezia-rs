# Audit — amnezia-cloak and amneziawg-go (external references)

Дата: 2026-12-28 (host context; см. `docs/SYSTEM_TUNNEL_NOTES.md`).
Цель: разобрать два внешних проекта как **справочники** для новой архитектуры
(Rust menubar/client + root Rust LaunchDaemon helper через launchd + macOS utun
через `PF_SYSTEM` control socket + vendored `vendor/amneziawg-rs`), а не как
код для копирования.

Ограничения соблюдены: `sudo` и интерактивные команды не запускались, системные
сетевые настройки не менялись, реальные `.conf` с диска не читались и не
печатались. Оба репозитория склонированы только в `/tmp`:
- `/tmp/audit-amnezia-cloak` — `maloyan/amnezia-cloak`, HEAD `73ee695a2bdf549f3aae4ea16bba8095d3cf7c25`
  (2026-04-25, shallow clone: 1 commit).
- `/tmp/audit-amneziawg-go` — `amnezia-vpn/amneziawg-go`, HEAD
  `1015ffbe5c7c17b1911521bdd9c8f63b8bfc5c11`, tag `v3.1.20261221`
  (2026-11-11, shallow clone: 1 commit).
- Дополнительно для проверки того, что запускает cloak: `/tmp/audit-amneziawg-tools`
  — `amnezia-vpn/amneziawg-tools`, HEAD `ee0f0a9aa34ff0a0da4b3433b9512781cfe02843`.
  В репозиторий ничего из этих исходников не копировалось.

> Главный вывод по обоим проектам: **ни один из них не реализует нужную нам
> модель privileged helper через launchd и не содержит реализации utun на Rust.**
> `amnezia-cloak` — Swift + shell-обёртка над Go/C/bins через `NOPASSWD` sudoers,
> без launchd, без Network Extension, без kill switch и без восстановления DNS
> после сбоя. `amneziawg-go` — MIT-референс протокола AWG 3.1 и macOS utun
> syscall-последовательности (utun создаётся через `AF_SYSTEM`/`com.apple.net.utun_control`),
> но в нём нет routing/DNS/firewall/launchd/helper-модели вообще. Оба проекта
> можно использовать как справочники фактов и как oracle для interop-тестов;
> копировать их привилегированную/сетевую архитектуру — **NO-GO**.

---

## 1. Краткий вердикт и таблица пригодности

| Проект | Язык / лицензия | Что это на самом деле | Referenceable для нас | Не referenceable / NO-GO |
|---|---|---|---|---|
| `amnezia-cloak` `73ee695` | **Swift** (SPM, Swift tools 5.9, macOS 11+), bash helper, Perl patch script, **не Rust**. Go/C появляются только как внешние бинарники, собираемые в release workflow из `amneziawg-go` и `amneziawg-tools`. | Menubar-клиент без Network Extension: UI на Swift вызывает `/usr/local/sbin/awg-helper` через `sudo -n`; helper запускает `awg-quick` от root; `awg-quick` запускает `amneziawg-go`, который и создаёт `utun`. | MIT-идеи: формат `vpn://` (qCompress/base64url/JSON) в `Sources/AmneziaCloakCore/VPNURL.swift`; валидация имени `TunnelName.swift`; preflight + штамп версии helper'а `Installer.swift`; UX меню/импорта/ошибок; идея разделения привилегированных глаголов на arg-vector. | Sudoers `NOPASSWD` + shell-helper + `awg-quick` от root; `PostUp`/`PreUp` исполняются через `eval` от root; нет kill switch; DNS меняется глобально через `networksetup` без персистентного backup; секреты показываются в UI/могут попасть в stderr; нет launchd/SMAppService; нет восстановления после crash/sleep; GPL-бинарники в DMG без notices/source-offer; unpinned build. |
| `amneziawg-go` `1015ffbe` / `v3.1.20261221` | **Go** (module `github.com/amnezia-vpn/amneziawg-go/v3`, go 1.25), лицензия MIT (`LICENSE`, SPDX MIT в файлах). **Не Rust.** | Пользовательский AWG-демон: создаёт `utun` на macOS, слушает UAPI unix-socket, реализует AWG 3.1/relay. Запускается как root (обычно из `awg-quick`), сам демонизируется через re-exec с унаследованными fd 3/4. | MIT-референс: macOS `tun/tun_darwin.go` (AF_SYSTEM/SYSPROTO_CONTROL, `com.apple.net.utun_control`, 4-байтовый AF-заголовок read/write, MTU ioctl, AF_ROUTE events); UAPI-имена и валидация параметров в `device/uapi.go`; семантика AWG 3.1 (`device/obf*.go`, `receive.go`, `send.go`, `timers.go`); использовать как Go-сервер/oracle для synthetic interop-тестов. | Нет launchd/plist/SMAppService/helper-модели; нет routing, DNS, firewall, kill switch; UAPI-сокет только root 0600; `IpcGet` отдаёт ключи (private/preshared/header-protection) hex-ом; нет zeroize; демонизация и завершение по удалению socket — не наша модель; тесты не покрывают HeaderProtection/ContentPadding/RandomTrailers/DisableCookies/I-теги; README отстаёт от кода (`d/ds/dz` не описаны). |

Итог для нашей архитектуры: **LaunchDaemon/plist, root Rust helper, Unix-socket IPC
с правами/аудитом, PID/state файлы, sleep/wake-recovery, DNS restore, kill switch,
PF_SYSTEM utun в Rust — этого нет ни в одном из проектов; проектируем сами.**
Оба проекта полезны только как источник проверенных фактов протокола/OS и UX-идей
(MIT позволяет идеи/код, но копировать код не требуется и не планируется).

---

## 2. `amnezia-cloak` — детальный разбор

### 2.1. Состав и лицензия

- Лицензия приложения: **MIT**, `LICENSE` (Copyright 2026 Narek Maloyan).
- `Package.swift`: products `AmneziaCloak` (executable) и `AmneziaCloakCore` (library),
  platform `.macOS(.v11)`, Swift tools 5.9, zero SPM dependencies.
- Исходники (по `wc -l`):
  - `Sources/AmneziaCloakCore/Paths.swift` (17), `Shell.swift` (37), `Tunnel.swift` (42),
    `TunnelName.swift` (9), `VPNURL.swift` (87), `Installer.swift` (98).
  - `Sources/AmneziaCloakApp/main.swift` (517) — Cocoa `NSStatusItem`/`NSMenu`/`NSAlert` UI.
  - `Tests/AmneziaCloakCoreTests/TunnelNameTests.swift` и `VPNURLTests.swift` — тесты только
    имени туннеля и декодера `vpn://`.
  - `scripts/awg-helper` (bash, ~95 строк), `scripts/install-helper.sh` (bash),
    `scripts/patch-awg-quick.pl` (Perl).
- `Info.plist`: `LSUIElement=true`, `CFBundleIdentifier=com.narek.amneziacloak`,
  версия 0.15, `LSMinimumSystemVersion=11.0`. Нет entitlements, нет sandbox, нет Network
  Extension, нет `NSSystemExtensionUsageDescription`.
- `build.sh`: `swift build -c release`, сборка `.app` вручную, `codesign --force --sign -`
  (ad-hoc), DMG через `hdiutil`. Нет hardened runtime, нет notarization.
- Release workflow `.github/workflows/release.yml`: на каждом теге заново скачивает
  `bash-5.2.37.tar.gz` с ftp.gnu.org, делает `git clone --depth 1` (без pin commit/tag!)
  `amneziawg-tools` и `amneziawg-go`, собирает и кладёт бинарники в
  `scripts/bin/` (`bash`, `awg`, `awg-quick`, `amneziawg-go`), затем `build.sh`.
  В DMG попадают **только бинарники** без исходников/лицензий/offer'а:
  `awg-quick/darwin.bash` — GPL-2.0, часть tools — GPL-2.0 OR MIT, bash — GPL-3.0+,
  `amneziawg-go` — MIT. Это лицензионная/воспроизводимость-проблема, не модель для нас.

### 2.2. Как реально создаётся utun (в Swift-коде его нет)

В `Sources/` **нет** вызовов `PF_SYSTEM`, `utun`, `socket(AF_SYSTEM)`, `ioctl` или
Network Extension. Цепочка такая:

1. UI `main.swift::toggleTunnel` вызывает `sudoHelper(["up", name])`.
2. `Shell.swift::sudoHelper` → `shell(/usr/bin/sudo, ["-n", "/usr/local/sbin/awg-helper", ...])`.
3. `scripts/awg-helper` (case `up`) → валидирует имя → `awg-quick down || true` →
   `cleanup_tunnel` → `/usr/local/bin/awg-quick up <name>` (PATH с приватним bash).
4. `awg-quick` (patched `darwin.bash` из `amneziawg-tools`) в `add_if()`:
   `export WG_TUN_NAME_FILE="/var/run/amneziawg/$INTERFACE.name"`,
   `mkdir -p /var/run/amneziawg/`,
   `cmd "${WG_QUICK_USERSPACE_IMPLEMENTATION:-amneziawg-go}" utun`.
5. `amneziawg-go` (`main.go`) вызывает `tun.CreateTUN("utun", DefaultMTU)`
   (`tun/tun_darwin.go`), создаёт `utun`, пишет имя в `WG_TUN_NAME_FILE` (0400), затем
   демонизируется re-exec'ом, а `awg-quick` читает `.name` и конфигурирует интерфейс.
6. `scripts/patch-awg-quick.pl` дополнительно вставляет после запуска amneziawg-go
   `sleep 0.3; chmod 444 "$WG_TUN_NAME_FILE"` — костыль против гонки записи `.name`.

То есть cloak **делегирует создание utun целиком `amneziawg-go`**, а привилегии получает
не через launchd/entitlement, а через root-sudo. Вся сеть идёт через root-процессы
`awg-quick`/`amneziawg-go`.

### 2.3. Установка и запуск privileged helper (sudoers, не launchd/SMAppService)

- Установка: `main.swift::offerSetupIfNeeded` проверяет `installPreflight`, показывает
  `NSAlert`; `main.swift::runHelperSelfInstall` запускает bundled
  `install-helper.sh` через **`NSAppleScript`**:
  `do shell script ... with administrator privileges`. Это одноразовый админ-промпт
  macOS (osascript/Authorization), не `sudo` в терминале и не launchd.
- `scripts/install-helper.sh` от root:
  - `/usr/local/sbin/awg-helper` (root:wheel 0755),
  - `/usr/local/bin/{awg,awg-quick,amneziawg-go}` если есть в бандле, снимает
    `com.apple.quarantine`,
  - `/usr/local/libexec/amnezia-cloak/bash` (приватный bash 5 для `awg-quick`),
  - `/usr/local/libexec/amnezia-cloak/VERSION` (для детекта обновления),
  - `/etc/amnezia/amneziawg` (0755 root:wheel),
  - `/etc/sudoers.d/amnezia-cloak` (0440 root:wheel), валидируется `visudo -cf`:
    ```
    $USER_NAME ALL=(root) NOPASSWD: /usr/local/sbin/awg-helper
    $USER_NAME ALL=(root) NOPASSWD: /bin/cat /etc/amnezia/amneziawg/*.conf
    ```
- Запуск helper'а: **per-invocation**, `sudo -n /usr/local/sbin/awg-helper ...` из
  `Shell.swift::sudoHelper`. Никакого launchd plist, `LaunchDaemon`, `SMAppService`,
  `launchctl`, system extension или подписанного helper'а нет. `awg-helper` — bash-скрипт.
- `scripts/detect_launchd` в `awg-quick` относится только к тому, ждать ли процессу при
  запуске из launchd; cloak сюда не интегрирован (helper — не демон).
- `amneziawg-go` демонизируется сам через `os.StartProcess` (re-exec с fd 3/4 и
  `WG_PROCESS_FOREGROUND=1`), не через launchd. Он не переживает reboot, не
  перезапускается при падении, не имеет надзора.

### 2.4. Routing, DNS, firewall/KillSwitch, MTU, start/stop/cleanup, crash/sleep

Всё это — в `awg-quick` (`amneziawg-tools/src/wg-quick/darwin.bash`), не в Swift:

- **Routing (`add_route`, `set_endpoint_direct_route`)**:
  - `AllowedIPs` из `awg show allowed-ips`; для `0.0.0.0/0` ставит два маршрута
    `0.0.0.0/1` и `128.0.0.0/1` (для IPv6 `::/1` и `8000::/1`) через
    `route -q -n add ... -interface "$REAL_INTERFACE"`; остальные префиксы — `-interface`;
    `Table=off` отключает маршруты; поддерживаются только `auto|main|off`.
  - Для endpoint'ов: `collect_endpoints` через `awg show <iface> endpoints`,
    `collect_gateways` через `netstat -nr`; добавляет host-route до endpoint через
    текущий gateway (или blackhole `127.0.0.1`/`::1`, если gateway не найден), чтобы
    не было routing loop. Это НЕ `/32`-исключение из таблицы, а отдельный host-route
    к gateway.
- **DNS (`set_dns`, `del_dns`, `collect_new_service_dns`)**:
  - Перебирает **все** network services через `networksetup -listallnetworkservices`;
    сохраняет текущие DNS/search domains в bash-ассоциативные массивы (в памяти
    background-процесса!), затем `networksetup -setdnsservers "$service" ...` и
    `-setsearchdomains`.
  - Нет DNS scoping к интерфейсу (split DNS), нет `scutil`/resolver-файлов, нет
    per-interface настройки; меняются все сервисы сразу. При падении/`SIGKILL`
    background-монитора или всей машины сохранённые значения теряются — DNS
    остаётся указывать на туннель. `awg-helper down` делает только
    `dscacheutil -flushcache` + `killall -HUP mDNSResponder`, не восстанавливает DNS.
- **MTU (`set_mtu`)**: если в конфиге `MTU` задан — `ifconfig $iface mtu`; иначе берёт
  MTU default-интерфейса минус 80 (или 1500-80), ставит через `ifconfig`.
- **Address (`add_addr`)**: `ifconfig ... inet/inet6 ... alias` (для IPv4 маска
  подставляется из строки CIDR как `"${1%%/*}"` — выглядит сомнительно для
  `ifconfig inet addr netmask`, но это вне нашего фокуса).
- **Firewall/KillSwitch**: в cloak и `darwin.bash` **нет** `pfctl`, `pf`, socket filter,
  ALF или запрета трафика при down. Проверка grep по репо: `pfctl|pf |killswitch|
  scutil|resolv.conf|SMAppService|LaunchDaemon` — пусто. То есть fail-open:
  при падении/смене сети трафик может уйти напрямую; DNS-утечки не блокируются.
- **Start/stop и cleanup**:
  - `main.swift::toggleTunnel`: перед `up` гасит все прочие активные туннели (`down`
    для каждого имени из `activeTunnelNames()`), затем `up`; `down` — только helper.
  - `activeTunnelNames()` (`Tunnel.swift`) читает `/var/run/amneziawg/*.name` и сверяет
    с `ifconfig -l`; UI опрашивает это таймером раз в 3 секунды (`refreshAsync`).
  - `awg-helper up`: `awg-quick down || true`, затем `cleanup_tunnel`, затем `awg-quick up`.
    `cleanup_tunnel`: читает `<name>.name`, удаляет его и `<utun>.sock`, убивает
    `pkill -9 -f "amneziawg-go .*$utun$"`. Это единственное восстановление от
    stale-состояния; делается только при ручном `up`.
  - `awg-helper down`: `awg-quick down || true`, `cleanup_tunnel`, `flush_dns`.
  - `awg-helper delete`: `rm /etc/amnezia/amneziawg/<name>.conf`; удаления только
    конфига, без остановки daemon'а (UI пытается сначала `down`, если имя в active).
  - `monitor_daemon` в `awg-quick`: background subshell с `trap 'del_routes; del_dns; exit 0'
    INT TERM EXIT`, читает `route -n monitor`, при событиях переставляет endpoint
    routes/MTU/DNS; `trap set_dns ALRM` и `sleep 2; kill -ALRM` при изменениях.
  - `get_real_interface`: сверяет mtime `.name` и `.sock` с `/var/run/wireguard/...`
    (после патча — с `/var/run/amneziawg/`) с `diff` ≥2; после патча пути одинаковы,
    и защита от гонки фактически держится на `sleep 0.3; chmod 444` после запуска
    daemon'а — хрупко.
- **Crash/sleep/reboot**:
  - Нет launchd KeepAlive/RunAtLoad → после reboot туннель не поднимается; после
    падения `amneziawg-go`/`awg-quick` нет авто-рестарта.
  - `monitor_daemon` может подчистить маршруты/DNS при исчезновении интерфейса, но
    только пока жив background subshell; `pkill -9` или crash всей сессии оставляет
    маршруты/DNS. Нет персистентного backup DNS/маршрутов; нет проверки/восстановления
    после sleep/wake (кроме надежды на route monitor); нет re-resolve endpoint'а
    (в `monitor_daemon` есть TODO про смену endpoint'а).
  - Закрытие приложения не останавливает туннель: `amneziawg-go` остаётся
    orphan-процессом, потому что app его не запускал напрямую и не supervises.

### 2.5. IPC/socket permissions и secrets

- **App ↔ helper**: нет IPC-сокета; одноразовый запуск `sudo -n /usr/local/sbin/awg-helper`
  с arg-vector. Права = sudoers NOPASSWD на helper и `/bin/cat <confdir>/*.conf`
  для invoking user.
- **App ↔ amneziawg-go**: app общается через `awg` CLI (`/usr/local/bin/awg show`),
  который ходит в UAPI unix-socket `/var/run/amneziawg/<utun>.sock`. Сокет создаётся
  `amneziawg-go/ipc/uapi_unix.go::UAPIOpen` с `MkdirAll(socketDirectory, 0755)` и
  `umask(0o077)` → сокет `0600 root`, каталог `0755`. Пользовательский `awg show`
  из `main.swift::showStatus` запускается **без sudo** (`bash("/usr/local/bin/awg show 2>&1")`),
  поэтому по коду, скорее всего, получит permission denied (живьём не проверялось;
  sudoers разрешает только helper и cat, не `awg`). UAPI-сокет не имеет peer-auth,
  кроме прав файла (root-only).
- **Удаление сокета**: `ipc/uapi_bsd.go::UAPIListen` через kqueue `NOTE_WRITE` следит
  за каталогом и при `lstat` отсутствии socket завершает daemon. Поэтому
  `awg-helper cleanup_tunnel` удаляет `<utun>.sock` и добивает процесс.
- **Где лежат секреты**: `/etc/amnezia/amneziawg/<name>.conf`, root:wheel `0600`
  (устанавливает `awg-helper install` через `/usr/bin/install -m 600`). При импорте
  app пишет содержимое во временный файл в `NSTemporaryDirectory()` (per-user
  `/var/folders/...`), helper копирует его root'ом и удаляет.
- **Утечки/риски секретов (code-inspected)**:
  - `main.swift::editTunnel` читает конфиг через `sudo -n /bin/cat <path>` и показывает
    его целиком (включая `PrivateKey`/`PresharedKey`/`HeaderProtectionKey`) в
    `NSTextView`; сохраняет через тот же tmp+helper. Нет zeroize, нет скрытия.
  - Sudoers wildcard `$USER ALL=(root) NOPASSWD: /bin/cat /etc/amnezia/amneziawg/*.conf`
    означает, что любой процесс этого пользователя может прочитать все конфиги
    (то есть защита 0600 от пользователя не защищает).
  - `Shell.swift::bash` — обёртка над `/bin/bash -c`; в `Tunnel.swift::activeTunnelNames`
    и `main.swift::showStatus` интерполируются фиксированные пути, не пользовательский
    ввод; но сам слой shell остаётся. `AGENTS.md` предупреждает не интерполировать.
  - `awg-helper` / `awg-quick` stderr показывается в `NSAlert` без редактирования.
    Парсер `amneziawg-tools/src/config.c` печатает `Line unrecognized: \`%s'` (всю
    строку) и `Key is not the correct length or format: \`%s'` — при ошибке в строке
    с ключом возможен вывод секрета в UI/лог; `awg-quick` также печатает пути и
    команды, но не значения конфига.
  - `VPNURL.swift::zlibDecompress` берёт 4-байтовый `expectedSize` из URL и выделяет
    `max(expectedSize, 256*1024)` — злонамеренный `vpn://` может вызвать большую
    аллокацию/DoS (не проверялось). Сам `VPNURL.parse` валидирует только префикс,
    base64, JSON и наличие `config`; `pasteVpnURL` дополнительно проверяет лишь
    `contains("[Interface]")` — никакого строгого парсера.
  - `awg-helper install`: ограничивает источник путями `/tmp/*`, `/private/tmp/*`,
    `/var/folders/*`, `/private/var/folders/*`, но `real_path` резолвит только
    `dirname`, а не сам файл; `/usr/bin/install` следует symlink'ам. Плюс `/tmp`
    world-writable. Это код-инспекцией найденная возможность root-копирования
    произвольного читаемого файла в conf-каталог (TOCTOU/symlink), не эксплуатировалась.
  - Нет Keychain (в отличие от нашего плана); секреты лежат в root-файлах и
    доступны через sudo cat / UI-редактор.

### 2.6. `awg` / `awg-quick` / `amneziawg-go` — как используются и что в патчах

- `scripts/patch-awg-quick.pl` применяет три переписывания к `darwin.bash`:
  `wg ` → `awg ` (минимум 7 замен), `/var/run/wireguard/` → `/var/run/amneziawg/`
  (минимум 3), вставка `sleep 0.3; chmod 444 "$WG_TUN_NAME_FILE"` после строки запуска
  `amneziawg-go utun` (ровно 1); скрипт падает, если счётчики не совпали.
- При этом в upstream `amneziawg-tools/src/wg-quick/darwin.bash` (HEAD `ee0f0a9`) всё
  ещё есть ссылки на `/var/run/wireguard/`, `wg`, `save_config`, `PreUp/PostUp/...`;
  patch работает по тексту и хрупок к изменениям upstream. Release workflow клонирует
  upstream без pin'а — сборка невоспроизводима.
- `awg-quick` парсит `.conf` построчно (`parse_options`), собирает `Address`, `MTU`,
  `DNS`, `Table`, `PreUp/PreUp`/`PostUp`/`PreDown`/`PostDown`, `SaveConfig`, а остальное
  передаёт через `awg setconf "$REAL_INTERFACE" <(echo "$WG_CONFIG")`. `POST/PRE`
  хуки исполняются `(eval "$hook")` от root — см. критический риск ниже.
- `amneziawg-go` вызывается только как `amneziawg-go utun` (awg-quick), получает
  конфиг через UAPI от `awg setconf` (hex-ключи, не base64; парсинг `.conf` — в
  `awg`, не в Go). `amneziawg-go` — MIT-бинарник, собирается в release workflow.
- `awg` используется для `awg show`, `awg setconf`, `awg showconf` (в `save_config`)
  и `awg show interfaces/allowed-ips/endpoints`.

### 2.7. Честные выводы и риски по `amnezia-cloak`

**Referenceable (идеи, MIT):**
- Алгоритм декодирования `vpn://` (`VPNURL.swift`: base64url → 4B BE size + zlib →
  JSON `containers[].amnezia-awg.awg.last_config.config`; fallback ключа
  `"amnezia-awg"`; ключевая деталь про `COMPRESSION_ZLIB` = raw DEFLATE после
  отрезания 2B заголовка/4B adler32) — перепроверить и при желании реализовать
  clean-room; заметить проблему `expectedSize` и добавить лимиты.
- Валидация имён `^[A-Za-z0-9_-]{1,15}$` в двух местах (Swift + helper) как идея
  defense-in-depth; preflight + `VERSION`-штамп для обновления helper'а;
  UX-ошибки с показом stderr; арг-вектор вместо shell-интерполяции на границе
  helper'а (но не сам helper на bash).
- Меню/структура UX: статус-иконка, список туннелей, импорт `.conf`/`vpn://`,
  подтверждения, «About».

**NO-GO / не копировать:**
1. **Критично: импорт `.conf` = root command execution.** `awg-quick` от root
   исполняет `PreUp/PostUp/PreDown/PostDown` через `eval`; cloak не парсит и не
   запрещает эти директивы (ни `importFile`, ни `pasteVpnURL`). Любой
   скомпрометированный/подменённый конфиг даёт root. В нашем дизайне `PostUp/PostDown`
   должны быть reject на импорте и недостижимы в macOS-адаптере.
2. **Модель привилегий:** `NOPASSWD` sudoers + bash helper + root `awg-quick`/Go — не
   наша модель. Нам нужен подписанный root Rust LaunchDaemon через launchd, узкий
   Unix-socket IPC с проверкой клиента/прав, без `sudo`, без `awg-quick`, без shell.
3. **Нет kill switch / защиты от утечек:** DNS меняется глобально на все сервисы
   через `networksetup`, backup только в памяти background-процесса; нет firewall;
   нет восстановления DNS/маршрутов после crash/SIGKILL/reboot; нет sleep/wake
   логики. Для VPN-клиента это неприемлемо.
4. **Секреты:** plaintext в root `.conf`, читаемые пользователем через sudoers cat,
   отображаются в UI-редакторе, могут попасть в stderr-алерты, нет Keychain/zeroize;
   плюс `VPNURL` аллокация по непроверенному размеру.
5. **Надёжность/эксплуатация:** нет launchd-надзора, нет авто-restart, idempotent `up`
   лечит только orphan'ы через `pkill -9`, гонка `.name` лечится `sleep 0.3`,
   background `route -n monitor` без персистентного состояния; `get_real_interface`
   после патча сравнивает одинаковые пути.
6. **Сборка/поставка:** unpinned shallow clones + сборка bash из tar в CI; ad-hoc
   подпись без notarization; GPL-бинарники без исходников/лицензий/offer'а;
   системные бинарники в `/usr/local/bin` без подписи/проверки.
7. **Тесты:** только `TunnelName` и `VPNURL`; нет тестов helper'а, роутинга, DNS,
   восстановления, безопасности; `SECURITY.md` сам исключает баги upstream, но не
   закрывает `PostUp`-риск на уровне интеграции.

Вердикт по cloak: **полезный UX/vpn:// reference (MIT), но архитектурно и по
безопасности непригоден как основа для нашего клиента/helper'а. Копировать только
идеи после проверки, не код и не модель привилегий.**

---

## 3. `amneziawg-go` — детальный разбор

### 3.1. Состав, лицензия, сборка

- Лицензия: **MIT** (`LICENSE` — WireGuard LLC 2017–2025; SPDX MIT в исходниках).
- Модуль `github.com/amnezia-vpn/amneziawg-go/v3`, `go 1.25.0`; `version.go` —
  `0.0.20250522`, tag HEAD `v3.1.20261221`. Зависимости: `golang.org/x/{crypto,net,sys}`,
  `gvisor.dev/gvisor`, `github.com/goccy/go-yaml`, `go.uber.org/atomic`,
  `golang.getoutline.org/sdk` (fallback/outline), `wintun` (Windows).
- Структура: `main.go`, `main_windows.go`, `device/` (протокол/obf/timers/uapi),
  `tun/` (tun_darwin/linux/freebsd/openbsd/windows, `tuntest`, `netstack`),
  `ipc/` (uapi_unix/bsd/linux/windows/wasm), `conn/`, `replay/`, `ratelimiter/`,
  `rwcancel/`, `tai64n/`, `outline/`, `tests/netns.sh`.
- Сборка: `Makefile` (`go build -v -o amneziawg-go`, `make test` = `go test ./...`);
  CI `.github/workflows/build-if-tag.yml` только Docker-сборка образа по тегам.
- Это **Go**, не Rust; в macOS-части нет C/Swift/ObjC.

### 3.2. macOS `utun` — конкретная реализация (`tun/tun_darwin.go`)

Файл `tun/tun_darwin.go` (+ интерфейс `tun/tun.go::Device`):

- Константа `utunControlName = "com.apple.net.utun_control"`.
- `CreateTUN(name string, mtu int)`:
  - имя: `"utun"` (ядро выберет unit) или `"utun%d"` (парсит номер, иначе ошибка
    `"Interface name must be utun[0-9]*"`).
  - `socketCloexec(unix.AF_SYSTEM, unix.SOCK_DGRAM, 2)` — `AF_SYSTEM` (PF_SYSTEM),
    `SOCK_DGRAM`, protocol 2 (`SYSPROTO_CONTROL`); `CloseOnExec`.
  - `unix.CtlInfo{}` с `Name = utunControlName`; `unix.IoctlCtlInfo(fd, ctlInfo)`
    (получает `ctlInfo.Id`).
  - `unix.SockaddrCtl{ID: ctlInfo.Id, Unit: uint32(ifIndex) + 1}`; `unix.Connect(fd, sc)`;
    `unix.SetNonblock(fd, true)`.
  - `CreateTUNFromFile(os.NewFile(fd), mtu)`.
  - Если `name == "utun"` и задан `WG_TUN_NAME_FILE` — пишет `<name>\n` в файл с
    режимом `0o400` (используется `awg-quick`/clients для узнавания имени).
- `CreateTUNFromFile(file, mtu)`:
  - `tun.Name()` → `GetsockoptString(fd, 2 /*SYSPROTO_CONTROL*/, 2 /*UTUN_OPT_IFNAME*/)`;
  - находит ifindex через `net.InterfaceByName(name)`;
  - открывает `socketCloexec(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)` и запускает
    `go tun.routineRouteListener(tunIfindex)` — читает `RTM_IFINFO` из route socket
    (смещения `ifm_type=3`, `ifm_index=12`, `ifm_flags=8`, `ifi_mtu=24`) и шлёт в
    канал `events` `EventUp`/`EventDown`/`EventMTUUpdate`; **маршруты не меняет**;
  - если `mtu > 0` — `setMTU(mtu)`.
- `NativeTun.Read(bufs, sizes, offset)`:
  - берёт `buf := bufs[0][offset-4:]` (offset должен быть ≥4), читает в него,
    при `n < 4` ошибка; `sizes[0] = n - 4`; возвращает 1. 4-байтовый заголовок
    (AF family) остаётся перед payload; вызывающий код читает пакет с offset-4
    и видит payload начиная с `buf[4]` (см. `device/send.go::RoutineReadFromTUN`,
    `offset = MessageTransportHeaderSize + paddings.transport`, а TUN offset обычно 4).
  - Read **не проверяет** содержимое 4-байтового заголовка.
- `NativeTun.Write(bufs, offset)`:
  - требует `offset >= 4` (иначе `io.ErrShortBuffer`), для каждого buf пишет
    `buf = buf[offset-4:]`; заполняет `buf[0..2]=0`, `buf[3]=AF_INET` или `AF_INET6`
    по первому полубайту IP-пакета `buf[4] >> 4` (4 → `unix.AF_INET`, 6 → `unix.AF_INET6`,
    иначе `EAFNOSUPPORT`) и пишет весь буфер в utun.
- `setMTU(n)` / `MTU()`: `AF_INET`/`SOCK_DGRAM` + `unix.IfreqMTU` и
  `unix.IoctlSetIfreqMTU` / `unix.IoctlGetIfreqMTU` (SIOCSIFMTU/SIOCGIFMTU).
- `BatchSize() = 1`; `Close()` закрывает tun-file и route-socket (`Shutdown` + `Close`).
- Создание utun-сокета код не проверяет euid/entitlement; в реальной эксплуатации
  cloak/`awg-quick` запускает его от root через `auto_su` (`[[ $UID == 0 ]] || exec sudo ...`).
  Вопрос «сработает ли `AF_SYSTEM` utun без root» в этом аудите не проверялся; наша
  архитектура исходит из privileged LaunchDaemon helper'а.

### 3.3. IPC/socket, helper/launchd, secrets

- `ipc/uapi_unix.go`: `socketDirectory = "/var/run/amneziawg"`, `sockPath(iface) =
  "<dir>/<iface>.sock"`; `UAPIOpen`: `MkdirAll(0755)`, `umask(0o077)`, `net.ListenUnix`;
  если сокет занят — проверяет dial, удаляет stale и слушает заново.
- `ipc/uapi_bsd.go::UAPIListen`: `net.FileListener`, `SetUnlinkOnClose(true)`, kqueue
  (`unix.Kqueue`) + `open(socketDirectory, O_RDONLY)` с `EVFILT_VNODE`/`NOTE_WRITE`;
  в цикле `lstat(socketPath)`: если файла нет — посылает ошибку в `connErr`; `main.go`
  получает `errs` и завершает daemon. Права: каталог 0755, socket 0600 root; никакой
  дополнительной peer credential проверки нет — доступ только по правам ФС.
- `main.go`:
  - аргументы `[-f|--foreground] INTERFACE-NAME`; env `WG_TUN_FD`, `WG_UAPI_FD`,
    `WG_PROCESS_FOREGROUND`, `WG_TUN_NAME_FILE`, `LOG_LEVEL` (`verbose/debug/error/silent`,
    default error); `--version`.
  - `tun.CreateTUN` или `CreateTUNFromFile` из `WG_TUN_FD`; `ipc.UAPIOpen` или
    `WG_UAPI_FD`; если не foreground — `os.StartProcess` re-exec себя с
    `Files = [/dev/null|stdout|stderr, tun fd, uapi fd]` как fd 3/4, env
    `WG_TUN_FD=3`, `WG_UAPI_FD=4`, `WG_PROCESS_FOREGROUND=1`, `process.Release()` и
    родитель выходит. Если `LOG_LEVEL` задан — stdout/stderr сохраняются, иначе /dev/null.
  - `device.NewDevice(tdev, conn.NewDefaultBind(), logger)`,
    `ipc.UAPIListen`, accept-loop `go device.IpcHandle(conn)`, ожидание
    `SIGTERM`/`os.Interrupt`/`device.Wait()`, затем `uapi.Close(); device.Close()`.
- **Нет launchd plist, LaunchDaemon, SMAppService, helper'а, sudoers** в этом репозитории.
  Модель запуска — внешняя (в cloak — root через `awg-quick`; в официальных GUI —
  embedding через `WG_TUN_FD`/`WG_UAPI_FD` в `amneziawg-apple`/`amneziawg-windows`,
  README прямо отсылает к `amneziawg-apple`).
- **Secrets/logs**: ключи хранятся в памяти Device/Peer; `IpcGetOperation` (`device/uapi.go`)
  сериализует `private_key`, `preshared_key`, `header_protection_key` (hex) в UAPI
  `get=1` — доступно только root через socket 0600, но всё же отдаётся. В логах
  `Peer.String()` показывает сокращённый base64 public key и endpoint; приватные
  ключи в лог не пишутся (по коду); zeroize после использования не видно. `outline/fallback.go`
  сериализует YAML-конфиг в UAPI строку и включает те же секреты (используется Outline
  fallback, не наш путь).
- **Routing/DNS/firewall**: в Go их нет. `tun_darwin.go` только слушает route-socket
  для EventUp/Down/MTUUpdate; маршруты/DNS/хуки делает `awg-quick` (см. выше) или
  встраивающее приложение (NE). Kill switch отсутствует.

### 3.4. AWG 3.1 — покрытие параметров и полезные детали протокола

Ключевые файлы: `device/device.go` (структуры `junk`, `paddings`, `headers`,
`headerProtection`, `contentPaddingAddition`, `timings`, `randomTrailers`,
`disableCookies`, `ipackets [5]`), `device/uapi.go` (parse/store + get),
`device/obf.go` + `device/obf_*.go`, `device/send.go`, `device/receive.go`,
`device/noise-protocol.go`, `device/timers.go`, `device/noise-types.go`,
`outline/fallback.go`, `README.md`.

| Параметр AWG 3.1 | Где в Go | Поведение / нюансы |
|---|---|---|
| `Jc`, `Jmin`, `Jmax` | UAPI `jc/jmin/jmax`; `mergeWithDevice` проверяет `jmin <= jmax`; `noise-protocol.go::JunkPackets` | Перед handshake отправляет `Jc` случайных пакетов длиной `min + fastrandn(max-min)` (от `crypto/rand`). `I1..I5` идут раньше junk-пакетов (`send.go::SendHandshakeInitiation`). |
| `S1`–`S4` | UAPI `s1..s4`, `paddings.{init,response,cookie,transport}` | Префикс random-байт перед handshake initiation/response/cookie и transport. |
| `H1`–`H4` | `UintRange` (`FromString`: `a-b` или `a`, `hi>=lo`, u32); `mergeWithDevice` проверяет **непересечение** четырёх диапазонов | `Contains()` / `PickOne()`; `header` пишется little-endian 4B. |
| `HeaderProtectionKey` | `HeaderCipherKey [32]byte`; `noise-protocol.go::HeaderProtectionCipher` (ChaCha20, nonce = первые 12B S-padding); `mergeWithDevice` требует `S1..S4 >= 12` при ненулевом ключе | В `send.go`/`receive.go` XOR-ит type/header поля; salt — `crypt[:12]` из random S-padding. UAPI ключ — hex, `.conf` — base64 (`awg` конвертирует). |
| `ContentPaddingAddition` | `AtomicUintRange`; `send.go::randomPaddingAddition`; `receive.go`/`send.go` `udpWindow` | Для transport: если nonzero, выбирает добавку `PickOne()`, **clamp** к `udpWindow - packetSize`; приоритетнее RandomTrailers для transport. `peer.udpWindow` стартует `DefaultUdpWindow=500` и растёт по наблюдаемым пакетам (обе стороны обновляют). |
| `RandomTrailers` | `randomTrailers atomic.Bool`; `send.go::randomTrailer(peer/device)`, `receive.go::DeterminePacketTypeAndPadding` | Handshake initiation/response/cookie: добавляет случайный trailer (размер от udpWindow/500), получатель при включённом флаге принимает `size > expectedSize` (без верхней границы). Transport: случайный размер **нулевого** padding внутри шифртекста; получатель обрезает расшифрованный plaintext по IP Total Length/Payload Length. Если `ContentPaddingAddition` задан — для transport используется он, trailers остаются для handshake. |
| `DisableCookies` | `disableCookies atomic.Bool`; `receive.go` (в `RoutineHandshake`) | Полностью пропускает MAC2-проверку/cookie reply/ratelimiter under load; handshake MAC1 всё равно проверяется. |
| `RekeyAfterTime`, `RekeyTimeout`, `RejectAfterTime`, `KeepaliveTimeout`, `MaxHandshakeAttempts` | `device/timings.go`/`timers.go`, `AtomicUintRange` в `device.timings` | Range-парсинг (`UintRange`), значения используются (`PickOne`/`Lo`/`Hi`) в `timers.go`; `KeepaliveTimeout` реально читается (в отличие от Rust-движка); `MaxHandshakeAttempts` в `SendHandshakeInitiation`/timers. |
| `PersistentKeepalive` | UAPI `persistent_keepalive_interval` (`UintRange`) | Range-интервал, `PickOne()` при перезапуске таймера в `timers.go` (не «один раз на Peer»). |
| `I1`–`I5` | `uapi.go` `i1..i5`; `device/obf.go::newObfChain`; `send.go::SendHandshakeInitiation` | Теги: **`<b hex>`** статические байты, **`<t>`** 4B BE Unix timestamp, **`<r N>`** случайные байты, **`<rc N>`** случайные латинские буквы, **`<rd N>`** случайные цифры, **`<d>`** копия, **`<d s>`?** фактически `<ds>` — base64 RawStd, **`<dz N>`** big-endian длина (N байт). Неизвестный тег/ошибка — `errors.Join` ошибок; текст вне тегов игнорируется; пустое значение = nil chain. I1..I5 отправляются до junk'а и перед каждым handshake initiation; генерируются в момент отправки (есть тест `TestSignaturePacketsChangeDuringHandshake`). **README документирует только `b/r/rd/rc/t`, а `d/ds/dz` отсутствуют — расхождение docs/code.** |
| `PersistentKeepalive` range | см. выше | В `timers.go` `PickOne()` при каждом перезапуске, не один раз. |
| `protocol_version` | UAPI peer `protocol_version` | Принимается только `1`; relay-параметры (`relay_key`, `relay_path`, `relay.go`) — дополнительная фича вне нашего AWG 3.1 scope. |
| AWG 3.1 validation | `uapi.go::mergeWithDevice` | H1–H4 overlap → error; header protection требует S>=12; `jmin<=jmax`; range parser `hi>=lo`; `strconv.ParseBool` для bool. |

Полезные наблюдения для нашего Rust-движка / interop-тестов:
- Go-реализация подтверждает UAPI-имена и правила валидации; её можно поднять как
  loopback-сервер/oracle в synthetic AWG 3.1 тестах (как и планировалось в
  `docs/TECHNICAL_AUDIT.md` §11), но **не** считать её эталоном без проверки:
  - автотесты `device/device_test.go` покрывают в основном ping, `TestAWGDevicePing`
    (Jc/Jmin/Jmax/S/H) и relay; **нет** автоматических тестов на
    HeaderProtectionKey, ContentPaddingAddition, RandomTrailers (кроме relay-теста),
    DisableCookies, `d/ds/dz`, timings; `TestAWGHandshakeDevicePing` с I1–I4
    (`b/c/t/r/rc/rd`) помечен `t.Skip("manual")`; тест `TestSignaturePacketsChangeDuringHandshake`
    гоняет I1.
  - `DeterminePacketTypeAndPadding` при `randomTrailers` принимает handshake-пакеты
    любого размера `> expectedSize` без верхнего ограничения — при реализации
    принимать решение осознанно (совместимость vs DoS-hardening).
  - `obfDataSizeObf` (`<dz N>`) при вызове из `obfChain.Obfuscate(dst, nil)` пишет
    длину `len(src)`; в цепочке после предыдущих тегов `src` всегда `nil` — то есть
    `<dz>` фактически пишет нули; проверить на реальных Premium-конфигах, прежде чем
    копировать семантику.
  - `RandomTrailers` для transport — это zero padding **внутри** шифртекста;
    receiver обрезает по IP length; для handshake — случайный хвост снаружи MAC.
    Это надо учесть в нашем Rust-движке и в тестах (сейчас в нашем аудите
    `RandomTrailers` помечен partial).
  - `HeaderProtectionKey` nonce — первые 12 байт S-padding (S>=12); если в нашем
    движке S<12 при ключе — reject, как в Go.

### 3.5. Referenceable vs not по `amneziawg-go`

**Referenceable:**
- Точная macOS-последовательность создания `utun`: `AF_SYSTEM`/`SOCK_DGRAM`/proto 2,
  `IoctlCtlInfo` + `com.apple.net.utun_control`, `SockaddrCtl{ID, Unit=ifIndex+1}`,
  `Connect`, неблокирующий fd, `getsockopt(SYSPROTO_CONTROL, UTUN_OPT_IFNAME)`,
  `WG_TUN_NAME_FILE` 0400.
- 4-байтовый AF-заголовок: read `n-4`, write `[0,0,0,AF_INET|AF_INET6]` из первого
  полубайта IP; offset ≥4; MTU через `IfreqMTU` ioctl; AF_ROUTE listener для
  up/down/MTU events; `BatchSize=1`.
- UAPI-контракт и имена полей (`private_key`, `public_key`, `jc/jmin/jmax/s1..s4/h1..h4/
  i1..i5/header_protection_key/content_padding_addition/rekey_* /keepalive_timeout/
  max_handshake_attempts/random_trailers/disable_cookies/persistent_keepalive_interval`)
  и правила валидации как oracle для нашего strict-парсера/адаптера.
- Семантика AWG 3.1 (особенно I-теги, content padding vs random trailers, header
  protection, disable cookies, timings) — как второй источник истины при отладке
  `vendor/amneziawg-rs`.
- Идея `tuntest.ChannelTUN`/`genTestPair` для loopback-тестов (не копируя Go-код).

**Not referenceable / NO-GO:**
- Нет launchd/helper/daemon supervision, нет IPC-прав кроме root-only socket, нет
  privilege separation — не наша модель.
- Нет routing/DNS/firewall/kill switch/sleep-wake recovery — всё это придётся
  реализовывать в нашем Rust-helper'е/адаптере (и не через shell `awg-quick`).
- Демонизация через `os.StartProcess` + завершение по удалению socket, `IpcGet`
  с выдачей ключей, отсутствие zeroize — не копировать.
- Не тащить Go-рантайм/зависимости (gvisor, outline sdk) в наш продукт; Go-бинарник
  использовать максимум как тестовый oracle/сервер, не как runtime-зависимость.
- Не опираться на README как на спецификацию (пропущены `d/ds/dz`, есть relay-фичи
  вне 3.1, README macOS-раздел отсылает к `amneziawg-apple`); сверять с кодом и
  нашим `docs/TECHNICAL_AUDIT.md`.

Вердикт по `amneziawg-go`: **GO как MIT-справочник по macOS utun syscall и как
protocol oracle для AWG 3.1 interop-тестов; NO-GO как архитектурная/привилегированная
модель (её там просто нет).**

---

## 4. Что это значит для нашей новой архитектуры

1. **Подтверждено:** проект cloak — Swift + shell + Go/C bins, **не Rust**; utun
   создаётся `amneziawg-go` через `AF_SYSTEM`/`com.apple.net.utun_control`, но
   привилегии и сеть устроены через `NOPASSWD` sudoers + `awg-quick`/root shell.
   `amneziawg-go` — Go, MIT; наша реализация utun должна быть на Rust в root
   LaunchDaemon helper'е (последовательность syscall'ов можно повторить по фактам
   из `tun/tun_darwin.go`, не копируя Go-код).
2. **Чего нет ни в одном проекте и что проектируем сами:** launchd plist для root
   Rust helper'а, `launchctl` install/bootstrap, Unix-domain IPC с правами/аудитом,
   state/PID/log-файлы, sleep/wake и network-change recovery, DNS backup/restore,
   kill switch (например, PF или иной механизм — отдельное решение с учётом
   ограничений), strict `.conf` parser с reject `PostUp/PostDown`, key handling
   (Keychain/zeroize/redaction), атомарный start/stop/cleanup.
3. **Что взять из cloak (идеи, MIT):** `vpn://` формат/декодер (с лимитами размера),
   UX меню/импорта, preflight/версионирование helper'а, двойная валидация имени
   туннеля, разделение операций на узкие команды (но IPC, не sudoers).
4. **Что взять из amneziawg-go:** UAPI-имена/семантику AWG 3.1 и macOS utun
   syscall-детали; использовать Go-бинарник как loopback-сервер для synthetic
   interop-тестов; сверить свои partial-места (I-теги, random trailers, content
   padding, header protection, timings) с кодом Go и покрыть тестами.
5. **Красные линии:** не использовать `sudo`/`sudoers`/`awg-quick`/`PostUp`-eval в
   продукте; не менять системные network services через `networksetup` без
   персистентного restore; не показывать ключи в UI/логах/ошибках; не тащить
   GPL-бинарники/неподписанные downloads в поставку; не считать отсутствие тестов
   доказательством совместимости.
