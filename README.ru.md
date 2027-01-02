[English](README.md) · **Русский** · [Español](README.es.md) · [中文](README.zh.md)

# AmneziaRust

Минималистичный неофициальный VPN-клиент для macOS в строке меню для
конфигураций **Amnezia Premium `.conf`** по протоколу **AmneziaWG 3.1**,
написанный на Rust.

Без Network Extension, без платной Apple Developer Program, без прокси и
настройки отдельных приложений: импортируй `.conf`, нажми **Connect** — и весь
трафик Mac идёт через VPN с помощью root-helper'а и системного `utun`.

Проект не связан с AmneziaVPN и не поддерживается её авторами.

## Возможности

- Импорт официальных конфигураций Amnezia Premium `.conf` из
  [cp.amnezia.org](https://cp.amnezia.org/).
- Параметры обфускации AmneziaWG 3.1 (`Jc`, `Jmin`, `Jmax`, `S1`–`S4`,
  `H1`–`H4`, `I1`–`I5`, `HeaderProtectionKey`, `ContentPaddingAddition`,
  `RandomTrailers`, `DisableCookies`) через встроенный движок
  [AmneziaWG-RS](https://github.com/RunaRoo/AmneziaWG-RS).
- Строгая проверка конфигурации: неизвестные ключи, неподдерживаемые значения
  и некорректные параметры отклоняются с ошибкой (никогда не игнорируются
  молча).
- Несколько профилей с переключением из меню; профили хранятся в Keychain
  macOS.
- Connect / Disconnect из строки меню со статусом, состоянием handshake и
  счётчиками трафика RX/TX.
- Split tunneling: полный туннель по конфигу или только собственный список
  IPv4/IPv6 адресов из файла `.txt` (по одному IP или `IP/prefix` на строку).
- IPv4 и IPv6: адреса сервера, адреса интерфейса, маршруты и DNS.
- Автоматическое восстановление после сна/пробуждения macOS (переподключение
  до 3 попыток).
- Только иконка в строке меню: без иконки в Dock и без окна.

## Требования

- macOS 12+ (проверено на macOS 26.7.3, Apple Silicon arm64).
- Xcode Command Line Tools (`xcode-select --install`).
- Интернет при установке; Rust ставится автоматически, если его нет.
- Свой файл Amnezia Premium `.conf`.

Не нужны Xcode-проект, Apple Developer Program, entitlement Network Extension
и нотаризация.

## Установка одной командой

Открой Terminal и выполни:

```bash
curl -fsSL https://raw.githubusercontent.com/mikakostoev/amnezia-rs/23b6d44a926c5200bd360c9c6d95bcd6e67098f2/scripts/install.sh | bash
```

Скрипт:

1. Скачивает исходники в `~/Applications/AmneziaRust` (можно изменить через
   `AMNEZIARS_INSTALL_DIR`; если путь к репозиторию GitHub другой —
   `AMNEZIARS_REPO=user/repo`).
2. Ставит Rust через rustup, если `cargo` не найден.
3. Собирает `AmneziaRust.app` и бинарник root-helper'а.
4. Один раз просит пароль Mac для установки LaunchDaemon helper'а
   (`dev.amneziars.helper`).
5. Открывает приложение в строке меню.

Если на Mac нет сертификата Apple Development, сборка автоматически
подписывается ad-hoc. Приложение работает, но macOS может спросить доступ к
Keychain после обновления (см. [docs/KEYCHAIN.md](docs/KEYCHAIN.md)).

### Удаление одной командой

```bash
curl -fsSL https://raw.githubusercontent.com/mikakostoev/amnezia-rs/23b6d44a926c5200bd360c9c6d95bcd6e67098f2/scripts/install.sh | bash -s -- --uninstall
```

Команда останавливает и удаляет helper LaunchDaemon и его фиксированные файлы,
а также удаляет `~/Applications/AmneziaRust`. Импортированные профили и
настройки остаются в Keychain / Application Support и удаляются отдельно.

### Опции установщика

```bash
curl -fsSL .../scripts/install.sh | bash -s -- --no-helper   # не ставить root-helper
curl -fsSL .../scripts/install.sh | bash -s -- --dir ~/somewhere
```

Или запуск из клонированного репозитория:

```bash
git clone https://github.com/mikakostoev/amnezia-rs.git
cd amnezia-rs
./scripts/install.sh
```

## Использование

1. Нажми иконку `○ AWG` в строке меню.
2. **Import .conf...** → выбери свой файл Amnezia Premium `.conf`.
3. **Connect**. Если helper ещё не установлен, macOS один раз спросит пароль и
   установит его автоматически.
4. `◐ AWG` — подключение, `● AWG` — подключено. В меню видны имя профиля,
   счётчики трафика, возраст handshake и режим split tunneling.
5. **Disconnect** возвращает маршруты и DNS; **Quit** отключает VPN и выходит.

Профили хранятся в Keychain с сервисом `dev.amneziars.menubar.profiles.v2`;
несекретные настройки — в
`~/Library/Application Support/AmneziaRust/prefs.json`.

## CLI (основной интерфейс)

Весь функционал доступен из терминала через бинарь `amnezia` внутри бандла
приложения (`AmneziaRust.app/Contents/MacOS/amnezia`; можно добавить
симлинк в `PATH`). Полный справочник: [docs/CLI.md](docs/CLI.md).
Меню-бар — тонкий фронтенд над тем же кодом (CLI-first архитектура).

```bash
amnezia profile add --file ~/vpn.conf   # проверить, импортировать, выбрать
amnezia connect                          # подключиться к выбранному профилю
amnezia --json status | jq '{state, iface}'
amnezia --json check ~/vpn.conf          # проверить конфиг без подключения
amnezia split custom --cidr 10.0.0.0/8
amnezia doctor                           # сводная диагностика
amnezia helper status
```

Контракт автоматизации: `--json` выводит ровно один JSON-объект; exit-коды:
`0` — успех · `1` — ошибка операции · `2` — ошибка использования ·
`3` — helper недоступен · `4` — невалидный ввод. Ошибки никогда не содержат
секретных материалов. Любой аргумент у бинаря меню-бара делегируется в тот
же CLI (`amnezia-menubar check file.conf` по-прежнему работает).

### Проверка туннеля

```bash
curl --noproxy '*' https://ifconfig.me   # должен показать IP VPN-сервера
ping -c 3 1.1.1.1
scutil --dns | head -n 20
```

После Disconnect `ifconfig.me` снова показывает обычный IP.

Проверь без переменных прокси:

```bash
curl --noproxy '*' https://ifconfig.me
curl https://ifconfig.me
```

## Как это работает

```text
┌────────────────────────────┐
│  AmneziaRust.app (Rust)    │  меню, профили, Keychain
│  без окна и иконки в Dock  │  без движка внутри и без прокси
└─────────────┬──────────────┘
              │ Unix-сокет /var/run/amneziars-helper.sock
              │ newline JSON, команды: ping/status/connect/disconnect/stats
              ▼
┌────────────────────────────┐
│  amneziars-helper (root)   │  LaunchDaemon, работает от root
│  Rust + utun + движок      │  UTUN через PF_SYSTEM, маршруты, DNS
└─────────────┬──────────────┘
              │ AmneziaWG 3.1 (UDP)
              ▼
        сервер Amnezia Premium
```

- Приложение — только клиент helper'а; вся VPN-работа происходит в helper'е.
- Для `utun` нужен root, поэтому helper ставится как legacy `launchd`
  LaunchDaemon (`/Library/LaunchDaemons/dev.amneziars.helper.plist`). Это
  работает на macOS 12+ без Developer ID.
- Нет `sudo NOPASSWD`, нет shell-интерполяции, нет произвольных команд/путей
  из UI; фиксированный набор IPC-команд, проверка UID клиента, сокет `0600`.
- Конфиг и ключи передаются по аутентифицированному сокету только на время
  подключения, хранятся в памяти helper'а, затираются при удалении, никогда не
  пишутся на диск и не логируются. `PrivateKey`, `PresharedKey` и
  `HeaderProtectionKey` не должны попадать в логи, issues или коммиты.
- Журнал восстановления (`/var/run/amneziars-helper/state.json`, без секретов)
  восстанавливает оставшиеся маршруты/DNS при старте helper'а; launchd
  `KeepAlive` перезапускает упавший helper.
- `AllowedIPs` `/0` ставится двумя маршрутами `/1`, поэтому системный
  маршрут по умолчанию не перезаписывается; адрес VPN-сервера привязывается к
  исходному шлюзу/интерфейсу, чтобы не было петли.

## Безопасность

- Никогда не вставляй содержимое `.conf` в чат, логи, issues или коммиты.
- Лог helper'а `/var/log/amneziars-helper.log` доступен только root (`0640`) и
  содержит только состояния/виды ошибок, без ключей и текста конфига.
- Helper устанавливается в `/usr/local/libexec/amneziars-helper`
  (root:wheel `0755`); сокет принадлежит твоему пользователю, режим `0600`.
- Полная модель безопасности и остаточные риски:
  [docs/UTUN_PROTO.md](docs/UTUN_PROTO.md).

## Решение проблем

- **`Helper not installed`**: нажми **Install Helper (admin)...** или
  **Connect**; один раз введи пароль Mac.
- **Helper установлен, но не отвечает**: смотри
  `/var/log/amneziars-helper.log` (нужен root) и
  `launchctl print system/dev.amneziars.helper`.
- **Один запрос Keychain после обновления**: только при ad-hoc подписи или
  смене сертификата; см. [docs/KEYCHAIN.md](docs/KEYCHAIN.md). После миграции
  на `.v2` один раз импортируй `.conf` заново.
- **VPN подключён, а IP не изменился**: сначала закрой официальный AmneziaVPN —
  он может ставить конфликтующие маршруты `utun`. Также проверь, что для
  сетевого сервиса не включён системный SOCKS-прокси.
- **После сна/пробуждения**: helper переподключается автоматически (до 3
  попыток). Если сеть ещё не готова — **Disconnect**, затем **Connect**.
- **Переключение Wi-Fi/Ethernet без сна** пока не восстанавливается
  автоматически; при пропаже трафика сделай Disconnect/Connect.
- **Сброс сети после жёсткого падения**: журнал helper'а при старте убирает
  устаревшие маршруты/DNS. Если сеть всё равно сломана — перезагрузи Mac, не
  правь маршруты вручную.

## Честные ограничения

- Только локальная сборка/распространение через GitHub; нотаризованного
  релиза и DMG пока нет.
- Network Extension сознательно убран (требует платную Apple Developer
  Program); используется `utun` + root-helper.
- Один туннель одновременно; нет Gateway API, управления подпиской и
  автообновления.
- Split tunneling только по адресам/доменам (без per-app маршрутизации); режимы custom (через туннель только перечисленное) и exclude (полный туннель кроме перечисленного).
- IPv6-only сети зависят от IPv6-маршрутизации/DNS сети и доступного
  IPv6-сервера; вживую на IPv6-only сети пока не проверялось.
- Маршруты/DNS через фиксированные аргументы `/sbin/route` и
  `/usr/sbin/networksetup` (без shell); нативные `PF_ROUTE`/`SCDynamicStore` —
  будущая работа.
- Пробелы движка P3/P4/P5 (`KeepaliveTimeout`, повторная выборка диапазонов,
  AWG-only admit gate) остаются открытыми; `KeepaliveTimeout` выводится как
  предупреждение.
- Проверка подписи клиента IPC (code-signature pinning) пока не реализована.
- Официальный AmneziaVPN нельзя держать подключённым одновременно.

## Структура репозитория

```text
app/                  Rust-приложение строки меню (objc2 + AppKit) и make-app.sh
utun-proto/           библиотека/бинарники helper'а (utun-helper, utun-ctl) и тесты
vendor/amneziawg-rs/  встроенный движок AmneziaWG-RS (Apache-2.0, с патчами)
helper/launchd/       шаблон plist для LaunchDaemon
scripts/              install.sh, install-helper.sh, check_no_secrets.sh, ...
spike/                ранний loopback-тест движка (для разработки)
docs/                 архитектура, протокол, патчи движка, отчёты аудита
```

Крейты собираются отдельно (общего workspace нет):

```bash
cargo test --manifest-path utun-proto/Cargo.toml
cargo test --manifest-path vendor/amneziawg-rs/Cargo.toml --lib --no-default-features --features amnezia
cargo test --manifest-path app/Cargo.toml
./app/make-app.sh
bash scripts/check_no_secrets.sh
```

## Документация

- [docs/MENUBAR.md](docs/MENUBAR.md) — использование приложения и поведение
- [docs/UTUN_PROTO.md](docs/UTUN_PROTO.md) — протокол helper'а и безопасность
- [docs/ARCHITECTURE_UTUN_REPORT.md](docs/ARCHITECTURE_UTUN_REPORT.md) — архитектура и проверка
- [docs/ENGINE_PATCHES.md](docs/ENGINE_PATCHES.md) — изменения встроенного движка
- [docs/KEYCHAIN.md](docs/KEYCHAIN.md) — Keychain и подпись
- [docs/PUBLICATION_AUDIT.md](docs/PUBLICATION_AUDIT.md) — аудит перед публикацией

## Лицензия

Apache License 2.0 — см. [LICENSE](LICENSE). Сторонние и встроенные
компоненты описаны в [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
