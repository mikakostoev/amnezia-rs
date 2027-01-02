[English](README.md) · [Русский](README.ru.md) · **Español** · [中文](README.zh.md)

# AmneziaRust

Cliente VPN minimalista no oficial para macOS en la barra de menús, para
archivos **`.conf` de Amnezia Premium** con el protocolo **AmneziaWG 3.1**,
escrito en Rust.

Sin Network Extension, sin la Apple Developer Program de pago, sin proxies ni
configuración por aplicación: importa tu `.conf`, pulsa **Connect** y todo el
tráfico del Mac pasa por la VPN mediante un helper root y `utun` de macOS.

No está afiliado ni respaldado por AmneziaVPN.

## Características

- Importa archivos oficiales `.conf` de Amnezia Premium desde
  [cp.amnezia.org](https://cp.amnezia.org/).
- Parámetros de ofuscación AmneziaWG 3.1 (`Jc`, `Jmin`, `Jmax`, `S1`–`S4`,
  `H1`–`H4`, `I1`–`I5`, `HeaderProtectionKey`, `ContentPaddingAddition`,
  `RandomTrailers`, `DisableCookies`) mediante el motor incluido
  [AmneziaWG-RS](https://github.com/RunaRoo/AmneziaWG-RS).
- Validación estricta: claves desconocidas, valores no admitidos y parámetros
  mal formados se rechazan con un error (nunca se ignoran en silencio).
- Varios perfiles seleccionables desde el menú; los perfiles se guardan en el
  Keychain de macOS.
- Connect / Disconnect desde la barra de menús con estado, handshake y
  contadores de tráfico RX/TX.
- Split tunneling: túnel completo según el archivo, o solo tu lista de
  direcciones IPv4/IPv6 desde un `.txt` (una IP o `IP/prefijo` por línea).
- IPv4 e IPv6: endpoints, direcciones, rutas y DNS.
- Recuperación automática tras reposo/despertar de macOS (hasta 3 reintentos).
- Solo icono en la barra de menús: sin icono en el Dock ni ventana.

## Requisitos

- macOS 12+ (probado en macOS 26.7.3, Apple Silicon arm64).
- Xcode Command Line Tools (`xcode-select --install`).
- Internet durante la instalación; Rust se instala automáticamente si falta.
- Tu propio archivo `.conf` de Amnezia Premium.

No se necesita proyecto de Xcode, Apple Developer Program, entitlement de
Network Extension ni notarización.

## Instalación con un comando

Abre Terminal y ejecuta:

```bash
curl -fsSL https://raw.githubusercontent.com/mikakostoev/amnezia-rs/23b6d44a926c5200bd360c9c6d95bcd6e67098f2/scripts/install.sh | bash
```

El script:

1. Descarga el código en `~/Applications/AmneziaRust` (se puede cambiar con
   `AMNEZIARS_INSTALL_DIR`; si tu ruta de GitHub es otra, usa
   `AMNEZIARS_REPO=user/repo`).
2. Instala Rust con rustup si no se encuentra `cargo`.
3. Compila `AmneziaRust.app` y el binario del helper root.
4. Pide tu contraseña de Mac una vez para instalar el LaunchDaemon del helper
   (`dev.amneziars.helper`).
5. Abre la app en la barra de menús.

Si no hay una identidad Apple Development en el Mac, la compilación se firma
ad-hoc automáticamente. La app funciona, pero macOS puede pedir acceso al
Keychain después de una actualización (ver [docs/KEYCHAIN.md](docs/KEYCHAIN.md)).

### Desinstalación con un comando

```bash
curl -fsSL https://raw.githubusercontent.com/mikakostoev/amnezia-rs/23b6d44a926c5200bd360c9c6d95bcd6e67098f2/scripts/install.sh | bash -s -- --uninstall
```

Detiene y elimina el LaunchDaemon del helper y sus archivos fijos, y borra
`~/Applications/AmneziaRust`. Los perfiles importados y las preferencias
permanecen en Keychain / Application Support y se pueden borrar aparte.

### Opciones del instalador

```bash
curl -fsSL .../scripts/install.sh | bash -s -- --no-helper   # no instalar el helper root
curl -fsSL .../scripts/install.sh | bash -s -- --dir ~/somewhere
```

O desde un clon:

```bash
git clone https://github.com/mikakostoev/amnezia-rs.git
cd amnezia-rs
./scripts/install.sh
```

## Uso

1. Pulsa el icono `○ AWG` en la barra de menús.
2. **Import .conf...** → elige tu archivo `.conf` de Amnezia Premium.
3. **Connect**. La primera vez, si el helper no está instalado, macOS pide tu
   contraseña y lo instala automáticamente.
4. `◐ AWG` significa conectando; `● AWG`, conectado. El menú muestra el perfil,
   el tráfico, la antigüedad del handshake y el modo de split tunneling.
5. **Disconnect** restaura rutas y DNS; **Quit** desconecta y sale.

Los perfiles se guardan en el servicio de Keychain
`dev.amneziars.menubar.profiles.v2`; las preferencias no secretas están en
`~/Library/Application Support/AmneziaRust/prefs.json`.

### Verificar el túnel

```bash
curl --noproxy '*' https://ifconfig.me   # debe mostrar la IP del servidor VPN
ping -c 3 1.1.1.1
scutil --dns | head -n 20
```

Tras Disconnect, `ifconfig.me` muestra de nuevo tu IP normal.

Prueba sin variables de proxy:

```bash
curl --noproxy '*' https://ifconfig.me
curl https://ifconfig.me
```

## CLI (interfaz principal)

Todo está disponible desde la terminal con el binario `amnezia` dentro del
bundle (`AmneziaRust.app/Contents/MacOS/amnezia`). La barra de menú es un
frontend fino sobre el mismo código (arquitectura CLI-first). Referencia
completa (inglés): [docs/CLI.md](docs/CLI.md).

```bash
amnezia profile add --file ~/vpn.conf
amnezia connect
amnezia --json status | jq '{state, iface}'
amnezia --json check ~/vpn.conf
amnezia doctor
```

Contrato de automatización: `--json` imprime exactamente un objeto JSON;
códigos de salida: `0` ok · `1` fallo · `2` uso · `3` helper no disponible ·
`4` entrada inválida. Los errores nunca contienen material secreto.

## Cómo funciona

```text
┌────────────────────────────┐
│  AmneziaRust.app (Rust)    │  menú, perfiles, Keychain
│  sin ventana ni Dock       │  sin motor interno ni proxy
└─────────────┬──────────────┘
              │ socket Unix /var/run/amneziars-helper.sock
              │ JSON por línea, operaciones fijas: ping/status/connect/disconnect/stats
              ▼
┌────────────────────────────┐
│  amneziars-helper (root)   │  LaunchDaemon, se ejecuta como root
│  Rust + utun + motor       │  UTUN vía PF_SYSTEM, rutas, DNS
└─────────────┬──────────────┘
              │ AmneziaWG 3.1 (UDP)
              ▼
        servidor Amnezia Premium
```

- La app es solo un cliente del helper; todo el trabajo VPN ocurre en el helper.
- `utun` requiere root, por eso el helper es un LaunchDaemon legacy de
  `launchd` (`/Library/LaunchDaemons/dev.amneziars.helper.plist`). Funciona en
  macOS 12+ sin Developer ID.
- Sin `sudo NOPASSWD`, sin interpolación de shell, sin comandos/rutas arbitrarias
  desde la UI; conjunto fijo de operaciones IPC, comprobación del UID del cliente
  y socket `0600`.
- El `.conf` y las claves solo pasan por el socket autenticado al conectar, se
  guardan en memoria del helper, se borran al liberarse, nunca se escriben en
  disco ni se registran en logs. `PrivateKey`, `PresharedKey` y
  `HeaderProtectionKey` nunca deben aparecer en logs, issues ni commits.
- El diario de recuperación (`/var/run/amneziars-helper/state.json`, sin
  secretos) limpia rutas/DNS obsoletas al arrancar el helper; `KeepAlive` de
  launchd reinicia un helper caído.
- `AllowedIPs` `/0` se instala como dos rutas `/1` para no sobrescribir la ruta
  por defecto del sistema; el endpoint del servidor VPN se fija a la
  puerta de enlace/interfaz original para evitar bucles.

## Seguridad

- Nunca pegues el contenido de `.conf` en chats, logs, issues o commits.
- El log `/var/log/amneziars-helper.log` es solo para root (`0640`) y contiene
  solo estados/tipos de error, sin claves ni texto del archivo.
- El helper se instala en `/usr/local/libexec/amneziars-helper`
  (root:wheel `0755`); el socket pertenece a tu usuario, modo `0600`.
- Modelo de seguridad completo y riesgos residuales:
  [docs/UTUN_PROTO.md](docs/UTUN_PROTO.md).

## Solución de problemas

- **`Helper not installed`**: pulsa **Install Helper (admin)...** o
  **Connect**; introduce tu contraseña de Mac una vez.
- **Helper instalado pero no responde**: revisa
  `/var/log/amneziars-helper.log` (requiere root) y
  `launchctl print system/dev.amneziars.helper`.
- **Un aviso de Keychain tras actualizar**: solo con firma ad-hoc o si cambia
  la identidad; ver [docs/KEYCHAIN.md](docs/KEYCHAIN.md). Tras la migración a
  `.v2`, vuelve a importar tu `.conf` una vez.
- **La VPN conecta pero la IP no cambia**: cierra primero la app oficial
  AmneziaVPN (puede instalar rutas `utun` en conflicto). Comprueba también que
  no haya un proxy SOCKS del sistema activo.
- **Tras reposo/despertar**: el helper reconecta automáticamente (hasta 3
  reintentos). Si la red no estaba lista, usa **Disconnect** y luego **Connect**.
- **Cambio de Wi-Fi/Ethernet despierto** aún no se recupera automáticamente;
  usa Disconnect/Connect si el tráfico se corta.
- **Reset tras un cierre brusco**: el diario del helper limpia rutas/DNS
  obsoletas al arrancar. Si la red sigue fallando, reinicia el Mac en lugar de
  editar rutas a mano.

## Limitaciones honestas

- Distribución local por GitHub únicamente; aún no hay release notarizado ni DMG.
- Network Extension se descartó a propósito (requiere la Apple Developer
  Program de pago); se usa `utun` + helper root.
- Un solo túnel a la vez; sin Gateway API, gestión de suscripción ni
  autoactualización.
- Split tunneling solo por direcciones/dominios (sin enrutado por app); modos custom (solo lo listado por el túnel) y exclude (túnel completo excepto lo listado).
- Las redes solo IPv6 dependen del enrutado/DNS IPv6 de la red y de un
  endpoint IPv6 accesible; aún no se ha verificado en vivo en una red solo IPv6.
- Rutas/DNS mediante argv fijo `/sbin/route` y `/usr/sbin/networksetup` (sin
  shell); las API nativas `PF_ROUTE`/`SCDynamicStore` son trabajo futuro.
- Quedan abiertos los huecos del motor P3/P4/P5 (`KeepaliveTimeout`,
  remuestreo de rangos, admit gate solo AWG); `KeepaliveTimeout` se avisa como
  advertencia.
- Aún no hay fijación por firma de código del cliente IPC.
- AmneziaVPN oficial no debe estar conectado a la vez.

## Estructura del repositorio

```text
app/                  app Rust de barra de menús (objc2 + AppKit) y make-app.sh
utun-proto/           librería/binarios del helper (utun-helper, utun-ctl) y tests
vendor/amneziawg-rs/  motor AmneziaWG-RS incluido (Apache-2.0, parcheado)
helper/launchd/       plantilla plist del LaunchDaemon
scripts/              install.sh, install-helper.sh, check_no_secrets.sh, ...
spike/                prueba temprana de loopback del motor (desarrollo)
docs/                 arquitectura, protocolo, parches del motor, auditorías
```

Los crates se compilan por separado (no hay workspace raíz):

```bash
cargo test --manifest-path utun-proto/Cargo.toml
cargo test --manifest-path vendor/amneziawg-rs/Cargo.toml --lib --no-default-features --features amnezia
cargo test --manifest-path app/Cargo.toml
./app/make-app.sh
bash scripts/check_no_secrets.sh
```

## Documentación

- [docs/MENUBAR.md](docs/MENUBAR.md) — uso y comportamiento de la app
- [docs/UTUN_PROTO.md](docs/UTUN_PROTO.md) — protocolo del helper y seguridad
- [docs/ARCHITECTURE_UTUN_REPORT.md](docs/ARCHITECTURE_UTUN_REPORT.md) — arquitectura y verificación
- [docs/ENGINE_PATCHES.md](docs/ENGINE_PATCHES.md) — cambios del motor incluido
- [docs/KEYCHAIN.md](docs/KEYCHAIN.md) — almacenamiento Keychain y firma
- [docs/PUBLICATION_AUDIT.md](docs/PUBLICATION_AUDIT.md) — auditoría previa a la publicación

## Licencia

Apache License 2.0 — ver [LICENSE](LICENSE). Los componentes de terceros y
vendidos están descritos en [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
