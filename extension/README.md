# Extensión de navegador — Ellkan

Autor: Athan Espinoza

Extensión de navegador (Manifest V3) para Chrome, Edge, Brave, Opera, Firefox y Safari. Comparte el mismo núcleo criptográfico (WebAssembly) que el backend y el frontend web — ningún secreto se descifra fuera del dispositivo del usuario.

## Instalar una versión publicada

Si usás la app de escritorio, no hace falta nada de esto: la app trae la extensión y la instala en los navegadores que elijas.

Si no, descargá el archivo de tu navegador desde [Releases](https://github.com/athomo001/Ellkan/releases/latest):

- **Chrome, Edge, Brave u Opera** (`ellkan-<navegador>-X.Y.Z.zip`): descomprimilo en una carpeta que no vayas a borrar, abrí la página de extensiones (`chrome://extensions`, `edge://extensions`, `brave://extensions` u `opera://extensions`), activá el **modo desarrollador**, tocá **Cargar descomprimida** y elegí esa carpeta. No se actualiza sola: con cada versión nueva, reemplazá el contenido de la carpeta y tocá **Recargar** en la tarjeta de la extensión.
- **Firefox** (`ellkan-firefox-X.Y.Z.xpi`): si la versión viene firmada, arrastrá el `.xpi` a una ventana de Firefox (o `about:addons` → engranaje → **Instalar complemento desde archivo**). Si no está firmada, Firefox sólo la acepta como complemento temporal: `about:debugging#/runtime/this-firefox` → **Cargar complemento temporario** (se quita al cerrar Firefox).

## Requisitos (para compilarla)

- Node.js + [pnpm](https://pnpm.io/)
- `zip` (CLI, para empaquetar) — ya viene instalado en la mayoría de distros Linux/macOS
- Chrome instalado, sólo si querés generar el `.crx` firmado (opcional, el resto del empaquetado no lo necesita)

## Instalación

```bash
pnpm install
```

## Desarrollo

```bash
pnpm check          # tipos (tsc --noEmit)
pnpm check:self      # self-checks sin navegador (node run-self-check.mjs)
node build.mjs       # build sin empaquetar, deja el resultado en dist/ (BROWSER=chrome por default)
BROWSER=firefox node build.mjs
BROWSER=safari node build.mjs
```

Para probar un cambio en un navegador real sin empaquetar: `node build.mjs` y después cargar `dist/` como extensión sin empaquetar (`chrome://extensions` → modo desarrollador → "Cargar descomprimida", o el equivalente en cada navegador).

## Empaquetar

```bash
pnpm run package                 # los 6 artefactos, bump de patch (equivale a: node cli.mjs)
node cli.mjs -b firefox          # sólo uno
node cli.mjs -b chrome,edge      # sólo esos (coma o -b repetido; también posicionales)
node cli.mjs --version minor     # sube la minor y empaqueta todo
node cli.mjs --dry-run           # muestra qué haría, sin escribir nada
node cli.mjs --help              # todas las banderas
```

`cli.mjs` es el punto de entrada con banderas; `pnpm run package` lo llama sin argumentos (mismo resultado que antes). `pnpm run package -- <banderas>` también sirve.

| Bandera | Efecto |
|---|---|
| `-b, --browser <lista>` | Navegadores a empaquetar (coma o `-b` repetido), o `all`. Default: `all`. También como posicionales: `node cli.mjs firefox chrome`. |
| `-v, --version <spec>` | `patch` (default) · `minor` · `major` · `x.y` · `x.y.z` · `keep` |
| `--keep` | Atajo de `--version keep` — no toca la versión |
| `--no-crx` | No firmar el `.crx` de Chrome |
| `-o, --out <dir>` | Carpeta de salida (default: `extension/`) |
| `-n, --dry-run` | Mostrar el plan sin construir ni escribir |
| `--check` | Correr antes `pnpm check` + `pnpm check:self`; aborta si fallan |
| `-l, --list` | Listar navegadores y cuáles se automatizan |

Genera, en la raíz de `extension/` (o en `--out`):

| Archivo | Navegador |
|---|---|
| `ellkan-chrome.zip` | Chrome |
| `ellkan-edge.zip` | Edge |
| `ellkan-brave.zip` | Brave |
| `ellkan-opera.zip` | Opera |
| `ellkan-firefox.xpi` | Firefox |
| `ellkan-chrome.crx` | Chrome, firmado (opcional — sólo si Chrome está instalado en la máquina) |

Edge/Brave/Opera son Chromium con Manifest V3 sin ninguna diferencia de manifest respecto a Chrome hoy, así que sus `.zip` salen del mismo build — no hay un build separado por cada uno. Safari queda afuera de este script porque requiere Xcode: lo empaqueta el job `safari` del workflow de Releases (`.github/workflows/release.yml`), que convierte el build `BROWSER=safari` con `safari-web-extension-converter` y lo compila sin firmar. `node cli.mjs -b safari` sólo recuerda el paso manual.

### Versionamiento automático

`pnpm run package` sube sola el último dígito de la versión (patch) antes de construir nada — se guarda en `package.json` y `manifest.source.json` a la vez (siempre quedan iguales entre sí). No hace falta tocar ningún archivo a mano para esto:

```bash
pnpm run package   # ej. 0.1.34 -> 0.1.35, y ese 0.1.35 es el que queda empaquetado
```

Para subir mayor/minor con reset del patch a `0`, o fijar una versión exacta, se hace en la misma corrida del empaquetado:

```bash
node cli.mjs --version minor    # 0.2.7 -> 0.3.0 y empaqueta
node cli.mjs --version major    # 0.2.7 -> 1.0.0 y empaqueta
node cli.mjs --version 1.4.2    # fija exacta y empaqueta
node cli.mjs --keep             # empaqueta sin tocar la versión
```

O por separado, **antes** de empaquetar (equivalente para `x.y`):

```bash
node version.mjs --set 0.2   # cualquier versión actual -> 0.2.0
node version.mjs --set 1.0   # cualquier versión actual -> 1.0.0
pnpm run package              # empaqueta con esa versión (y de ahí en más sigue sumando el patch: 0.2.1, 0.2.2, ...)
```

(`pnpm run version:set -- 0.2` hace lo mismo — el `--` es necesario para que pnpm le pase el `0.2` al script en vez de interpretarlo como una opción propia; si te olvidás del `--`, usar `node version.mjs --set 0.2` directo es más simple.)

El `.crx` se firma con `ellkan-chrome.pem` (ya en el repo) — mantiene el mismo ID de extensión entre versiones. Si Chrome no está instalado, el script avisa y sigue sin generar el `.crx` (no es un error duro).

## Estructura

```
extension/
├── manifest.source.json   Manifest único — claves con prefijo __chrome__/__firefox__/__safari__
│                          se resuelven según el navegador de destino al buildear.
├── build.mjs              Resuelve el manifest + arma background.js/content.js/popup/ en dist/.
├── cli.mjs                Punto de entrada con banderas (-b, --version, --no-crx, --out,
│                          --dry-run, --check, --list). Empaqueta todos los navegadores o los pedidos.
├── package.mjs            Compatibilidad: `pnpm run package` / `node package.mjs` → delega en cli.mjs.
├── version.mjs            Bump patch/minor/major o fijar x.y / x.y.z (resolverVersion/aplicarVersion).
│
├── src/
│   ├── background/        Service worker — toda la lógica real corre acá.
│   │   ├── services/        Lógica de negocio (auth-service, vault-service, lock-service,
│   │   │                    autofill-service, sesion-service, wasm.ts).
│   │   ├── controllers/     Validan la forma del pedido y delegan al service correspondiente.
│   │   ├── storage/         Los distintos niveles de storage: cuenta-storage (servidor/email,
│   │   │                    persistente), sesion-storage (claves/sesión, volátil), device-storage
│   │   │                    (token de dispositivo, persistente), metadata-cache (metadata cifrada).
│   │   ├── pagemod.ts        Registra cada conexión (Port) entrante.
│   │   ├── event.ts          Enruta cada mensaje del popup/content script al controller que le toca —
│   │   │                    acá está la tabla completa de rutas (`AUTH_LOGIN`, `VAULT_LISTAR`, etc.).
│   │   ├── port-manager.ts   Anti-spoofing: valida que una reconexión venga del mismo tab/frame.
│   │   └── index.ts          Entry point del service worker.
│   │
│   ├── content/            Content script — se inyecta en cada página visitada (detección de
│   │                       campos de login + autofill). Nunca recibe la bóveda completa, sólo
│   │                       coincidencias ya resueltas por el background.
│   │
│   ├── popup/              Lo que se ve al abrir la extensión (HTML/CSS/TS, sin framework).
│   │   ├── index.html        Todas las "vistas" del popup (login, desbloqueo, MFA, vault, detalle
│   │   │                    de un ítem, formulario de crear/editar, generador de contraseñas, etc.)
│   │   │                    viven en un único HTML, mostradas/ocultadas por clase.
│   │   ├── main.ts            Toda la lógica del popup: qué vista mostrar, manejo de formularios,
│   │   │                    generador de contraseñas, etc.
│   │   ├── styles.css         Estilos del popup.
│   │   ├── conexion.ts         Helpers puros (armar el comando ssh/ftp/etc., resolver favicons).
│   │   ├── passphrase-generator.ts  Generador de frases de paso en español (modo "Frase de paso"
│   │   │                          del generador de contraseñas), 100% local.
│   │   └── diccionario-frases.ts    El diccionario en sí (sólo el array de palabras) — separado
│   │                              para poder agregar/sacar palabras sin tocar la lógica de arriba.
│   │
│   ├── shared/             Código compartido entre content script y popup (cliente de mensajería).
│   └── browser-api.ts      Única capa que llama `chrome.*`/`browser.*` directo — todo lo demás
│                          pasa por acá, para no repetir diferencias entre navegadores en cada archivo.
│
├── self-check.ts           Chequeos sin navegador real (mockea `chrome.runtime.Port`/`chrome.alarms`).
├── self-check-storage.ts   Chequeos de storage con el wasm real (AEAD real, no mockeado).
├── self-check-auth.ts      Chequeos contra un backend real corriendo (login, MFA, vault, autofill) —
│                          no corre por default, sólo con `node run-self-check.mjs self-check-auth.ts`.
└── run-self-check.mjs      Corredor de los self-checks de arriba.
```

## Cómo funciona, en una vuelta rápida

1. **Mensajería**: el popup y el content script hablan con el service worker por un `Port` persistente (`PortClient`/`PortManager`). Cada mensaje trae un `tipo` (ej. `AUTH_LOGIN`, `VAULT_LISTAR`) que `event.ts` enruta a su `Controller`, que valida la forma del pedido y delega al `Service` real.
2. **Storage en capas**: la clave privada no se guarda descifrada en disco — se reconstruye a partir de la passphrase al iniciar sesión o desbloquear. Mientras la sesión está abierta, las claves ya desenvueltas y el `session_id` viven en `storage.session`, que el navegador mantiene en memoria y borra al cerrarse. Servidor y email, en cambio, quedan guardados de forma permanente tras el primer login y no se vuelven a pedir salvo que el usuario cierre sesión a propósito.
2bis. **Con la app de escritorio**: si la app de Ellkan está abierta en el mismo equipo, el servidor viene puesto como *App de escritorio de este equipo* y la extensión le habla por **native messaging** (`src/background/transporte.ts`): el navegador lanza `ellkan_nm_host.exe` y le pasa los pedidos por stdin/stdout, y el host se los entrega a la app por una tubería con nombre de este usuario. No hay puerto ni tráfico de red, ni siquiera por `127.0.0.1`. Por eso el manifiesto pide el permiso `nativeMessaging` y, en Chromium, lleva `key`: el ID de la extensión queda fijo (`elhbohglogkkcnkcjkecpjopoaiokfcj`) y es el único que la app registra como autorizado.
3. **Sesión inteligente**: un timer (`chrome.alarms`, sobrevive a que el navegador duerma el service worker) bloquea la extensión tras los minutos de inactividad de la preferencia «Auto-bloqueo» de la cuenta (15 por defecto; vacío = sin bloqueo por tiempo), y también al bloquear la pantalla del sistema — para desbloquear pide la Contraseña Master y, si la cuenta tiene un segundo factor configurado, un código real. Reiniciar el navegador sólo pide la Contraseña Master. Cerrar sesión a propósito borra todo (servidor, email, y el reconocimiento de este dispositivo) — el próximo inicio es desde cero.
4. **Autofill**: el content script detecta campos de contraseña en la página, pide al background las coincidencias por dominio (el matching corre en el background — la bóveda completa nunca se manda a una página visitada), y ofrece un menú inline (aislado del resto de la página) para completar usuario/contraseña con un clic.
5. **wasm compartido**: el mismo binario WebAssembly del núcleo criptográfico que usa el frontend web se reusa acá tal cual — nunca se reimplementa una segunda vez la criptografía en TypeScript puro.
