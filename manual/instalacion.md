# Instalación, TLS, backup/restore y troubleshooting

## Modos de instalación

### App de escritorio con MSIX (Windows 11)

Experimental. Es la app de escritorio, no el servidor. El paquete `Ellkan_X.Y.Z_x64.msix` de la [Release](https://github.com/athomo001/Ellkan/releases) no está firmado, así que Windows no lo instala con doble clic: hace falta PowerShell **como administrador** (Inicio → escribir `powershell` → *Ejecutar como administrador*).

1. Comprueba la descarga; el resultado tiene que coincidir con la línea del archivo en `SHA256SUMS.txt`:

   ```powershell
   cd $env:USERPROFILE\Downloads
   Get-FileHash .\Ellkan_X.Y.Z_x64.msix
   ```

2. Instálalo:

   ```powershell
   Add-AppxPackage -Path .\Ellkan_X.Y.Z_x64.msix -AllowUnsigned
   ```

Para actualizar, descarga el paquete nuevo y repite el comando: esta instalación no se actualiza sola. Para quitarlo: `Get-AppxPackage Ellkan | Remove-AppxPackage`. La bóveda queda en tu perfil, la misma que usa la instalación MSI; no instales las dos a la vez.

### Docker Compose (oficial, recomendado)

Ver [README.md](../README.md#instalación-rápida) para el paso a paso completo. Un solo comando (`docker compose up -d`) levanta `ellkan` (backend + frontend servidos del mismo binario) y `ellkan-db` (Postgres 18). Las migraciones corren automáticamente al arrancar — no hay paso manual de `migrate`.

#### Imagen publicada o compilada

Cada versión publica la imagen del servidor en `ghcr.io/athomo001/ellkan` con tres etiquetas: `X.Y.Z` (fija), `X.Y` (recibe los parches de esa serie) y `latest` (la última; las betas nunca la mueven). `docker-compose.yml` usa `ghcr.io/athomo001/ellkan:${ELLKAN_VERSION:-latest}`:

| Quiero… | Cómo |
| --- | --- |
| Usar la última versión publicada | `ELLKAN_VERSION=latest` en `.env` (el default) y `docker compose up -d` |
| Fijar una versión (recomendado en producción) | `ELLKAN_VERSION=0.2.0` en `.env`; para actualizar, cambiarla y `docker compose pull ellkan && docker compose up -d ellkan` |
| Recibir sólo parches de una serie | `ELLKAN_VERSION=0.2` |
| Compilar desde el código (cambios propios) | `docker compose up -d --build` |
| Ver qué versión está corriendo | `docker inspect ellkan --format '{{index .Config.Labels "org.opencontainers.image.version"}}'` |

Con `image` y `build` juntos en el compose, `docker compose up` intenta primero descargar la imagen y sólo compila si no la encuentra. Una imagen compilada localmente queda con el mismo nombre que la publicada: el siguiente `docker compose pull` la reemplaza por la oficial.

Antes de pasar a una versión nueva, hacé un [backup](#backup-y-restauración): las migraciones corren solas al arrancar y son sólo hacia adelante (volver a una versión anterior no deshace el esquema).

#### Dirección pública (`ELLKAN_RP_ID` / `ELLKAN_RP_ORIGIN`)

El servidor necesita saber con qué dirección se entra a él: las passkeys quedan atadas a ese dominio y los links de los emails (verificación, recuperación, invitaciones) se arman con él. **Sin las dos variables el servidor no arranca** — antes usaba `localhost` en silencio y las passkeys registradas en un servidor real dejaban de servir.

- Con `docker-compose.yml` no hace falta nada para probar en la misma máquina: si no las definís, usa `localhost` y `http://localhost:${ELLKAN_PORT}`.
- En un servidor, ponelas en `.env` con la dirección real: `ELLKAN_RP_ID=ellkan.tuempresa.com` y `ELLKAN_RP_ORIGIN=https://ellkan.tuempresa.com` (el ID es sólo el dominio; el origen lleva esquema y, si no es el estándar, puerto).
- Con `docker run` sin compose, pasalas con `-e ELLKAN_RP_ID=... -e ELLKAN_RP_ORIGIN=...`.

Cambiarlas después invalida las passkeys ya registradas (quedan atadas al dominio anterior): elegí la dirección definitiva antes de que la gente empiece a usarlo.

Por defecto el backend sirve HTTP plano en `${ELLKAN_PORT:-8080}` — Ellkan nunca termina TLS él mismo salvo que se lo configures explícitamente (ver abajo). Sin nada delante, ese tráfico va sin cifrar en la red — aceptable sólo en `localhost`/una red ya confiable; para cualquier otro caso, elegí una de las dos opciones siguientes.

### TLS: dos formas de cerrar el canal, sin depender de un reverse proxy aparte

**Opción A — Ellkan termina TLS él mismo (recomendado si no querés un contenedor más).** El binario soporta `axum-server`+`rustls` de forma nativa: dos variables de entorno con la ruta a un cert/key PEM, sin proxy ni segundo proceso.

```bash
# 1. Conseguí un cert+key (self-signed para probar, o real vía certbot/tu CA)
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -keyout certs/key.pem -out certs/cert.pem -days 365 -nodes -subj "/CN=tu-dominio.com"
```

Agregá al `environment:` del servicio `ellkan` en `docker-compose.yml`:

```yaml
environment:
  # ...lo que ya había...
  ELLKAN_TLS_CERT_FILE: /certs/cert.pem
  ELLKAN_TLS_KEY_FILE: /certs/key.pem
volumes:
  - ./certs:/certs:ro
```

Las dos variables tienen que estar juntas — con sólo una, el binario falla al arrancar con un error explícito en vez de degradar a HTTP silenciosamente. Con las dos, el puerto configurado pasa a servir HTTPS directamente.

**Opción B — reverse proxy delante** (Caddy, nginx, Traefik) si preferís separar responsabilidades (WAF, renovación automática de Let's Encrypt sin gestionarla vos, etc.) — cualquiera de los tres sirve, no hay una integración especial de Ellkan con ninguno en particular; apuntalo al puerto HTTP interno de `ellkan` como backend.

Con un reverse proxy delante hacen falta dos cosas en `.env`:

1. Si el proxy corre en la misma máquina, `ELLKAN_BIND=127.0.0.1`: el puerto de Ellkan queda accesible sólo para él. Si el proxy es un contenedor de la misma red de Docker, apuntalo a `ellkan:8080` y usá también `ELLKAN_BIND=127.0.0.1`. Si está en otra máquina, limitá con el firewall quién llega a ese puerto.
2. `ELLKAN_TRUSTED_PROXIES` con la IP del proxy tal como la ve Ellkan (varias, separadas por coma). No pongas un rango amplio como `172.16.0.0/12`: cualquiera que llegue al puerto desde una IP de ese rango podría inventar su IP de origen y saltarse los límites (en Docker, las conexiones desde afuera pueden llegar con la IP de la puerta de enlace). Para saber cuál es, mirá la IP de origen en `docker logs ellkan` al entrar a través del proxy.

Sin esto, los límites de solicitudes sin sesión (recuperación de cuenta, enlaces externos, login) ven a todos los usuarios con la IP del proxy y los cuentan como uno solo: alguien que abusa bloquea a todos. Con la variable, Ellkan toma la IP real de `X-Forwarded-For` sólo cuando la conexión viene de ese proxy (el proxy tiene que agregar esa cabecera; Caddy, nginx y Traefik lo hacen por defecto o con `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` en nginx). Un valor inválido hace que el servidor no arranque.

Con `ELLKAN_RP_ORIGIN` en `https://…`, Ellkan manda además `Strict-Transport-Security` (un año): después de la primera visita, el navegador ya no intenta entrar por HTTP. Antes de ponerla, confirmá que el sitio responde bien por HTTPS.

No hay una tercera opción real: el canal tiene que cerrarse en algún punto entre el navegador/extensión y el servidor. La Opción A es la más liviana porque no agrega contenedor ni proceso nuevo.

## Primer administrador: token de instalación

En una instancia vacía, el primer usuario que se registra nace **admin**. Para que nadie que llegue antes que vos se quede con ese rol, ese primer registro **siempre pide un token de instalación**.

> **Ojo con las versiones hasta la 0.1.70 (incluida):** ahí el token era opcional y, sin `ELLKAN_SETUP_TOKEN`, el primer registro nacía admin sin pedir nada. Si la pantalla de registro no muestra el campo «Token de instalación», estás en una de esas: creá tu cuenta antes de exponer la instancia, o pasá a una versión más nueva (`ELLKAN_VERSION=dev` y `docker compose pull`, o `docker compose up -d --build`).

**Sin configurar nada:** mientras la base no tenga usuarios, el servidor genera un token al azar en cada arranque y lo escribe en su log. La pantalla de registro de la web lo pide y muestra el comando para verlo:

Linux/macOS (bash):

```bash
docker logs ellkan 2>&1 | grep "token de instalación"
```

Windows (PowerShell; ahí `grep` no existe):

```powershell
# Sin la «ó» a propósito: la consola de Windows en español (página 850) no la lee igual que Docker.
docker logs ellkan 2>&1 | Select-String "token de instalaci"
```

**Con un token propio** (mínimo 24 caracteres), configuralo en el `environment:` del servicio `ellkan` y no se genera ninguno:

```yaml
environment:
  ELLKAN_SETUP_TOKEN_FILE: /run/secrets/ellkan_setup_token   # o ELLKAN_SETUP_TOKEN: <valor>
```

```bash
openssl rand -base64 32   # genera un valor adecuado
```

En los dos casos se puede pegar en el campo de la pantalla de registro o pasar en el fragmento de la URL: `https://tu-ellkan/register#setup=<token>` (el fragmento no viaja al servidor como parte de la URL ni queda en logs de proxy). Sin el token, o con uno incorrecto, el servidor responde 403. En cuanto existe la primera cuenta el token deja de servir y no se vuelve a generar. Crear el primer admin con la CLI (`ellkan-cli admin create-user`, con acceso directo a la base) no lo necesita.

## Compartir externo (F-26): el link no sirve de nada si nadie de afuera puede alcanzarlo

`/admin/policies/external-share` tiene un toggle **"Compartir externo habilitado"** — activarlo sólo prende la lógica del lado del servidor (crear/expirar/quemar el share). No hace que el link sea alcanzable desde afuera de tu red. Si Ellkan vive detrás de VPN/LAN (lo recomendado para un password manager), un destinatario externo que abre `https://tu-ellkan/s/{id}#{clave}` se encuentra con lo mismo que cualquier otra página interna: la conexión no llega, no es un error de la app.

El link necesita dos cosas del lado del servidor para que alguien de afuera lo pueda abrir: el bundle estático de la SPA y el endpoint `GET /external-shares/{id}` — todo lo demás (`/admin`, `/vault`, `/auth/*`) puede seguir cerrado. Tres formas de resolverlo, de más a menos exposición:

1. **Exponer la instancia entera a internet** — la más simple, pero el resto de la superficie (login, admin) queda alcanzable también, protegida sólo por su propia auth/rate-limit.
2. **Reverse proxy con allowlist de rutas** (Caddy/nginx/Traefik) — dejá pasar sólo `/s/*`, los assets estáticos (`/_app/*` o el hash que arme el build) y `GET /external-shares/*`; bloqueá el resto ahí mismo, antes de que llegue a Ellkan.
3. **Túnel saliente** (Cloudflare Tunnel, Tailscale Funnel, `frp`/`chisel` self-hosted) — Ellkan inicia la conexión hacia afuera, sin abrir ningún puerto entrante en tu firewall. Combinable con la allowlist del punto 2 en el proxy que recibe del túnel.

Si tu instancia va a quedar completamente cerrada y no vas a implementar ninguna de las tres, dejá el toggle **apagado** — mostrarlo prendido sin que el link funcione es peor que no tener el feature.

## Backup y restauración

Comandos completos en [manual/cli.md](cli.md#comandos) (`ellkan-cli admin backup create`/`backup restore`). Los dos usan `pg_dump`/`psql` de la máquina donde corre la CLI (cliente de PostgreSQL 18) y la variable `DATABASE_URL` que se explica ahí.

**Restaurar exige una base vacía**, sin ninguna tabla. El servidor crea las tablas al arrancar, así que hay que restaurar **antes** de arrancarlo:

```bash
# Instancia nueva (con ./secrets ya en su lugar): levantar sólo la base.
docker compose up -d ellkan-db

# Instancia que ya se usó: parar el servidor y recrear la base.
# BORRA todos los datos actuales: hacé un backup antes.
docker compose stop ellkan
docker compose exec ellkan-db sh -c 'dropdb --force -U "$POSTGRES_USER" "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'

# En los dos casos: restaurar y recién después arrancar.
DATABASE_URL="postgres://ellkan:$(cat secrets/postgres_password.txt)@localhost:5433/ellkan" \
  ellkan-cli admin backup restore --input backup.age --identity AGE-SECRET-KEY-...
docker compose up -d
```

El restore es una sola transacción: ante cualquier error (base no vacía, archivo truncado, SQL que falla) termina con error y no deja nada aplicado.

Puntos operativos:

- **El backup es del sistema completo** (todas las tablas vía `pg_dump` en streaming, cifrado con [`age`](https://github.com/FiloSottile/age) antes de tocar disco — nunca queda un dump en claro) — no hay backup parcial (sólo-vault, sólo-usuarios, etc.) en v1.
- **La clave privada `age` de restauración no vive en la instancia** — guardala aparte (gestor de secretos, un lugar frío) desde el mismo momento en que generás el par de claves. Perder esa clave privada hace el backup irrecuperable — no hay puerta trasera, es cifrado real.
- **Restaurar no reimporta `ellkan_secrets_key.txt`**: ese archivo es del *servidor*, no está en el backup. Con una clave distinta a la original quedan indescifrables el TOTP de login (cada usuario tiene que reconfigurarlo), la contraseña de SMTP (deja de salir el correo), la contraseña de la cuenta de directorio LDAP y la clave de firma del servidor (fallan los avisos firmados de revocación a las apps de escritorio). Restaurá el `ellkan_secrets_key.txt` original junto con los datos, guardado en el mismo lugar frío que la clave `age`.

## Ver qué está pasando (logs)

```bash
docker logs -f ellkan                      # en vivo
docker logs ellkan --since 10m | grep -E "WARN|ERROR"   # sólo problemas recientes
```

Sin configurar nada, el servidor registra lo que sale mal: arranque, solicitudes rechazadas (4xx), límites de solicitudes (429) y fallos del servidor (5xx). Cada línea trae método, ruta, IP de origen, `actor_id` (si había sesión), status y latencia. Nunca headers, cuerpo ni secretos.

| Nivel | Qué significa |
| --- | --- |
| `ERROR` … `solicitud falló en el servidor` | 5xx: bug o problema de base de datos. Revisar la línea anterior para el detalle |
| `WARN` … `límite de solicitudes por IP agotado` (`limite="ip"`) | Muchas solicitudes **sin sesión** desde la misma IP (10/s, ráfaga 250): intentos de login, registro, recuperación, enlaces públicos. Posible abuso |
| `WARN` … `límite de solicitudes por usuario agotado` (`limite="usuario"`) | Un mismo usuario con sesión pidiendo demasiado rápido (20/s, ráfaga 300). Los usuarios con sesión no comparten cupo aunque estén detrás de la misma IP |
| `INFO` … `solicitud rechazada` | 4xx normal: sesión vencida, sin permiso, dato inválido |

Para ver también cada solicitud exitosa, definí `RUST_LOG=ellkan_backend=debug` en el `environment:` del servicio `ellkan` y recreá el contenedor (`docker compose up -d ellkan`). `RUST_LOG` reemplaza al filtro por defecto (`warn,ellkan_backend=info`).

En la web y en la app de escritorio, el error real de una pantalla que no carga queda en la consola de DevTools (F12 → Console).

## Problemas comunes y cómo repararlos

| Síntoma | Causa | Reparación |
| --- | --- | --- |
| El contenedor `ellkan` no arranca: "migration … was previously applied but has been modified" | El checksum de una migración ya aplicada no coincide con el archivo. Puede ser un archivo alterado (revisalo antes que nada) o un disco que reescribió el archivo (visto en NTFS/FUSE) | Si confirmaste que el contenido es el correcto, arrancá **una sola vez** con `ELLKAN_MIGRATE_REPAIR_CHECKSUMS=true`, verificá en el log que reparó el checksum y quitá la variable. No la dejes fija en el compose: mientras está prendida, una migración alterada pasa sin aviso |
| El contenedor `ellkan` no arranca, log menciona una migración | Migraciones corren automáticamente al boot (forward-only, sin rollback) — una migración que falla a mitad de camino puede dejar el schema en un estado intermedio | Revisá el log completo del contenedor (`docker logs ellkan`) para identificar cuál migración falló; si es un `CHECK`/`UNIQUE` violado por datos preexistentes de una versión vieja, hace falta limpiar esos datos a mano antes de reintentar — no hay downgrade automático |
| `ellkan-cli` no puede conectar a Postgres aunque el contenedor esté sano | `DATABASE_URL` de la CLI (host) usa `localhost:${POSTGRES_PORT}`, **no** el mismo valor que `secrets/database_url.txt` (que usa el hostname interno `ellkan-db`, sólo resuelve dentro de la red de Docker) | Usar el `DATABASE_URL` armado con `localhost`, ver el snippet en [manual/cli.md](cli.md#administración-ellkan-cli-admin-subcomando) |
| `ellkan-cli`/`docker` no ven el daemon aunque Docker Desktop esté corriendo (Linux con Docker Desktop instalado) | El contexto de Docker activo puede seguir apuntando al socket de Docker Desktop en vez del daemon real del sistema — nos pasó en desarrollo | `docker context ls` para confirmar, `docker context use default` para volver al daemon real |
| `docker compose up` falla con el password de Postgres / la URL no parsea bien el puerto | `postgres_password.txt` generado con caracteres que rompen una URL (`+`, `/` — típico si se generó con `base64` en vez de `hex`) | Regenerar con `openssl rand -hex 24` (nunca `base64`) para ese archivo puntual — ver [secrets/README.md](../secrets/README.md) |
| `docker compose up` falla en Windows con `invalid mount config for type "bind": bind source path does not exist: /run/desktop/mnt/host/e/.../secrets/postgres_password.txt`, aunque el archivo existe | Docker Desktop quedó con una vista vieja del disco (típico si el disco se montó o cambió después de que Docker arrancó): ve la carpeta `secrets/` **vacía**. Para confirmarlo: `docker run --rm -v "E:/ruta/a/Ellkan/secrets:/s" alpine ls /s` no lista nada | Reiniciar Docker Desktop (ícono de la bandeja → Restart). Si no alcanza, `wsl --shutdown` y volver a abrir Docker Desktop. Repetir el `docker run ... ls /s`: tiene que listar los tres archivos. Si sigue vacío, revisar que el disco esté habilitado en Docker Desktop → **Settings → Resources → File sharing / WSL integration** |
| En Windows, después de reiniciar el PC o Docker Desktop, `ellkan` queda en `Restarting` y `docker logs ellkan` repite `no se pudo leer el archivo de ELLKAN_SECRETS_KEY_FILE: Permission denied (os error 13)` (o el de `DATABASE_URL_FILE`). Postgres arranca bien | Pasaba con el `docker-compose.yml` anterior, que montaba los secretos directo desde el disco de Windows: cuando Docker Desktop se reinicia solo (por ejemplo al despertar del Ahorro de recursos) vuelve a levantar `ellkan` antes de que el disco esté listo, y el archivo queda ilegible para el usuario sin privilegios del servidor. Ahora el servicio `ellkan-secretos` copia los secretos a un volumen de Docker en cada `docker compose up` y el servidor los lee de ahí, así que ese reinicio ya no lo afecta | Actualizar `docker-compose.yml` a la versión actual y correr `docker compose up -d`. Si no podés actualizar todavía: `docker compose up -d --force-recreate --no-build ellkan` lo destraba hasta el próximo reinicio de Docker. Recordá que si cambiás un archivo de `secrets/` hay que correr `docker compose up -d` para que se copie |
| Con TLS activado en `/admin/smtp`, el envío falla en el handshake | Ellkan elige el modo por el puerto: 465 = TLS directo, cualquier otro (587) = STARTTLS obligatorio. Un relay que en 465 sólo habla STARTTLS, o en 587 no lo ofrece, no conecta | Usar el puerto que el proveedor documenta para cada modo (465 TLS, 587 STARTTLS) |
| `docker stop` tarda unos segundos | Esperado: Ellkan termina las solicitudes en curso (hasta 20 s) antes de salir; `stop_grace_period: 30s` en el compose le da margen. Sin eso Docker lo mata a los 10 s | Nada que hacer; para un apagado inmediato, `docker kill` |
| Login nuevo pide un código por email y nunca llega | SMTP no configurado todavía — el poller de envío es un stub hasta que se configure un relay real | Configurar SMTP en `/admin/smtp` (necesita un admin ya existente — para el primer admin, usar `ellkan-cli admin create-user --role admin`, que marca el dispositivo como conocido y no depende de email) |
| El contenedor `ellkan` no arranca: "falta ELLKAN_RP_ID" (o `ELLKAN_RP_ORIGIN`) | El servidor no sabe con qué dirección se entra a él (típico con `docker run` sin el compose) | Definir las dos variables con la dirección real, ver [Dirección pública](#dirección-pública-ellkan_rp_id--ellkan_rp_origin) |
| El contenedor `ellkan` no arranca al actualizar: "Hay cuentas cuyo email sólo difiere en mayúsculas" | Desde esta versión un email es una sola cuenta sin importar mayúsculas, y la base tiene dos (por ejemplo `Ana@x.com` y `ana@x.com`). El log las lista | Dejar una sola por email: desactivar o borrar la otra (o cambiarle el email) directo en Postgres, por ejemplo `docker compose exec ellkan-db psql -U ellkan -c "update users set email = 'ana+viejo@x.com' where email = 'Ana@x.com';"`, y volver a levantar. Ojo: la cuenta a la que se le cambia el email ya no puede abrir su clave privada (el email es parte del cifrado); usalo sólo para la que se va a descartar |
| El puerto 8080 (u otro elegido) ya está ocupado al levantar | Otro proceso/contenedor usando el mismo puerto en el host | Cambiar `ELLKAN_PORT` en `.env` antes de `docker compose up`, o liberar el puerto |
| TLS in-process no arranca, error menciona `ELLKAN_TLS_CERT_FILE`/`KEY_FILE` | Sólo una de las dos variables está seteada, o la ruta no es legible dentro del contenedor (volumen no montado) | Confirmar que las dos estén presentes y que el `volumes:` del compose realmente monte el directorio con los PEM — ver la Opción A de arriba |
| Cliente de navegador rechaza el cert TLS in-process | Cert self-signed sin que el navegador/SO lo tenga como confiable | Esperado con self-signed — para producción real, usar un cert de una CA pública (certbot/Let's Encrypt es el camino más simple), o instalar el cert self-signed como confiable en cada cliente sólo para pruebas |
| Reconstruiste la imagen pero no ves ningún cambio en la app | Casi siempre es el **navegador** sirviendo el bundle JS/CSS viejo desde su propia caché HTTP, no Docker | Ver los comandos paso a paso en [Reconstruir sin caché](#reconstruir-sin-caché-cuando-un-cambio-no-aparece) más abajo |

### Reconstruir sin caché (cuando un cambio no aparece)

Los pasos 2 y 3 son para cuando compilás desde el código. Con la imagen publicada, el equivalente del paso 2 es `docker compose pull ellkan && docker compose up -d ellkan` (y el 3 no aplica).

Para copiar y pegar, en orden — parar apenas uno de estos resuelva el problema, no hace falta llegar al 3:

**1. Hard refresh del navegador** (la causa más común, ni siquiera es Docker) — `Ctrl+Shift+R` en Windows/Linux, `Cmd+Shift+R` en Mac. O más simple todavía, probar en una ventana privada/incógnito para descartar la caché de una sola vez.

**2. Confirmar que el contenedor realmente se recreó** con la imagen nueva (falta muy común: correr `build` y olvidarse del `up -d` después, que es el paso que efectivamente reemplaza el contenedor corriendo):

```bash
docker compose build ellkan
docker compose up -d ellkan
docker inspect ellkan --format 'Imagen creada: {{.Created}}'
```

La fecha que imprime el último comando tiene que ser de ahora — si es vieja, el `up -d` no se aplicó (revisá que no haya dado error).

**3. Sólo si 1 y 2 no alcanzaron** — forzar un build totalmente limpio, sin ninguna capa cacheada (más lento, recompila todo desde cero, unos varios minutos):

```bash
docker compose build --no-cache ellkan
docker compose up -d ellkan
```

## Requisitos de hardware — estimación razonada, no medida con carga real

**Importante:** esta tabla es un cálculo de ingeniería a partir de lo que el código realmente hace, no el resultado de un load-test contra una instancia real (todavía no se corrió uno). Tratala como punto de partida, no como garantía.

Lo que de verdad determina el techo de concurrencia hoy:

- **El pool de conexiones a Postgres es de 30 por defecto** (antes el default de `sqlx`, 10). Es el límite de cuántos requests pueden estar tocando la base al mismo tiempo. Se cambia con la variable `ELLKAN_DB_MAX_CONNECTIONS` en el `environment:` del servicio `ellkan`; dejarlo por debajo del `max_connections` de Postgres (100 por defecto). Medido (2026-10-17, build de debug): 25 usuarios importando 200 claves cada uno al mismo tiempo, desde la misma IP, crearon las 5.000 en 34 s sin ningún rechazo.
- **La derivación de clave (Argon2id) corre 100% client-side** (navegador/CLI del usuario, WASM) — el servidor nunca la computa. Esto es una diferencia real contra un backend "tradicional" con auth por password: el costo de CPU más pesado de un login no le pega al servidor.
- El binario del servidor no tiene runtime pesado (sin JVM, sin Node en producción — imagen final `distroless`, 60.7 MB medidos) — el grueso del consumo de RAM en producción es el propio Postgres (buffer cache), no el proceso de Ellkan.

| | Mínimo | Recomendado |
| --- | --- | --- |
| CPU | 1 vCPU | 2 vCPU |
| RAM | 512 MB | 2 GB |
| Disco | 1 GB + tamaño de los datos | 10 GB + tamaño de los datos |
| Usuarios totales registrados | hasta ~50 | cientos a bajos miles |
| Usuarios concurrentes activos | ~25 importando a la vez (medido, pool de 30) | ~50-100 (con `ELLKAN_DB_MAX_CONNECTIONS` subido y Postgres con más RAM para buffer cache) |

Si tu organización va a superar esos órdenes de magnitud, lo correcto es medir contra tu propia carga real (`oha`/`wrk` contra `/auth/challenge` y `/resources` con un dataset representativo) en vez de confiar en esta estimación — subí un issue o correlo vos mismo, la app no tiene ninguna telemetría que se lo reporte a nadie por default.
