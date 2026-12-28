// Autor: Athan Espinoza

pub mod account_recovery;
pub mod admin;
pub mod audit;
pub mod auth;
pub mod b64;
pub mod config;
pub mod csv_seguro;
// El código del módulo `desktop` vive físicamente en `app-escritorio/backend-desktop/`
// (fuera de `backend/src/`) — pedido explícito del usuario, 2026-09-16: todo el
// código del modo escritorio junto en `app-escritorio/`, no repartido por el resto
// del código. `#[path]` lo mantiene lógicamente parte de este crate (sigue
// resolviendo `crate::auth::...`, `crate::resources::...`, etc. con normalidad)
// aunque el archivo no esté en la ubicación que Rust asume por default.
pub mod datos_personales;
#[cfg(feature = "desktop")]
#[path = "../../app-escritorio/backend-desktop/mod.rs"]
pub mod desktop;
pub mod directory_sync;
pub mod emergency_access;
pub mod error;
pub mod eventos;
pub mod export;
pub mod external_shares;
pub mod folders;
pub mod groups;
pub mod ip_cliente;
pub mod legal_links;
pub mod me;
pub mod metadata;
pub mod mfa;
pub mod notificaciones;
pub mod observabilidad;
pub mod offline_policy;
pub mod passkeys;
pub mod password_policy;
pub mod rate_limit;
pub mod recovery_kit;
pub mod reports;
pub mod resources;
pub mod retention;
pub mod revocacion;
pub mod scim;
pub mod self_registration;
pub mod sesiones;
pub mod sharing_policy;
pub mod smtp_config;
pub mod sso;
pub mod state;
pub mod sync;
pub mod system_status;
pub mod tags;
pub mod update_check;
pub mod users_admin;
pub mod validacion;

use std::time::Duration;

use axum::Router;
use axum::http::{HeaderName, HeaderValue};
use axum::routing::{delete, get, post, put};
use tower_governor::GovernorLayer;
use tower_governor::governor::GovernorConfigBuilder;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;
use tracing::field::Empty;

use state::AppState;

/// F-30/`04-seguridad-y-amenazas.md` §4: CSP estricta porque todo el modelo
/// zero-knowledge depende de que el JS/WASM servido sea exactamente el
/// correcto — si el bundle se altera (build/CDN comprometido), el atacante
/// controla el código que descifra sin romper ningún cifrado. `'wasm-unsafe-eval'`
/// es la directiva específica de CSP nivel 3 que exige WASM, no
/// `unsafe-eval` genérico. `style-src` deliberadamente sin restringir (no
/// pedido por la spec).
///
/// **`script-src` NO va acá** — corrección real, no la nota original de este
/// comentario (que asumía "Svelte no inyecta `<script>` inline" sin haberlo
/// probado nunca contra un navegador real): SvelteKit sí inyecta un
/// `<script>` inline chico en `index.html` (el bootstrap que hace
/// `Promise.all([import(...)])` para arrancar la app) — sin `unsafe-inline`,
/// ese script necesita su hash SHA-256 exacto en `script-src`, y ese hash
/// cambia en cada build (los nombres de archivo hasheados cambian). Un
/// header estático con un hash fijo se habría roto en el próximo build. La
/// solución real: `frontend/vite.config.ts` (`csp: { mode: 'hash' }`) hace
/// que SvelteKit calcule el hash correcto en cada build y lo inyecte solo
/// en un `<meta http-equiv="Content-Security-Policy">` — `script-src` queda
/// gobernado por ese `<meta>`, nunca por este header. El resto de las
/// directivas sí puede (y debe) seguir acá: `frame-ancestors` en particular
/// **tiene que** ser un header, un `<meta>` lo ignora por especificación.
///
/// QA-27: las dos políticas (header y `<meta>`) se aplican a la vez, así que
/// acá NO puede ir `default-src`: valdría también para scripts y bloquearía
/// el `<script>` inline, cuyo hash sólo conoce el `<meta>`. En su lugar, cada
/// tipo de carga por separado, para que un XSS no pueda sacar datos a otro
/// sitio (`connect-src`, `img-src`, `form-action`). El único destino externo
/// es HIBP (comprobación opcional de contraseñas filtradas, `lib/salud`).
/// `style-src` queda sin restringir: Svelte usa atributos `style` inline. La
/// app de escritorio no pasa por acá: su CSP está en `tauri.conf.json`.
const CSP: &str = "object-src 'none'; frame-ancestors 'none'; base-uri 'self'; connect-src 'self' https://api.pwnedpasswords.com; img-src 'self' data: blob:; font-src 'self' data:; worker-src 'self' blob:; manifest-src 'self'; media-src 'none'; frame-src 'none'; form-action 'self'";

/// QA-27: la app no usa ninguna de estas APIs; negarlas acota lo que podría
/// pedir un script inyectado. WebAuthn y el portapapeles quedan con su valor
/// por defecto (sólo el propio origen).
const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), hid=()";

/// QA-27: HSTS sólo si la dirección pública es `https://`. Sobre HTTP el
/// navegador lo ignora igual (RFC 6797 §8.1), y una instalación local por
/// `http://localhost` no debe quedar pegada a HTTPS. Sin `includeSubDomains`:
/// Ellkan no sabe qué otros servicios viven en los subdominios.
const HSTS: &str = "max-age=31536000";

fn header_estatico(nombre: &'static str, valor: &'static str) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::overriding(HeaderName::from_static(nombre), HeaderValue::from_static(valor))
}

/// Si la ruta lleva un token (reset por kit, enlaces), al log va la plantilla:
/// el token sirve para operar sobre la cuenta.
fn ruta_para_log<'a>(plantilla: Option<&'a str>, ruta: &'a str) -> &'a str {
    plantilla.filter(|p| p.contains("{token}")).unwrap_or(ruta)
}

/// Respuesta del limitador por IP. Antes era el texto plano por defecto de
/// `tower_governor` ("Too Many Requests! Wait for 0s"): los clientes hacían
/// `JSON.parse` sobre eso y mostraban un error genérico, y no quedaba nada en
/// el log. Ahora es el mismo envelope JSON que cualquier otro error de la API,
/// con los headers `retry-after`/`x-ratelimit-after` que trae el limitador, y
/// el rechazo se registra con la ruta y la IP del span de `TraceLayer` (la IP
/// la agrega `ip_solo_en_abuso`).
/// Pendiente #21 (minimización): la IP del cliente no va en los logs de cada
/// solicitud, sólo en los rechazos por límite de solicitudes (429), donde
/// hace falta para saber quién abusa. Se anota en el span `http_request`, así
/// la lleva el WARN «solicitud rechazada por límite de solicitudes».
async fn ip_solo_en_abuso(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let ip = req.extensions().get::<axum::extract::ConnectInfo<std::net::SocketAddr>>().map(|c| c.0.ip());
    let respuesta = next.run(req).await;
    if respuesta.status() == axum::http::StatusCode::TOO_MANY_REQUESTS
        && let Some(ip) = ip
    {
        tracing::Span::current().record("ip", tracing::field::display(ip));
    }
    respuesta
}

fn respuesta_limite_por_ip(err: tower_governor::GovernorError) -> axum::response::Response {
    use axum::response::IntoResponse;
    let (espera_s, headers) = match err {
        tower_governor::GovernorError::TooManyRequests { wait_time, headers } => (wait_time, headers),
        tower_governor::GovernorError::Other { headers, .. } => (0, headers),
        tower_governor::GovernorError::UnableToExtractKey => (0, None),
    };
    tracing::warn!(limite = "ip", espera_s, "límite de solicitudes por IP agotado");
    let mut respuesta = crate::error::ApiError::from(crate::error::DomainError::RateLimited).into_response();
    if let Some(headers) = headers {
        respuesta.headers_mut().extend(headers);
    }
    respuesta
}

/// PBL-08-005 (`04-seguridad-y-amenazas.md` línea 125): CSP sola no alcanza,
/// un set de headers. Aplicado globalmente (incluida la API JSON) — inerte
/// ahí, pero evita duplicar la capa entre rutas de API y estáticas.
fn capa_headers_seguridad(router: Router) -> Router {
    let con_https = std::env::var("ELLKAN_RP_ORIGIN").is_ok_and(|o| o.trim().starts_with("https://"));
    let router = if con_https {
        router.layer(header_estatico("strict-transport-security", HSTS))
    } else {
        router
    };
    router
        .layer(header_estatico("content-security-policy", CSP))
        .layer(header_estatico("permissions-policy", PERMISSIONS_POLICY))
        .layer(header_estatico("x-content-type-options", "nosniff"))
        .layer(header_estatico("referrer-policy", "same-origin"))
        .layer(header_estatico("cross-origin-opener-policy", "same-origin"))
        .layer(header_estatico("cross-origin-resource-policy", "same-origin"))
}

/// Orígenes de la app de escritorio (Tauri), los únicos que pueden llamar a la
/// API desde otro origen: vincular una bóveda local a este servidor (F-47)
/// sale del webview de la app, no de una página servida por este backend.
/// `tauri://localhost` es Linux/macOS; `http(s)://tauri.localhost`, Windows.
const ORIGENES_ESCRITORIO: [&str; 3] = ["tauri://localhost", "http://tauri.localhost", "https://tauri.localhost"];

/// CORS sólo para la app de escritorio. Un navegador no deja que una página
/// declare un `Origin` ajeno, así que ningún sitio web puede pasar por uno de
/// estos orígenes; la autenticación es por `Authorization: Bearer` (sin
/// cookies), así que no hace falta `allow_credentials`. Clientes que no son
/// navegadores (CLI) ignoran CORS de todas formas. Va por fuera del resto de
/// las capas para responder el preflight `OPTIONS` antes del ruteo, que si no
/// devuelve 405.
fn capa_cors() -> CorsLayer {
    use axum::http::{Method, header};
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(ORIGENES_ESCRITORIO.map(HeaderValue::from_static)))
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE])
        .allow_headers([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            header::IF_MATCH,
            header::IF_NONE_MATCH,
            // Token del solicitante de Account Recovery (`GET /account-recovery/requests/{id}`).
            header::HeaderName::from_static("x-ellkan-recovery-token"),
        ])
        // `ETag` de `GET /me/avatar`: la app lo guarda para no volver a bajar la foto.
        .expose_headers([header::ETAG])
        .max_age(std::time::Duration::from_secs(3600))
}

/// `ELLKAN_FRONTEND_DIST` (default `frontend/build`, relativo al `cwd` del
/// proceso) en vez de un parámetro de `construir_router` — mismo criterio
/// que `ELLKAN_RP_ID`/`ELLKAN_OTEL_ENDPOINT` (`state.rs`/`main.rs`): evita
/// romper la firma que ya usan ~20 archivos de test.
fn dist_frontend() -> String {
    std::env::var("ELLKAN_FRONTEND_DIST").unwrap_or_else(|_| "frontend/build".to_string())
}

/// Sirve el build estático de `frontend/` (adapter-static + fallback SPA,
/// `vite.config.ts`) con `index.html` como fallback de cualquier ruta que
/// no matchee un archivo real — el routing en tres capas (07-frontend-web.md
/// §3) se resuelve client-side contra la sesión, no server-side por ruta.
///
/// **No usa `ServeDir::not_found_service`**: esa API sirve el contenido de
/// respaldo pero fuerza el status a `404` (es, literalmente, para páginas
/// de error) — un `/vault` pedido de entrada (F5, o un link directo) volvería
/// 404 aunque el body traiga el shell de la SPA. Acá se maneja a mano para
/// devolver `200`: primero `ServeDir` intenta un archivo real (JS/CSS/wasm,
/// `sí` deben 404 si faltan), y sólo si no matchea nada se sirve
/// `index.html` reescribiendo el status a `200`. Si el directorio no existe
/// (dev sin build, o los tests de integración) cae al mismo 404 — no falla
/// el arranque; en desarrollo el frontend se sirve aparte vía `pnpm dev`.
async fn fallback_frontend(req: axum::extract::Request) -> axum::response::Response {
    use axum::response::IntoResponse;
    use tower::ServiceExt;

    let dist = dist_frontend();

    let respuesta_archivo = ServeDir::new(&dist).oneshot(req).await.into_response();
    if respuesta_archivo.status() != axum::http::StatusCode::NOT_FOUND {
        return respuesta_archivo;
    }

    let req_index = axum::http::Request::builder()
        .uri("/index.html")
        .body(axum::body::Body::empty())
        .expect("request de index.html válido");

    match ServeFile::new(format!("{dist}/index.html")).oneshot(req_index).await {
        Ok(mut respuesta) => {
            *respuesta.status_mut() = axum::http::StatusCode::OK;
            // Hallazgo real de uso, 2026-08-12: `ServeFile` pone `ETag`/
            // `Last-Modified` (correctos para un archivo real, pero acá el
            // mismo `index.html` se sirve bajo decenas de paths distintos,
            // varios de los cuales *también* son endpoints JSON reales —
            // ver comentario de `rescate_spa_en_recarga`). Sin esto, el
            // navegador cachea la respuesta HTML de una recarga dura y
            // se la sirve después a un `fetch()` autenticado a la misma
            // URL en vez de ir a la red — el fetch nunca llega al backend
            // y el JSON nunca se pide, aunque el request lleve `Authorization`.
            let headers = respuesta.headers_mut();
            headers.remove(axum::http::header::ETAG);
            headers.remove(axum::http::header::LAST_MODIFIED);
            headers.insert(axum::http::header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            respuesta.into_response()
        }
        Err(_) => axum::http::StatusCode::NOT_FOUND.into_response(),
    }
}

/// Rescate de recarga dura sobre una ruta que también es un endpoint real de
/// la API — ej. `GET /admin/roles` es simultáneamente una página del
/// frontend Y un `.nest("/admin/roles", ...)` del backend, mismo string de
/// ruta (hallazgo real de uso: F5 en `/admin/roles`/`/admin/users`/
/// `/admin/reports`/`/admin/audit-log`/`/admin/system-status`/
/// `/admin/metadata-keys`/`/admin/directory-sync` — las únicas páginas admin
/// cuyo path coincide *exactamente* con un `.nest` de la API, el resto ya
/// usa slugs distintos, ej. `/admin/policies/mfa` vs `/admin/mfa-policy`).
/// Sin esto, esas rutas le pegan directo al handler de la API en vez de
/// servir el shell de la SPA: una navegación real de browser nunca manda
/// `Authorization` (vive sólo en JS, `sessionStorage`), así que el handler
/// devuelve `401` en JSON crudo en vez de la app — el usuario ve "se cerró
/// la sesión" cuando en realidad la sesión seguía viva en `sessionStorage`
/// y nunca llegó a preguntársele.
///
/// Detecta ese caso puntual — `GET`, sin `Authorization`, `Accept` que
/// prefiere HTML (lo que manda un browser navegando, nunca lo que manda
/// `$lib/api/client.ts` ni una llamada de la CLI/futura extensión) — y sirve
/// la SPA en su lugar; cualquier otra combinación sigue el routing normal.
/// Ningún endpoint cambia de ruta ni de contrato — esto es puramente sobre
/// qué gana cuando dos paths coinciden.
async fn rescate_spa_en_recarga(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let es_navegacion_sin_credenciales = req.method() == axum::http::Method::GET
        && !req.headers().contains_key(axum::http::header::AUTHORIZATION)
        && req
            .headers()
            .get(axum::http::header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("text/html"));

    if es_navegacion_sin_credenciales {
        return fallback_frontend(req).await;
    }
    next.run(req).await
}

/// Carga la identidad Ed25519 propia del servidor (`GET /auth/server-key`) —
/// se genera una sola vez, en el primer arranque. No es un secreto
/// zero-knowledge del usuario, es la identidad del propio servidor.
///
/// QA-37: la privada se guarda cifrada con `secrets_key` (AAD
/// `revocacion::AAD_SERVER_KEY`): con sólo leer la DB ya no se pueden
/// falsificar avisos de revocación firmados. Una fila de una versión
/// anterior (privada en claro, 32 bytes) se cifra acá, al arrancar.
pub async fn cargar_o_generar_server_key(
    pool: &sqlx::PgPool,
    secrets_key: &ellkan_crypto::secretos::ClaveSecreta32,
) -> anyhow::Result<[u8; 32]> {
    if let Some(fila) = sqlx::query!("select public_key_ed25519, private_key_ed25519 from server_keys where id = 1")
        .fetch_optional(pool)
        .await?
    {
        let publica: [u8; 32] = fila
            .public_key_ed25519
            .try_into()
            .map_err(|_| anyhow::anyhow!("server_keys.public_key_ed25519 no mide 32 bytes"))?;
        if fila.private_key_ed25519.len() == 32 {
            let cifrada = revocacion::cifrar_clave_del_servidor(secrets_key, &fila.private_key_ed25519)?;
            sqlx::query!("update server_keys set private_key_ed25519 = $1 where id = 1", &cifrada[..])
                .execute(pool)
                .await?;
            tracing::info!("clave privada del servidor migrada a almacenamiento cifrado");
        }
        return Ok(publica);
    }

    let par = ellkan_crypto::claves::KeypairFirma::generar();
    let publica = par.verificadora().to_bytes();
    let cifrada = revocacion::cifrar_clave_del_servidor(secrets_key, &par.firmante().to_bytes())?;

    sqlx::query!(
        "insert into server_keys (id, public_key_ed25519, private_key_ed25519) values (1, $1, $2)
         on conflict (id) do nothing",
        &publica[..],
        &cifrada[..],
    )
    .execute(pool)
    .await?;

    Ok(publica)
}

/// Chequeo real contra Postgres, no un 200 fijo: si la DB no responde, el
/// operador tiene que verlo acá.
async fn healthz(axum::extract::State(state): axum::extract::State<AppState>) -> Result<&'static str, axum::http::StatusCode> {
    sqlx::query("select 1")
        .execute(&state.pool)
        .await
        .map(|_| "ok")
        .map_err(|_| axum::http::StatusCode::SERVICE_UNAVAILABLE)
}

/// Conecta, corre migraciones y arma el `AppState` — usado por el binario y
/// por los tests de integración (misma inicialización, sin duplicar lógica).
/// `ldap3` (F-19) elige explícitamente el provider `ring` de `rustls`;
/// `lettre`/`reqwest`/`hyper-rustls` traen `aws-lc-rs` por default — sin
/// instalar uno de los dos como provider de proceso antes de que cualquiera
/// lo necesite, `rustls` no puede elegir solo y entra en pánico en runtime.
/// `Once` porque en tests varios `#[tokio::test]` corren en el mismo
/// proceso y `install_default` sólo puede llamarse una vez.
fn instalar_crypto_provider_tls() {
    static UNA_VEZ: std::sync::Once = std::sync::Once::new();
    UNA_VEZ.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// `true` si el checksum guardado en la base no coincide con el de la
/// migración embebida, pero sí con el MISMO SQL escrito con otros finales de
/// línea (CRLF en vez de LF o al revés). Pasa cuando un binario se compiló en
/// Windows desde una copia de trabajo con CRLF y otro (el de CI) con LF: el
/// SQL que se ejecutó es idéntico, así que actualizar el checksum no esconde
/// ningún cambio real de esquema. Cualquier otra diferencia sigue frenando el
/// arranque como siempre.
pub fn checksum_difiere_solo_en_fin_de_linea(m: &sqlx::migrate::Migration, guardado: &[u8]) -> bool {
    use sha2::{Digest, Sha384};
    if guardado == &m.checksum[..] {
        return false;
    }
    let lf = m.sql.as_str().replace("\r\n", "\n");
    let crlf = lf.replace('\n', "\r\n");
    [lf, crlf].iter().any(|variante| Sha384::digest(variante.as_bytes()).as_slice() == guardado)
}

/// `sqlx::migrate!` valida que el archivo de cada migración YA aplicada
/// siga siendo byte-a-byte igual al que se corrió la primera vez (SHA-384
/// del contenido, guardado en `_sqlx_migrations.checksum`) — un mecanismo
/// de seguridad real, no un capricho: evita que una migración vieja se
/// edite por error y el schema real termine divergiendo en silencio de lo
/// que el código cree que existe.
///
/// El problema (hallazgo real 2026-08-24, ver docs/activeContext.md): en un
/// filesystem inestable (NTFS/FUSE en este caso), el contenido de un
/// archivo puede volver a ser exactamente el mismo de siempre — confirmado
/// con `git diff` sin ninguna diferencia — y sin embargo el checksum
/// calculado ya no coincide con el que quedó guardado en una base vieja, lo
/// que deja el proceso crasheando en loop para siempre sin que nadie haya
/// tocado ninguna migración a propósito. Reparado antes a mano vía SQL
/// (`update _sqlx_migrations set checksum = ...`); esto automatiza
/// exactamente ese mismo arreglo, pero sólo si `ELLKAN_MIGRATE_REPAIR_CHECKSUMS=true`
/// — el comportamiento estricto de siempre sigue siendo el default para
/// cualquier instancia que no lo prenda a propósito, no hay motivo para
/// bajar la guardia en todos lados por un problema de un disco puntual.
async fn reparar_checksums_de_migraciones(pool: &sqlx::PgPool, migrator: &sqlx::migrate::Migrator) {
    // Siempre: una migración guardada con otros finales de línea es el mismo
    // SQL (ver `checksum_difiere_solo_en_fin_de_linea`).
    if let Ok(filas) = sqlx::query_as::<_, (i64, Vec<u8>)>("select version, checksum from _sqlx_migrations")
        .fetch_all(pool)
        .await
    {
        for (version, guardado) in filas {
            let Some(m) = migrator.iter().find(|m| m.version == version) else {
                continue;
            };
            if checksum_difiere_solo_en_fin_de_linea(m, &guardado) {
                let _ = sqlx::query("update _sqlx_migrations set checksum = $1 where version = $2")
                    .bind(&m.checksum[..])
                    .bind(version)
                    .execute(pool)
                    .await;
                tracing::warn!(
                    version,
                    "checksum de migración guardado con otros finales de línea (CRLF/LF) — actualizado, el SQL es el mismo"
                );
            }
        }
    }
    if std::env::var("ELLKAN_MIGRATE_REPAIR_CHECKSUMS").as_deref() != Ok("true") {
        return;
    }
    for m in migrator.iter() {
        let resultado = sqlx::query("update _sqlx_migrations set checksum = $1 where version = $2 and checksum <> $1")
            .bind(&m.checksum[..])
            .bind(m.version)
            .execute(pool)
            .await;
        match resultado {
            Ok(r) if r.rows_affected() > 0 => {
                tracing::warn!(
                    version = m.version,
                    "checksum de una migración ya aplicada no coincidía con el archivo actual — \
                     corregido automáticamente (ELLKAN_MIGRATE_REPAIR_CHECKSUMS=true)"
                );
            }
            // `_sqlx_migrations` puede no existir todavía (primer arranque real) o el checksum
            // ya coincidir — ninguno de los dos casos es un problema, `migrate!` sigue después.
            Ok(_) | Err(_) => {}
        }
    }
}

pub async fn construir_estado(database_url: &str, secrets_key: ellkan_crypto::secretos::ClaveSecreta32) -> anyhow::Result<AppState> {
    instalar_crypto_provider_tls();
    // Antes: el default de sqlx (10 conexiones), el techo real de concurrencia
    // (`manual/instalacion.md`, requisitos de hardware). Con muchas personas
    // importando a la vez (pedido 2026-10-17: 50 usuarios × 200 claves) los
    // pedidos hacían cola esperando conexión. 30 por defecto deja margen bajo
    // el `max_connections = 100` de Postgres; configurable por instancia.
    let max_conexiones = std::env::var("ELLKAN_DB_MAX_CONNECTIONS")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(30);
    let pool = sqlx::postgres::PgPoolOptions::new().max_connections(max_conexiones).connect(database_url).await?;
    let migrator = sqlx::migrate!("./migrations");
    reparar_checksums_de_migraciones(&pool, &migrator).await;
    migrator.run(&pool).await?;
    let server_public_key = cargar_o_generar_server_key(&pool, &secrets_key).await?;
    let mut estado = AppState::nuevo(pool, server_public_key, secrets_key);
    estado.setup_token = config::token_de_instalacion()?.map(std::sync::Arc::new);
    Ok(estado)
}

/// Pendiente #109 (QA-11): en una instancia nueva (sin usuarios) el token de
/// instalación es obligatorio. Si el operador no configuró
/// `ELLKAN_SETUP_TOKEN[_FILE]`, se genera uno al azar en cada arranque
/// mientras no exista ningún usuario y se escribe en el log como WARN (se ve
/// con el filtro por defecto). La pantalla de registro de la web pide el
/// token y dice con qué comando leerlo. Con usuarios ya creados no cambia
/// nada. Se llama desde `main` (los tests arman su propio estado).
pub async fn asegurar_token_de_instalacion(estado: &mut AppState) -> anyhow::Result<()> {
    use auth::repository::UserRepository;
    if estado.setup_token.is_some() || estado.usuarios.existe_alguno().await? {
        return Ok(());
    }
    let token: String = ellkan_crypto::aleatoriedad::bytes_aleatorios::<24>().iter().map(|b| format!("{b:02x}")).collect();
    tracing::warn!(
        "token de instalación: {token} — la web lo pide para crear la primera cuenta (que nace admin); deja de servir en cuanto esa cuenta existe"
    );
    estado.setup_token = Some(std::sync::Arc::new(secrecy::SecretBox::new(Box::new(token))));
    Ok(())
}

/// Arma el router completo — separado de `main()` para que los tests de
/// integración puedan levantar el mismo árbol de rutas sin duplicar nada.
pub fn construir_router(estado: AppState) -> Router {
    // QA-26: `Config::desde_entorno` ya rechazó un valor inválido al arrancar.
    let proxies = ip_cliente::ProxiesConfiables::desde_entorno().unwrap_or_default();
    // Hallazgo real de uso: `/vault` sólo en el mount ya dispara ~9-10
    // llamadas reales (layout: permisos/perfil/avatar/preferencias; vault:
    // recursos, metadata-keys, carpetas, tags, password-policy) — con
    // ráfaga 20, un puñado de F5 seguidos ya alcanzaba para empezar a ver
    // `429` en llamadas reales (no sólo assets estáticos, que ya estaban
    // exentos, ver `fallback_frontend`/`rescate_spa_en_recarga`), y esos
    // `429` quedaban mal manejados client-side (mostraban "contraseña
    // incorrecta" en el desbloqueo, o degradaban silenciosamente a "sin
    // permisos" en el layout) — de ahí la sensación de "todo se rompe".
    // Ráfaga más generosa, mismo `per_second` (2/s) — un abuso sostenido
    // sigue tan limitado como antes, sólo cambia cuánto margen hay para un
    // puñado de recargas legítimas seguidas.
    //
    // 2026-10-17: ese límite por IP ya no se aplica a quien trae sesión
    // válida — ver `rate_limit::limitar_solicitudes` (las cuotas viven en
    // `AppState::nuevo`). Acá sólo se limpian las claves viejas de los dos.
    let por_ip = estado.limitador_por_ip.clone();
    let por_usuario = estado.limitador_por_usuario.clone();
    let por_auth_key = estado.limitador_auth_key.clone();
    let por_auth_key_total = estado.limitador_auth_key_total.clone();
    tokio::spawn(async move {
        let mut intervalo = tokio::time::interval(Duration::from_secs(60));
        loop {
            intervalo.tick().await;
            por_ip.retain_recent();
            por_usuario.retain_recent();
            por_auth_key.retain_recent();
            por_auth_key_total.retain_recent();
        }
    });

    // Consumidor de domain events (F-02: dispositivo no reconocido -> cola de
    // email) + poller de envío — manda SMTP real si `smtp_config` (Parte A,
    // editable desde el admin) está configurada, si no mantiene el stub
    // (ver notificaciones.rs). A diferencia de la versión anterior por
    // variable de entorno, la config se relee de la base en cada tick, así
    // que un cambio del admin aplica sin reiniciar el proceso.
    notificaciones::spawn_consumidor_de_eventos(&estado.eventos, estado.emails.clone(), estado.usuarios.clone());
    notificaciones::spawn_poller_de_envio(
        estado.emails.clone(),
        estado.smtp_config.clone(),
        estado.secrets_key.clone(),
        Duration::from_secs(5),
    );

    // F-33: consumidor de `MetadataKeyRotationStarted` + reconciliación de
    // una rotación que ya estuviera en curso si el proceso se reinició.
    metadata::rotacion::spawn_consumidor(&estado.eventos, estado.claves_metadata.clone());
    tokio::spawn(metadata::rotacion::reconciliar_al_arrancar(estado.claves_metadata.clone()));

    // F-13: consumidor de `DomainEvent::Auditoria` — persiste cada entrada
    // de forma asíncrona, nunca dentro de la transacción de la acción que
    // audita (ver `audit::consumidor`).
    audit::consumidor::spawn_consumidor(&estado.eventos, estado.audit_log.clone());

    // F-47: avisos en vivo a la app de escritorio (`GET /sync/eventos`).
    sync::avisos::spawn_consumidor(&estado.eventos, estado.recursos.clone(), estado.avisos_sync.clone());

    // Revocación remota: aviso firmado a las apps vinculadas al bloquear o purgar.
    revocacion::spawn_consumidor(&estado.eventos, estado.pool.clone(), estado.secrets_key.clone(), estado.avisos_sync.clone());

    // F-40: purga física de lo soft-deleted vencido — diaria, idempotente,
    // sin cursor propio (cada corrida sólo actúa sobre lo que siga vencido).
    retention::job::spawn(&estado.eventos, estado.retention_policy.clone(), estado.purge.clone(), Duration::from_secs(86_400));

    // spec/15 §2 (#53): sincronización automática con el directorio LDAP
    // (apagada hasta que un admin la prende en el panel).
    directory_sync::job::spawn(estado.clone());

    // F-36: resuelve `granted_by_timeout` cuando una solicitud de emergency
    // access vence sin respuesta del titular — horaria, para no dejar a un
    // contacto esperando más de una hora de más sobre `wait_time_days`.
    emergency_access::job::spawn(
        &estado.eventos,
        estado.emergency_access.clone(),
        estado.emergency_access_requests.clone(),
        Duration::from_secs(3_600),
    );

    // F-26: quema (borra ciphertext) de external shares vencidos que nadie
    // llegó a abrir nunca — intervalo corto, ver comentario en
    // `external_shares::job`.
    external_shares::job::spawn(&estado.eventos, estado.external_shares.clone(), Duration::from_secs(300));

    // Pendiente #89: aviso de versión nueva — diario, y sin salir a la red
    // mientras esté apagado (el default).
    update_check::job::lanzar(estado.update_check.clone(), estado.eventos.clone());

    let webauthn_router = Router::new()
        .route("/register/options", post(passkeys::handlers::register_options))
        .route("/register/verify", post(passkeys::handlers::register_verify))
        .route("/login/options", post(passkeys::handlers::login_options))
        .route("/login/verify", post(passkeys::handlers::login_verify));

    // F-14: rate limit dedicado, keyed por sesión parcial — más estricto que
    // el general, ver `rate_limit::limitar_mfa_por_cuenta`.
    let auth_mfa_router = Router::new()
        .route("/verify", post(mfa::handlers::verify))
        .route_layer(axum::middleware::from_fn_with_state(estado.clone(), rate_limit::limitar_mfa_por_cuenta));

    let sso_router = Router::new()
        .route("/{provider}/redirect", get(sso::handlers::redirect))
        .route("/{provider}/callback", get(sso::handlers::callback))
        // spec/15 §4.2 (#55): el IdP cierra las sesiones de alguien.
        .route("/{provider}/backchannel-logout", post(sso::handlers::backchannel_logout))
        // #56: receptor push de SSF (CAEP/RISC).
        .route("/{provider}/ssf", post(sso::handlers::ssf_eventos));

    let auth_router = Router::new()
        .route("/register", post(auth::handlers::register))
        .route("/setup-status", get(auth::handlers::setup_status))
        .route("/server-key", get(auth::handlers::server_key))
        .route("/challenge", post(auth::handlers::challenge))
        // QA-03: sal y parámetros primero; el blob, sólo contra la auth_key.
        .route("/prelogin", post(auth::handlers::prelogin))
        .route("/key-material", post(auth::handlers::key_material))
        .route("/verify", post(auth::handlers::verify))
        .route("/verify-device", post(auth::handlers::verify_device))
        .route("/verify-email", post(auth::handlers::verify_email))
        .route("/verify-email/resend", post(auth::handlers::resend_verification))
        .route("/logout", post(auth::handlers::logout))
        // Revocación remota: sin sesión, la pregunta va firmada con la clave
        // de la cuenta (ver `revocacion`).
        .route("/estado-cuenta", post(revocacion::estado_cuenta))
        .nest("/webauthn", webauthn_router)
        .nest("/mfa", auth_mfa_router)
        .nest("/sso", sso_router);

    // QA-21: sesiones abiertas del usuario (reemplaza la aprobación de
    // dispositivos y los dispositivos de confianza).
    let me_sessions_router = Router::new()
        .route("/", get(sesiones::listar))
        .route("/close-others", post(sesiones::cerrar_otras))
        .route("/{id}", axum::routing::delete(sesiones::cerrar));

    // F-03 (PRF): listar/revocar passkeys propias — a diferencia de
    // `/auth/webauthn/*` (sin sesión, ceremonia de alta/login), esto exige
    // sesión activa, mismo criterio que `/me/sessions`.
    let me_passkeys_router = Router::new()
        .route("/", get(passkeys::handlers::listar))
        .route("/{id}", axum::routing::delete(passkeys::handlers::revocar));

    let me_preferences_router = Router::new().route("/", get(me::handlers::obtener).put(me::handlers::actualizar));

    let me_router = Router::new()
        .route("/", get(me::handlers::perfil))
        .route("/permissions", get(me::handlers::permisos))
        .route("/groups", get(me::handlers::grupos))
        // Pendiente #58: derecho de acceso a los datos personales propios.
        .route("/personal-data", get(datos_personales::handlers::exportar))
        // Pendiente #133: primer par de claves de una cuenta creada por SSO.
        .route("/keys/enroll", post(me::handlers::enrolar_claves))
        // QA-03: re-sellar con los parámetros actuales una cuenta sellada
        // antes de QA-03, con la misma passphrase y sin cerrar sesiones.
        .route("/kdf-upgrade", post(me::handlers::mejorar_kdf))
        // #49: login por nombre de usuario.
        .route("/key-rewrap", post(me::handlers::reenvolver_clave))
        .route("/username", get(me::handlers::nombre_de_usuario).put(me::handlers::fijar_nombre_de_usuario));
    // El límite de body por default de Axum es 2 MB — el avatar decodificado
    // ya puede llegar a 2 MB (`AVATAR_MAX_BYTES`, `me/service.rs`), y viaja
    // en base64 dentro de un JSON (~33% más grande que los bytes crudos),
    // así que el default se queda corto para este único endpoint. Se sube
    // sólo acá, no globalmente — el resto de la API sigue con el límite
    // general de 2 MB.
    let me_avatar_router = Router::new()
        .route(
            "/",
            get(me::handlers::avatar_obtener)
                .put(me::handlers::avatar_actualizar)
                .delete(me::handlers::avatar_eliminar),
        )
        .layer(axum::extract::DefaultBodyLimit::max(3 * 1024 * 1024));
    let me_change_passphrase_router = Router::new().route("/", post(me::handlers::cambiar_passphrase));

    let me_mfa_totp_router = Router::new()
        .route("/setup", post(mfa::handlers::setup_totp))
        .route("/confirm", post(mfa::handlers::confirm_totp));

    let admin_mfa_policy_router = Router::new().route("/", get(mfa::handlers::politica).put(mfa::handlers::actualizar_politica));

    let admin_smtp_config_router = Router::new()
        .route("/", get(smtp_config::handlers::obtener).put(smtp_config::handlers::actualizar))
        .route("/test", post(smtp_config::handlers::probar));

    let resources_router = Router::new()
        .route("/", get(resources::handlers::listar).post(resources::handlers::crear))
        .route(
            "/{id}",
            get(resources::handlers::obtener)
                .put(resources::handlers::actualizar)
                .delete(resources::handlers::eliminar),
        )
        .route("/{id}/recipients", get(resources::handlers::recipients))
        .route("/{id}/secret", get(resources::handlers::obtener_secreto))
        .route("/{id}/share", post(resources::handlers::compartir))
        .route("/share-bulk", post(resources::handlers::compartir_lote))
        .route("/{id}/permissions", get(resources::handlers::listar_permisos))
        .route(
            "/{id}/permissions/{grantee_type}/{grantee_id}",
            put(resources::handlers::cambiar_nivel_permiso).delete(resources::handlers::revocar_permiso),
        )
        .route("/{id}/tags/{tag_id}", post(tags::handlers::aplicar).delete(tags::handlers::quitar))
        .route("/{id}/rekey-metadata", post(resources::handlers::rekey_metadata))
        .route("/{id}/totp", get(resources::handlers::totp))
        .route("/{id}/move", put(resources::handlers::mover))
        .route("/{id}/type", put(resources::handlers::cambiar_tipo))
        .route("/{id}/leave", post(resources::handlers::salir));
    // Límite por usuario: lo aplica `rate_limit::limitar_solicitudes` a toda
    // la API (ver `.route_layer` al final de esta función).

    let tags_router = Router::new()
        .route("/", get(tags::handlers::listar).post(tags::handlers::crear))
        .route("/{id}", delete(tags::handlers::eliminar));

    let groups_router = Router::new()
        .route("/", get(groups::handlers::listar).post(groups::handlers::crear))
        // spec/15 §6.2 (#54): miembros pendientes de sobres.
        .route("/pending-members", get(groups::handlers::pendientes))
        .route("/{id}/members/{user_id}/envelopes", post(groups::handlers::completar_pendiente))
        .route("/{id}", get(groups::handlers::obtener).delete(groups::handlers::eliminar))
        .route("/{id}/subgroups", get(groups::handlers::subgrupos))
        .route("/{id}/resources", get(groups::handlers::recursos_compartidos))
        .route("/{id}/move", put(groups::handlers::mover))
        .route("/{id}/share-exempt", put(groups::handlers::actualizar_share_exempt))
        .route(
            "/{id}/members/{user_id}",
            post(groups::handlers::agregar_miembro)
                .delete(groups::handlers::quitar_miembro)
                .put(groups::handlers::set_manager),
        );

    let metadata_keys_router = Router::new().route("/", get(metadata::handlers::listar));
    let admin_metadata_keys_router = Router::new()
        .route("/", post(metadata::handlers::crear))
        .route("/{id}/members", post(metadata::handlers::agregar_destinatario))
        .route("/rotate", post(metadata::handlers::rotar))
        .route("/rotation-status", get(metadata::handlers::rotation_status));

    let admin_roles_router = Router::new()
        .route("/", get(admin::handlers::listar).post(admin::handlers::crear))
        .route("/{id}", put(admin::handlers::actualizar_permisos));

    let admin_audit_log_router = Router::new()
        .route("/", get(audit::handlers::listar))
        .route("/export", get(audit::handlers::exportar));

    let folders_router = Router::new()
        .route("/", get(folders::handlers::listar).post(folders::handlers::crear))
        .route("/{id}", delete(folders::handlers::eliminar))
        .route("/{id}/move", put(folders::handlers::mover))
        .route("/{id}/share", post(folders::handlers::compartir))
        .route("/{id}/share/{grantee_type}/{grantee_id}", delete(folders::handlers::descompartir));

    let admin_password_policy_router =
        Router::new().route("/", get(password_policy::handlers::politica).put(password_policy::handlers::actualizar_politica));

    let admin_self_registration_policy_router = Router::new().route(
        "/",
        get(self_registration::handlers::politica).put(self_registration::handlers::actualizar_politica),
    );

    let admin_sharing_policy_router =
        Router::new().route("/", get(sharing_policy::handlers::politica).put(sharing_policy::handlers::actualizar_politica));

    let admin_retention_policy_router =
        Router::new().route("/", get(retention::handlers::politica).put(retention::handlers::actualizar_politica));

    let admin_account_recovery_policy_router =
        Router::new().route("/", get(account_recovery::handlers::politica).put(account_recovery::handlers::actualizar_politica));

    // H-09 (auditoría 2026-08-12): `/requests`/`/requests/{id}/complete` son
    // sin sesión (identificadas sólo por email/id), antes sólo cubiertas por
    // el rate limit general por IP — un atacante podía floodear de
    // solicitudes pendientes el email de una víctima (mail-bombing a los
    // admins que las revisan). Mismo patrón de dos tiers que
    // `recovery_kit_reset_router`: general para pedir/consultar estado, más
    // estricto dedicado sobre `confirm`/`complete` (código del email y
    // segundo factor en juego).
    let account_recovery_requests_governor_conf = GovernorConfigBuilder::default()
        .per_second(1)
        .burst_size(5)
        .finish()
        .expect("configuración de rate limiting de account-recovery-requests válida");
    let account_recovery_requests_limiter = account_recovery_requests_governor_conf.limiter().clone();
    tokio::spawn(async move {
        let mut intervalo = tokio::time::interval(Duration::from_secs(60));
        loop {
            intervalo.tick().await;
            account_recovery_requests_limiter.retain_recent();
        }
    });

    let account_recovery_complete_governor_conf = GovernorConfigBuilder::default()
        .period(Duration::from_secs(12))
        .burst_size(5)
        .finish()
        .expect("configuración de rate limiting de account-recovery-complete válida");
    let account_recovery_complete_limiter = account_recovery_complete_governor_conf.limiter().clone();
    tokio::spawn(async move {
        let mut intervalo = tokio::time::interval(Duration::from_secs(60));
        loop {
            intervalo.tick().await;
            account_recovery_complete_limiter.retain_recent();
        }
    });

    let account_recovery_router = Router::new()
        .route("/status", get(account_recovery::handlers::mi_estado))
        .route("/org-public-key", get(account_recovery::handlers::org_public_key))
        .route("/enroll", post(account_recovery::handlers::enrolar))
        .merge(
            Router::new()
                .route("/requests", post(account_recovery::handlers::crear_solicitud))
                .route("/requests/{id}", get(account_recovery::handlers::estado_solicitud))
                .layer(GovernorLayer::new(account_recovery_requests_governor_conf).error_handler(respuesta_limite_por_ip)),
        )
        .merge(
            Router::new()
                .route("/requests/{id}/confirm", post(account_recovery::handlers::confirmar_solicitud))
                .route("/requests/{id}/complete", post(account_recovery::handlers::completar))
                .layer(GovernorLayer::new(account_recovery_complete_governor_conf).error_handler(respuesta_limite_por_ip)),
        );

    let admin_account_recovery_requests_router = Router::new()
        .route("/", get(account_recovery::handlers::listar_solicitudes_pendientes))
        .route("/{id}/approve", post(account_recovery::handlers::aprobar))
        .route("/{id}/reject", post(account_recovery::handlers::rechazar))
        // QA-09: el custodio re-sella en su navegador.
        .route("/{id}/custody-material", get(account_recovery::handlers::material_para_custodio))
        .route("/{id}/execute", post(account_recovery::handlers::ejecutar));
    // QA-09: custodia de la clave organizacional en el navegador de los admins.
    let admin_account_recovery_custody_router = Router::new()
        .route("/custody", get(account_recovery::handlers::estado_custodia))
        .route("/org-keys", post(account_recovery::handlers::crear_clave_org))
        .route("/org-keys/{id}/envelopes", post(account_recovery::handlers::agregar_custodio))
        .route("/server-key", delete(account_recovery::handlers::purgar_clave_servidor));

    let me_recovery_kit_router = Router::new()
        .route("/", get(recovery_kit::handlers::estado).put(recovery_kit::handlers::generar_o_regenerar))
        .route("/material", get(recovery_kit::handlers::material_propio))
        .route("/must-rotate", post(recovery_kit::handlers::marcar_para_rotar));

    // Recovery kit: reset por email sin sesión — mismo patrón de rate limit
    // por IP que `external_shares_router` (`GovernorLayer` + `retain_recent()`
    // en background), no el `governor::RateLimiter::keyed` de
    // `limitar_mfa_por_cuenta` (ese exige una identidad ya extraída, acá no
    // hay sesión). Dos tiers: general para pedir/verificar el link, y uno
    // más estricto dedicado sobre `complete` (ahí se juega el segundo
    // factor, mismo criterio de F-14 para `POST /auth/mfa/verify`).
    let recovery_kit_reset_governor_conf = GovernorConfigBuilder::default()
        .per_second(1)
        .burst_size(5)
        .finish()
        .expect("configuración de rate limiting de recovery-kit-reset válida");
    let recovery_kit_reset_limiter = recovery_kit_reset_governor_conf.limiter().clone();
    tokio::spawn(async move {
        let mut intervalo = tokio::time::interval(Duration::from_secs(60));
        loop {
            intervalo.tick().await;
            recovery_kit_reset_limiter.retain_recent();
        }
    });

    let recovery_kit_complete_governor_conf = GovernorConfigBuilder::default()
        .period(Duration::from_secs(12))
        .burst_size(5)
        .finish()
        .expect("configuración de rate limiting de recovery-kit-complete válida");
    let recovery_kit_complete_limiter = recovery_kit_complete_governor_conf.limiter().clone();
    tokio::spawn(async move {
        let mut intervalo = tokio::time::interval(Duration::from_secs(60));
        loop {
            intervalo.tick().await;
            recovery_kit_complete_limiter.retain_recent();
        }
    });

    let recovery_kit_reset_router = Router::new()
        .route("/", post(recovery_kit::handlers::solicitar_reset))
        .route("/{token}", get(recovery_kit::handlers::verificar_token))
        .route("/{token}/email-code", post(recovery_kit::handlers::enviar_codigo_email))
        .layer(GovernorLayer::new(recovery_kit_reset_governor_conf).error_handler(respuesta_limite_por_ip))
        .merge(
            Router::new()
                .route("/{token}/complete", post(recovery_kit::handlers::completar_reset))
                .layer(GovernorLayer::new(recovery_kit_complete_governor_conf).error_handler(respuesta_limite_por_ip)),
        );

    let me_emergency_access_router = Router::new()
        .route("/", get(emergency_access::handlers::listar).post(emergency_access::handlers::designar))
        .route("/{id}", delete(emergency_access::handlers::revocar))
        .route("/{id}/accept", post(emergency_access::handlers::aceptar))
        .route("/{id}/request", post(emergency_access::handlers::solicitar))
        .route("/{id}/approve", post(emergency_access::handlers::aprobar))
        .route("/{id}/reject", post(emergency_access::handlers::rechazar))
        .route("/{id}/vault", get(emergency_access::handlers::boveda))
        .route("/{id}/takeover", post(emergency_access::handlers::takeover));

    let admin_emergency_access_policy_router =
        Router::new().route("/", get(emergency_access::handlers::politica).put(emergency_access::handlers::actualizar_politica));

    let admin_sso_config_router = Router::new().route("/", get(sso::handlers::config).put(sso::handlers::actualizar_config));

    // H-08 (auditoría 2026-08-12): antes sólo existía `POST` — no había
    // forma de revocar un token SCIM comprometido vía API.
    let admin_scim_tokens_router = Router::new()
        .route("/", get(scim::handlers::listar_tokens).post(scim::handlers::crear_token))
        .route("/{id}", delete(scim::handlers::revocar_token));

    let scim_users_router = Router::new()
        .route("/", get(scim::handlers::listar_usuarios).post(scim::handlers::crear_usuario))
        .route(
            "/{id}",
            get(scim::handlers::obtener_usuario)
                .patch(scim::handlers::patch_usuario)
                .put(scim::handlers::reemplazar_usuario)
                .delete(scim::handlers::eliminar_usuario),
        );

    let admin_directory_sync_router = Router::new()
        .route("/config", get(directory_sync::handlers::config).put(directory_sync::handlers::actualizar_config))
        .route("/test", post(directory_sync::handlers::probar))
        .route("/dry-run", post(directory_sync::handlers::dry_run))
        .route("/apply", post(directory_sync::handlers::aplicar));

    let export_policy_router = Router::new().route("/", get(export::handlers::politica));
    let admin_export_policy_router =
        Router::new().route("/", get(export::handlers::politica_admin).put(export::handlers::actualizar_politica));
    let export_events_router = Router::new().route("/", post(export::handlers::reportar_evento));
    let admin_users_export_router = Router::new().route("/", get(export::handlers::exportar_usuarios));
    let admin_groups_export_router = Router::new().route("/", get(export::handlers::exportar_grupos));
    let admin_reports_router = Router::new().route("/{reportId}", get(reports::handlers::obtener));
    let admin_system_status_router = Router::new().route("/", get(system_status::handlers::obtener));
    let admin_legal_links_router = Router::new().route("/", get(legal_links::handlers::obtener).put(legal_links::handlers::actualizar));
    let admin_update_check_router = Router::new().route("/", get(update_check::handlers::obtener).put(update_check::handlers::fijar));

    let admin_external_share_policy_router = Router::new().route(
        "/",
        get(external_shares::handlers::politica_admin).put(external_shares::handlers::actualizar_politica),
    );
    // No-admin — el Vault la consulta para decidir si mostrar "Compartir
    // externo" y qué método(s), mismo patrón que `/export-policy` vs
    // `/admin/export-policy`.
    let external_share_policy_router = Router::new().route("/", get(external_shares::handlers::politica));

    let admin_external_shares_router = Router::new()
        .route("/", get(external_shares::handlers::listar_admin))
        .route("/{id}", delete(external_shares::handlers::revocar_admin));

    // F-26: `GET /{id}` es el único endpoint sin sesión de toda la API —
    // necesita su propio rate limit por IP, más estricto que el general
    // (`GovernorLayer` de más abajo, 2/s burst 20), porque el id de alta
    // entropía es la única barrera contra enumeración (04-seguridad-y-amenazas.md
    // §3bis). `POST`/`DELETE` sí requieren sesión, así que van con el
    // limitador por usuario general en vez de éste.
    let external_share_governor_conf = GovernorConfigBuilder::default()
        .per_second(1)
        .burst_size(5)
        .finish()
        .expect("configuración de rate limiting de external-shares válida");
    let external_share_limiter = external_share_governor_conf.limiter().clone();
    tokio::spawn(async move {
        let mut intervalo = tokio::time::interval(Duration::from_secs(60));
        loop {
            intervalo.tick().await;
            external_share_limiter.retain_recent();
        }
    });

    let external_shares_router = Router::new()
        .route("/", post(external_shares::handlers::crear).get(external_shares::handlers::listar))
        .route("/{id}", delete(external_shares::handlers::revocar))
        .merge(
            Router::new()
                .route("/{id}", get(external_shares::handlers::obtener))
                .layer(GovernorLayer::new(external_share_governor_conf).error_handler(respuesta_limite_por_ip)),
        );

    let admin_users_router = Router::new()
        .route("/", get(users_admin::handlers::listar).post(auth::handlers::crear_admin))
        .route("/{id}", get(users_admin::handlers::obtener).put(users_admin::handlers::actualizar_activo))
        .route("/{id}/purge/dry-run", get(users_admin::handlers::purge_dry_run))
        .route("/{id}/purge", post(users_admin::handlers::purgar))
        .route("/{id}/avatar", get(users_admin::handlers::avatar));

    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/users/{email}/public-key", get(auth::handlers::public_key))
        .route("/users/search", get(auth::handlers::buscar))
        .route("/users/{id}/avatar", get(auth::handlers::avatar))
        .route("/sync", get(sync::handlers::sync))
        .route("/sync/eventos", get(sync::avisos::eventos))
        .nest("/auth", auth_router)
        .nest("/resources", resources_router)
        .nest("/admin/roles", admin_roles_router)
        .nest("/admin/audit-log", admin_audit_log_router)
        .nest("/folders", folders_router)
        .nest("/tags", tags_router)
        .nest("/metadata-keys", metadata_keys_router)
        .nest("/admin/metadata-keys", admin_metadata_keys_router)
        .nest("/groups", groups_router)
        .nest("/me", me_router)
        .nest("/me/preferences", me_preferences_router)
        .nest("/me/avatar", me_avatar_router)
        .nest("/me/change-passphrase", me_change_passphrase_router)
        .nest("/me/sessions", me_sessions_router)
        .nest("/me/passkeys", me_passkeys_router)
        .nest("/me/mfa/totp", me_mfa_totp_router)
        .nest("/admin/mfa-policy", admin_mfa_policy_router)
        .nest("/admin/smtp-config", admin_smtp_config_router)
        .nest("/admin/password-policy", admin_password_policy_router)
        .nest("/admin/self-registration-policy", admin_self_registration_policy_router)
        .nest("/admin/sharing-policy", admin_sharing_policy_router)
        .nest("/admin/data-retention-policy", admin_retention_policy_router)
        // spec/15 §7 (#56): TTL sin conexión.
        .route("/offline-policy", get(offline_policy::obtener))
        .route("/admin/offline-policy", get(offline_policy::obtener_admin).put(offline_policy::actualizar))
        .nest("/admin/account-recovery-policy", admin_account_recovery_policy_router)
        .nest("/account-recovery", account_recovery_router)
        .nest("/admin/account-recovery/requests", admin_account_recovery_requests_router)
        .nest("/admin/account-recovery", admin_account_recovery_custody_router)
        .nest("/me/recovery-kit", me_recovery_kit_router)
        .nest("/recovery-kit/reset", recovery_kit_reset_router)
        .nest("/me/emergency-access", me_emergency_access_router)
        // QA-31: vincular el SSO de la organización a la cuenta propia.
        .route("/me/sso/link", post(sso::handlers::vincular))
        .route("/me/sso/unlink", post(sso::handlers::desvincular))
        .nest("/admin/emergency-access-policy", admin_emergency_access_policy_router)
        .nest("/admin/sso-config", admin_sso_config_router)
        .nest("/admin/scim-tokens", admin_scim_tokens_router)
        .nest("/scim/v2/Users", scim_users_router)
        // spec/15 §5 (#55).
        .nest(
            "/scim/v2/Groups",
            Router::new().route("/", get(scim::grupos::listar).post(scim::grupos::crear)).route(
                "/{id}",
                get(scim::grupos::obtener)
                    .put(scim::grupos::reemplazar)
                    .patch(scim::grupos::patch)
                    .delete(scim::grupos::eliminar),
            ),
        )
        .nest("/admin/directory-sync", admin_directory_sync_router)
        .nest("/admin/users", admin_users_router)
        .nest("/admin/external-share-policy", admin_external_share_policy_router)
        .nest("/external-share-policy", external_share_policy_router)
        .nest("/external-shares", external_shares_router)
        .nest("/admin/external-shares", admin_external_shares_router)
        .nest("/export-policy", export_policy_router)
        .nest("/admin/export-policy", admin_export_policy_router)
        .nest("/export-events", export_events_router)
        .nest("/admin/users/export", admin_users_export_router)
        .nest("/admin/groups/export", admin_groups_export_router)
        .nest("/admin/reports", admin_reports_router)
        .nest("/admin/system-status", admin_system_status_router)
        .nest("/admin/update-check", admin_update_check_router)
        .nest("/admin/legal-links", admin_legal_links_router)
        .fallback(fallback_frontend)
        // `route_layer` (no `layer`): a diferencia de `layer`, no envuelve al
        // `fallback` — el rate limit general es para proteger la API contra
        // abuso, no para el `ServeDir`/`ServeFile` estático (`fallback_frontend`
        // más arriba), que sirve el bundle entero (HTML, version.json, ~15+
        // chunks JS, el wasm) en paralelo por cada carga de página real. Con
        // `layer` una sola carga de página agotaba el burst (2/s, ráfaga 20) y
        // el navegador veía `429` en imports de módulo → página en blanco, o
        // en el reload siguiente (burst todavía sin recargar) una página de
        // error genérica — no era un bug intermitente, era agotamiento del
        // limitador contra tráfico de assets estáticos, no de abuso real.
        .route_layer(axum::middleware::from_fn_with_state(estado.clone(), rate_limit::limitar_solicitudes))
        // Fuera de `route_layer(Governor)` a propósito, mismo criterio que el
        // comentario de arriba: cuando esto rescata a `fallback_frontend`
        // nunca pasa por el limitador de la API, es tráfico de assets
        // estáticos igual que un 404 normal contra el bundle.
        .layer(axum::middleware::from_fn(rescate_spa_en_recarga))
        // Dentro del `TraceLayer` (se agrega antes), así el span actual es el
        // de la solicitud.
        .layer(axum::middleware::from_fn(ip_solo_en_abuso))
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(|req: &axum::http::Request<_>| {
                    let plantilla = req.extensions().get::<axum::extract::MatchedPath>().map(|m| m.as_str());
                    // Sólo método + ruta (sin query string) — nunca headers ni
                    // body. `actor_id` se completa después, si la ruta exige
                    // sesión, en `AuthenticatedUser::from_request_parts`.
                    // `ip` queda vacía: sólo la completa `ip_solo_en_abuso`
                    // cuando la respuesta es 429 (pendiente #21).
                    tracing::info_span!(
                        "http_request",
                        method = %req.method(),
                        path = %ruta_para_log(plantilla, req.uri().path()),
                        ip = Empty,
                        status = Empty,
                        actor_id = Empty,
                    )
                })
                .on_response(|res: &axum::http::Response<_>, latencia: std::time::Duration, span: &tracing::Span| {
                    let status = res.status();
                    span.record("status", status.as_u16());
                    let latencia_ms = latencia.as_millis();
                    // Nivel según el resultado: con el filtro por defecto
                    // (`observabilidad.rs`) se ve todo lo que sale mal sin
                    // configurar nada; los exitosos quedan en `debug`.
                    if status.is_server_error() {
                        tracing::error!(latencia_ms, "solicitud falló en el servidor");
                    } else if status == axum::http::StatusCode::TOO_MANY_REQUESTS {
                        tracing::warn!(latencia_ms, "solicitud rechazada por límite de solicitudes");
                    } else if status.is_client_error() {
                        tracing::info!(latencia_ms, "solicitud rechazada");
                    } else {
                        tracing::debug!(latencia_ms, "solicitud procesada");
                    }
                }),
        )
        // QA-26: la capa más externa, antes de cualquier límite por IP.
        .layer(axum::middleware::from_fn_with_state(proxies, ip_cliente::reemplazar_peer_por_cliente))
        .with_state(estado);

    capa_headers_seguridad(router).layer(capa_cors())
}

#[cfg(test)]
mod tests_ruta_para_log {
    #[test]
    fn el_token_no_llega_al_log() {
        let plantilla = "/recovery-kit/reset/{token}";
        assert_eq!(super::ruta_para_log(Some(plantilla), "/recovery-kit/reset/abc"), plantilla);
        assert_eq!(super::ruta_para_log(Some("/resources/{id}"), "/resources/7"), "/resources/7");
        assert_eq!(super::ruta_para_log(None, "/x"), "/x");
    }
}
