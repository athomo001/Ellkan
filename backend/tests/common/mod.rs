// Autor: Athan Espinoza

//! Helpers compartidos entre los tests de integración de Fase 1.1 — Postgres
//! real vía `testcontainers` (nunca mockeado), mismo criterio ya usado en
//! `flujo_completo.rs` de Fase 0. Se extrae acá porque a partir de esta fase
//! son más de tres archivos de test los que necesitan "levantar servidor +
//! registrar + loguear" para llegar al escenario real que cada uno cubre.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::Signer;
use ellkan_crypto::clave_privada;
use ellkan_crypto::claves::{KeypairAcuerdo, KeypairFirma};
use ellkan_crypto::secretos::PassphraseSecreta;
use secrecy::ExposeSecret;
use secrecy::SecretBox;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use testcontainers_modules::postgres::Postgres;
use testcontainers_modules::testcontainers::runners::AsyncRunner;
use testcontainers_modules::testcontainers::{ContainerAsync, ImageExt};
use uuid::Uuid;

pub struct Entorno {
    pub base: String,
    pub pool: sqlx::PgPool,
    pub cliente: reqwest::Client,
    /// Copia de `ELLKAN_SECRETS_KEY` de esta instancia — sólo para armar
    /// estado anterior a QA-09 (clave organizacional custodiada por el
    /// servidor).
    #[allow(dead_code)]
    pub secrets_key: [u8; 32],
    // Nunca se lee directo — mantiene el contenedor vivo mientras el test
    // corre (`testcontainers` lo detiene al hacer `drop`).
    _contenedor: ContainerAsync<Postgres>,
}

#[allow(dead_code)]
pub async fn levantar() -> Entorno {
    levantar_interna(true, None).await
}

/// Como `levantar()`, pero **sin** el usuario bootstrap admin — sólo para
/// probar el bootstrap en sí (`primer_usuario_admin.rs`): ahí el primer
/// `registrar(...)` real del test necesita caer en una instancia
/// genuinamente vacía para ejercitar la rama que nace `admin`.
#[allow(dead_code)]
pub async fn levantar_sin_usuarios() -> Entorno {
    levantar_interna(false, None).await
}

/// QA-11: instancia vacía con token de instalación configurado (como si el
/// operador hubiera definido `ELLKAN_SETUP_TOKEN`).
#[allow(dead_code)]
pub async fn levantar_sin_usuarios_con_setup_token(token: &str) -> Entorno {
    levantar_interna(false, Some(token)).await
}

async fn levantar_interna(seedear_bootstrap_admin: bool, setup_token: Option<&str>) -> Entorno {
    let contenedor = Postgres::default()
        .with_db_name("ellkan")
        .with_user("postgres")
        .with_password("postgres")
        .with_tag("18")
        .start()
        .await
        .expect("levantar Postgres 18 en un contenedor");

    let puerto = contenedor.get_host_port_ipv4(5432).await.unwrap();
    let database_url = format!("postgres://postgres:postgres@127.0.0.1:{puerto}/ellkan");

    let secrets_key_bytes: [u8; 32] = ellkan_crypto::aleatoriedad::bytes_aleatorios();
    let secrets_key: SecretBox<[u8; 32]> = SecretBox::new(Box::new(secrets_key_bytes));
    let mut estado = ellkan_backend::construir_estado(&database_url, secrets_key).await.expect("migrar y conectar");
    estado.setup_token = setup_token.map(|t| std::sync::Arc::new(SecretBox::new(Box::new(t.to_string()))));
    let pool = estado.pool.clone();

    // Parte A/B: sin esto, `smtp_config` queda sin configurar por default
    // (fila insertada por la migración con `host` nulo) — F-02 auto-verifica
    // el dispositivo sin pedir código (comportamiento nuevo, intencional,
    // ver `auth::service::verify_con_usuario`), y el resto de esta suite
    // (escrita contra el flujo real de F-02) dejaría de poder llegar a
    // `pendiente_dispositivo`. `smtp.invalid` (RFC 2606: dominio reservado,
    // nunca resuelve) para que el poller de envío falle rápido y
    // determinístico en vez de intentar una conexión real — los tests leen
    // el código directo de `outbound_emails`, nunca por SMTP de verdad.
    sqlx::query!(
        r#"update smtp_config set host = 'smtp.invalid', port = 25, from_address = 'no-reply@ellkan.test' where organization_id = 1"#
    )
    .execute(&pool)
    .await
    .expect("seedear smtp_config para los tests");

    // Bootstrap: ocupa la posición de "primer usuario de la instancia" con
    // una fila admin dummy — sin esto, el primer `registrar(...)` real de
    // cada test heredaría admin (`auth/repository.rs::crear`, el primer
    // usuario de una instancia nueva nace admin) y rompería todos los tests
    // que asumen "un usuario recién registrado es `user`" para probar el
    // camino negativo (403 sin admin). Nunca se loguea como esta fila, sólo
    // ocupa el lugar — no necesita `user_keys` ni ninguna otra tabla.
    // `deleted_at` seteado a propósito, en el mismo insert: `exists(select 1
    // from users)` de `crear()` no filtra por `deleted_at` (una instancia
    // real nunca arranca con usuarios borrados), así que sigue contando para
    // el bootstrap, pero queda invisible para cualquier listado/conteo/
    // export real de la app (convención `deleted_at is null` ya usada en
    // ~44 queries del backend) — sin esto, tests que aseguran una cantidad
    // exacta de usuarios (ej. `export.rs`) se rompían por una fila que no
    // tiene nada que ver con lo que cada test arma a propósito.
    if seedear_bootstrap_admin {
        sqlx::query!(
            r#"insert into users (email, display_name, role_id, deleted_at)
               values ('bootstrap-admin@test.ellkan', 'Bootstrap', (select id from roles where name = 'admin'), now())"#
        )
        .execute(&pool)
        .await
        .expect("seedear usuario bootstrap admin para los tests");
    }

    let app = ellkan_backend::construir_router(estado);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await
            .unwrap();
    });

    Entorno {
        base: format!("http://{addr}"),
        pool,
        cliente: reqwest::Client::new(),
        secrets_key: secrets_key_bytes,
        _contenedor: contenedor,
    }
}

// Helper compartido: no todos los binarios de test usan todos los campos
// (ej. `admin_roles.rs` no hace criptografía de recursos) — cada binario de
// integración compila `common/mod.rs` de cero, así que el warning de
// dead-code es por-consumidor, no señal real de código muerto.
#[allow(dead_code)]
pub struct Usuario {
    pub email: String,
    pub user_id: Uuid,
    pub x25519: KeypairAcuerdo,
    pub ed25519: KeypairFirma,
    pub passphrase: PassphraseSecreta,
    pub device_token: [u8; 32],
}

/// QA-06: pide un challenge para `email` y firma con `ed25519_privada` el
/// mensaje de reemplazo del blob — lo mismo que hace el cliente real antes
/// de `/me/change-passphrase` y de los dos `complete` de recuperación.
/// Devuelve `(challenge_nonce_b64, signature_b64)`.
#[allow(dead_code)]
pub async fn prueba_de_posesion(
    entorno: &Entorno,
    email: &str,
    ed25519_privada: &[u8],
    sellada: &clave_privada::ClavePrivadaSellada,
) -> (String, String) {
    use secrecy::ExposeSecret;
    let blob = &sellada.blob;
    let resp = entorno
        .cliente
        .post(format!("{}/auth/challenge", entorno.base))
        .json(&json!({ "email": email }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let cuerpo: Value = resp.json().await.unwrap();
    let challenge = B64.decode(cuerpo["nonce_b64"].as_str().unwrap()).unwrap();
    let privada: [u8; 32] = ed25519_privada.try_into().unwrap();
    let firma = clave_privada::firmar_reemplazo_clave_privada(
        &privada,
        &challenge,
        &clave_privada::Reemplazo {
            blob: &blob.envoltura.ciphertext,
            nonce: &blob.envoltura.nonce,
            salt: &blob.salt,
            parametros: &blob.parametros,
            auth_key: sellada.auth_key.expose_secret(),
        },
    );
    (B64.encode(&challenge), B64.encode(firma))
}

/// QA-03: `POST /auth/prelogin` (el body JSON, con el status esperado 200).
#[allow(dead_code)]
pub async fn prelogin(entorno: &Entorno, email: &str) -> Value {
    let resp = entorno
        .cliente
        .post(format!("{}/auth/prelogin", entorno.base))
        .json(&json!({ "email": email }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    resp.json().await.unwrap()
}

/// QA-03: lo que hace el cliente real para desbloquear: prelogin, Argon2id
/// con la sal y los parámetros recibidos, y `key-material` con la `auth_key`.
/// Devuelve la respuesta cruda (status y body) del último paso.
#[allow(dead_code)]
pub async fn key_material_con_passphrase(entorno: &Entorno, email: &str, passphrase: &PassphraseSecreta) -> reqwest::Response {
    use secrecy::ExposeSecret;
    let pre = prelogin(entorno, email).await;
    let salt: [u8; 16] = B64.decode(pre["kdf_salt_b64"].as_str().unwrap()).unwrap().try_into().unwrap();
    let params: ellkan_crypto::derivacion::ParametrosKdf = serde_json::from_value(pre["kdf_params"].clone()).unwrap();
    let d = ellkan_crypto::derivacion::derivar_desbloqueo(passphrase, &salt, &params).unwrap();
    entorno
        .cliente
        .post(format!("{}/auth/key-material", entorno.base))
        .json(&json!({ "email": email, "auth_key_b64": B64.encode(d.auth_key.expose_secret()) }))
        .send()
        .await
        .unwrap()
}

/// Cuerpo de reautenticación (`auth_key` derivada como lo hace el cliente).
#[allow(dead_code)]
pub async fn reautenticacion(entorno: &Entorno, usuario: &Usuario) -> Value {
    use secrecy::ExposeSecret;
    let pre = prelogin(entorno, &usuario.email).await;
    let salt: [u8; 16] = B64.decode(pre["kdf_salt_b64"].as_str().unwrap()).unwrap().try_into().unwrap();
    let params: ellkan_crypto::derivacion::ParametrosKdf = serde_json::from_value(pre["kdf_params"].clone()).unwrap();
    let d = ellkan_crypto::derivacion::derivar_desbloqueo(&usuario.passphrase, &salt, &params).unwrap();
    json!({ "auth_key_b64": B64.encode(d.auth_key.expose_secret()) })
}

#[allow(dead_code)]
pub async fn registrar(entorno: &Entorno, email: &str) -> Usuario {
    let x25519 = KeypairAcuerdo::generar();
    let ed25519 = KeypairFirma::generar();
    let passphrase: PassphraseSecreta = SecretBox::new(Box::new(format!("{email}-passphrase-larga-1")));

    let mut privadas = [0u8; 64];
    privadas[..32].copy_from_slice(x25519.privada().to_bytes().as_slice());
    privadas[32..].copy_from_slice(&ed25519.firmante().to_bytes());
    let salt: [u8; 16] = ellkan_crypto::aleatoriedad::bytes_aleatorios();
    let blob_sellado = clave_privada::cifrar_clave_privada(
        &passphrase,
        salt,
        ellkan_crypto::derivacion::ParametrosKdf::ACTUAL,
        &privadas,
        email.as_bytes(),
    )
    .unwrap();
    let blob = &blob_sellado.blob;

    let resp = entorno
        .cliente
        .post(format!("{}/auth/register", entorno.base))
        .json(&json!({
            "email": email,
            "display_name": email,
            "public_key_x25519_b64": B64.encode(x25519.publica().as_bytes()),
            "public_key_ed25519_b64": B64.encode(ed25519.verificadora().to_bytes()),
            "encrypted_private_key_blob_b64": B64.encode(&blob.envoltura.ciphertext),
            "private_key_nonce_b64": B64.encode(blob.envoltura.nonce),
            "kdf_salt_b64": B64.encode(blob.salt),
            "kdf_params": ellkan_crypto::derivacion::ParametrosKdf::ACTUAL,
            "auth_key_b64": B64.encode(blob_sellado.auth_key.expose_secret()),
        }))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let texto = resp.text().await.unwrap();
    assert_eq!(status, 200, "register debería devolver 200, body: {texto}");
    let cuerpo: Value = serde_json::from_str(&texto).unwrap();
    let user_id: Uuid = cuerpo["user_id"].as_str().unwrap().parse().unwrap();

    // F-24: este helper registra decenas de usuarios en toda la suite y
    // casi ninguna de esas pruebas ejercita el flujo de verificación de
    // email en sí — sólo necesita una cuenta ya usable, igual que antes de
    // F-24. Se auto-verifica acá (equivalente al bootstrap real, que nace
    // ya verificado) en vez de forzar a cada test existente a pasar por
    // `/auth/verify-email`; `self_registration.rs` sí ejercita el flujo
    // real end-to-end, sin este atajo.
    sqlx::query!("update users set email_verified_at = now() where id = $1", user_id)
        .execute(&entorno.pool)
        .await
        .unwrap();

    let device_token: [u8; 32] = ellkan_crypto::aleatoriedad::bytes_aleatorios();
    Usuario { email: email.to_string(), user_id, x25519, ed25519, passphrase, device_token }
}

/// El consumidor de eventos que encola el email corre en su propia tarea
/// tokio, desacoplado a propósito del request HTTP que lo dispara — bajo
/// carga (muchos tests con Postgres en paralelo) puede no haber escrito la
/// fila todavía en el instante exacto en que el test la busca, así que se
/// reintenta brevemente en vez de fallar al primer miss.
///
/// F-24: desde que `registrar()` también encola un email de verificación de
/// cuenta para cualquier usuario no-bootstrap, puede haber más de una fila
/// para el mismo `recipient` (la de registro + la de dispositivo) — filtrar
/// por `subject` exacto evita que un `fetch_one` "de suerte" agarre la fila
/// vieja (de registro) en vez de esperar a que aparezca la real, mismo bug
/// que hubiera producido un código equivocado sin romper el `Ok(...)`.
#[allow(dead_code)]
pub async fn codigo_verificacion_dispositivo_encolado(pool: &sqlx::PgPool, email: &str) -> String {
    let mut ultimo_error = None;
    for _ in 0..20 {
        match sqlx::query_as::<_, (String,)>(
            "select body from outbound_emails where recipient = $1 and subject = $2 order by created_at desc limit 1",
        )
        .bind(email)
        .bind("Ellkan: verificá este dispositivo nuevo")
        .fetch_one(pool)
        .await
        {
            Ok(fila) => return extraer_codigo(&fila.0),
            Err(e) => {
                ultimo_error = Some(e);
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
    panic!("debería haber un email de dispositivo encolado para este usuario tras reintentar: {ultimo_error:?}");
}

/// Como la de arriba, pero para el código de verificación de registro
/// (F-24) — usado por `self_registration.rs`, no por `login()`.
#[allow(dead_code)]
pub async fn codigo_verificacion_registro_encolado(pool: &sqlx::PgPool, email: &str) -> String {
    let mut ultimo_error = None;
    for _ in 0..20 {
        match sqlx::query_as::<_, (String,)>(
            "select body from outbound_emails where recipient = $1 and subject = $2 order by created_at desc limit 1",
        )
        .bind(email)
        .bind("Ellkan: verificá tu cuenta")
        .fetch_one(pool)
        .await
        {
            Ok(fila) => return extraer_codigo(&fila.0),
            Err(e) => {
                ultimo_error = Some(e);
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
    panic!("debería haber un email de registro encolado para este usuario tras reintentar: {ultimo_error:?}");
}

#[allow(dead_code)]
fn extraer_codigo(cuerpo: &str) -> String {
    cuerpo
        .lines()
        .find_map(|linea| linea.strip_prefix("Código de verificación: "))
        .expect("el cuerpo del email debería contener el código")
        .trim()
        .to_string()
}

/// Login completo: primer login desde un `device_token` nuevo siempre queda
/// `pendiente_dispositivo` — el helper "lee el email" (stub, F-02) y cierra
/// con `verify-device`, igual que haría un cliente real.
#[allow(dead_code)]
pub async fn login(entorno: &Entorno, usuario: &Usuario) -> Uuid {
    let resp = entorno
        .cliente
        .post(format!("{}/auth/challenge", entorno.base))
        .json(&json!({ "email": usuario.email }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let cuerpo: Value = resp.json().await.unwrap();
    let nonce = B64.decode(cuerpo["nonce_b64"].as_str().unwrap()).unwrap();

    let firma = usuario.ed25519.firmante().sign(&nonce);
    let device_token_hash_b64 = B64.encode(Sha256::digest(usuario.device_token));

    let resp = entorno
        .cliente
        .post(format!("{}/auth/verify", entorno.base))
        .json(&json!({
            "email": usuario.email,
            "nonce_b64": B64.encode(&nonce),
            "signature_b64": B64.encode(firma.to_bytes()),
            "device_token_hash_b64": device_token_hash_b64,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "verify debería aceptar una firma válida");
    let cuerpo: Value = resp.json().await.unwrap();
    assert_eq!(
        cuerpo["estado"], "pendiente_dispositivo",
        "primer login desde un device_token nunca visto debe quedar pendiente"
    );
    let device_challenge_id = cuerpo["device_challenge_id"].as_str().unwrap();

    let codigo = codigo_verificacion_dispositivo_encolado(&entorno.pool, &usuario.email).await;

    let resp = entorno
        .cliente
        .post(format!("{}/auth/verify-device", entorno.base))
        .json(&json!({ "device_challenge_id": device_challenge_id, "code": codigo }))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let texto = resp.text().await.unwrap();
    assert_eq!(status, 200, "verify-device debería aceptar el código correcto, body: {texto}");
    let cuerpo: Value = serde_json::from_str(&texto).unwrap();
    cuerpo["session_id"].as_str().unwrap().parse().unwrap()
}

/// Otro login desde el mismo `device_token`, ya verificado por `login`: no
/// vuelve a pedir el código y entrega la sesión directo. Sirve para tener
/// varias sesiones abiertas de un mismo usuario.
#[allow(dead_code)]
pub async fn login_dispositivo_conocido(entorno: &Entorno, usuario: &Usuario) -> Uuid {
    let resp = entorno
        .cliente
        .post(format!("{}/auth/challenge", entorno.base))
        .json(&json!({ "email": usuario.email }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let cuerpo: Value = resp.json().await.unwrap();
    let nonce = B64.decode(cuerpo["nonce_b64"].as_str().unwrap()).unwrap();
    let firma = usuario.ed25519.firmante().sign(&nonce);
    let resp = entorno
        .cliente
        .post(format!("{}/auth/verify", entorno.base))
        .json(&json!({
            "email": usuario.email,
            "nonce_b64": B64.encode(&nonce),
            "signature_b64": B64.encode(firma.to_bytes()),
            "device_token_hash_b64": B64.encode(Sha256::digest(usuario.device_token)),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let cuerpo: Value = resp.json().await.unwrap();
    assert_eq!(cuerpo["estado"], "completo", "{cuerpo:?}");
    cuerpo["session_id"].as_str().unwrap().parse().unwrap()
}

/// Promueve a un usuario a rol `admin` directo por SQL — equivalente de test
/// a `ellkan-cli admin promote-to-admin` (F-41), sin pasar por HTTP: ningún
/// endpoint de la API permite auto-promoverse, a propósito.
#[allow(dead_code)]
pub async fn promover_admin(pool: &sqlx::PgPool, user_id: Uuid) {
    sqlx::query("update users set role_id = (select id from roles where name = 'admin') where id = $1")
        .bind(user_id)
        .execute(pool)
        .await
        .expect("promover a admin en el test");
}
