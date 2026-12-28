// Autor: Athan Espinoza

mod admin_db;
mod api;
mod app_local;
mod config;
mod crypto_local;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use clap::{Parser, Subcommand};
use ellkan_crypto::clave_privada::EncryptedPrivateKeyBlob;
use secrecy::{ExposeSecret, SecretBox};
use serde_json::json;
use uuid::Uuid;
use zeroize::Zeroizing;

use api::Cliente;
use ellkan_crypto::aead::Envoltura;

#[derive(Parser)]
#[command(name = "ellkan-cli", about = "CLI de Ellkan — F-21")]
struct Cli {
    /// Sobreescribe la URL del servidor (precedencia F-35: flag > env > perfil > default)
    #[arg(long, global = true)]
    server_url: Option<String>,

    /// Certificado de cliente para mTLS (F-35) — exige --client-key también, nunca uno sin el otro
    #[arg(long, global = true)]
    client_cert: Option<String>,
    /// Clave privada de cliente para mTLS (F-35) — exige --client-cert también
    #[arg(long, global = true)]
    client_key: Option<String>,
    /// CA bundle adicional para validar el servidor (mTLS opcional, F-35)
    #[arg(long, global = true)]
    ca_bundle: Option<String>,

    #[command(subcommand)]
    comando: Comando,
}

#[derive(Subcommand)]
enum Comando {
    /// Registra un usuario nuevo — genera los keypairs localmente (F-01)
    Register {
        #[arg(long)]
        email: String,
        #[arg(long)]
        display_name: String,
    },
    /// Login por firma de nonce (F-02) — guarda la sesión en ~/.ellkan/
    Login {
        #[arg(long)]
        email: String,
    },
    /// F-24, 2026-08-11: completa la verificación de email que `register`
    /// deja pendiente en cualquier instancia que no sea el bootstrap — antes
    /// no existía ningún camino de la CLI para esto (hallazgo real de
    /// auditoría, sesión 2026-08-11).
    VerifyEmail {
        #[arg(long)]
        email: String,
    },
    /// Crea un recurso login/password (F-05, F-06, F-07). El password del
    /// recurso se pide interactivamente (o vía `ELLKAN_RESOURCE_PASSWORD`
    /// para scripting) — nunca como argumento de línea de comandos
    /// (hallazgo de seguridad, auditoría 2026-08-12, H-04: un `--password`
    /// queda visible para cualquier otro usuario vía `ps`/`/proc/*/cmdline`
    /// y en el historial del shell).
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        username: String,
        #[arg(long, default_value = "")]
        uri: String,
        #[arg(long, default_value = "")]
        notes: String,
    },
    /// Comparte un recurso con otro usuario (F-05, F-11 básico)
    Share {
        resource_id: Uuid,
        #[arg(long)]
        recipient_email: String,
        #[arg(long, default_value = "read")]
        level: String,
    },
    /// Descifra y muestra un recurso (metadata + secreto)
    Read { resource_id: Uuid },
    /// Lista los recursos visibles, descifrando metadata localmente; admite
    /// filtro tipo CEL (F-35) sobre name/username/uri/id/created_by
    List {
        /// Expresión CEL, ej: `name.contains("banco")`
        #[arg(long)]
        filter: Option<String>,
    },
    /// Ejecuta un comando con el password inyectado por variable de entorno
    /// al subproceso — nunca al entorno del shell padre (F-21). Con `--env`
    /// (repetible, F-58) se inyectan varios recursos a la vez, ej. tokens.
    Exec {
        /// Recurso que va a `--env-var` (forma simple)
        #[arg(required_unless_present = "env")]
        resource_id: Option<Uuid>,
        #[arg(long, default_value = "ELLKAN_PASSWORD")]
        env_var: String,
        /// `VARIABLE=<resource-id>`, repetible
        #[arg(long = "env", value_parser = parsear_env)]
        env: Vec<(String, Uuid)>,
        /// Va después de `--`: sin eso no se distingue del `resource_id` opcional
        #[arg(last = true, required = true)]
        comando: Vec<String>,
    },
    /// F-55: corre un comando con campos de recursos como variables de
    /// entorno SÓLO del hijo, pidiéndoselos a la app de escritorio en curso
    /// (sin login). `--env VARIABLE=recurso[.campo]`, repetible; campo:
    /// password (default), user, uri, notes. Ej.:
    /// `ellkan-cli run --env DB_PASS=MiBase -- ./deploy.sh`
    Run {
        #[arg(long = "env", value_parser = app_local::parsear_env, required = true)]
        env: Vec<(String, String, String)>,
        #[arg(last = true, required = true)]
        comando: Vec<String>,
    },
    /// F-55: imprime los campos de un recurso como `export …` (o `$env:` en
    /// PowerShell) para cargarlos en la shell: `eval "$(ellkan-cli env MiBase)"`.
    /// Variables `<PREFIJO>_USER`, `_PASSWORD`, `_URL`.
    Env {
        recurso: String,
        #[arg(long, default_value = "ELLKAN")]
        prefijo: String,
        /// `posix` (bash/zsh) o `powershell`. Default: powershell en Windows.
        #[arg(long)]
        shell: Option<String>,
    },
    /// F-55: git credential helper. `git config --global credential.helper
    /// "ellkan-cli git-credential"` — la credencial sale del recurso cuyo sitio
    /// coincide con el host, nunca se guarda en `~/.git-credentials`.
    GitCredential {
        /// `get` (los demás, `store`/`erase`, no hacen nada: Ellkan no guarda lo que git le pasa)
        accion: String,
    },
    /// Subcomandos de administración (F-41 básicos)
    Admin {
        #[command(subcommand)]
        accion: AdminAccion,
    },
    /// Subcomandos de grupos (F-12) — 2026-08-12: no existía ninguno,
    /// hallazgo real de auditoría (sesión de seeding de usuarios de prueba).
    Group {
        #[command(subcommand)]
        accion: GroupAccion,
    },
}

#[derive(Subcommand)]
enum GroupAccion {
    /// Crea un grupo raíz o un subgrupo (con `--parent-group-id`).
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        parent_group_id: Option<Uuid>,
    },
    /// Lista los grupos raíz visibles (misma limitación que `GET /groups`:
    /// sólo estructura de árbol, sin miembros — para eso, `group get`).
    List,
    /// Detalle de un grupo puntual, con su membresía completa.
    Get { group_id: Uuid },
    /// Agrega un miembro a un grupo que todavía no comparte recursos — si ya
    /// comparte algo, el backend rechaza el alta pidiendo envelopes que este
    /// comando no arma (ver comentario en `api.rs`).
    AddMember {
        group_id: Uuid,
        #[arg(long)]
        user_email: String,
        #[arg(long)]
        is_admin: bool,
    },
    RemoveMember {
        group_id: Uuid,
        #[arg(long)]
        user_email: String,
    },
}

#[derive(Subcommand)]
enum AdminAccion {
    /// Bootstrap del primer usuario/admin (01-requisitos-funcionales.md F-21) — sin
    /// `--role admin`, crea un usuario normal (mismo comportamiento de siempre).
    CreateUser {
        #[arg(long)]
        email: String,
        #[arg(long)]
        display_name: String,
        /// "user" (default) o "admin". Con "admin", promueve directo por SQL (necesita
        /// `DATABASE_URL`) y marca este mismo dispositivo como conocido — así el
        /// primer `login` de esta cuenta no depende de que el email ya funcione
        /// (F-02 se saltea sólo para este dispositivo puntual, exactamente lo que
        /// pide el spec: "sin depender de... que el email ya esté funcionando").
        #[arg(long, default_value = "user")]
        role: String,
    },
    Healthcheck,
    /// F-41: re-valida integridad de datos en modo sólo-lectura — reporta, no toca nada.
    /// Necesita `DATABASE_URL` (acceso directo a Postgres, ver `admin_db.rs`).
    Datacheck,
    /// F-41: dry-run por default (reporta lo que `datacheck` detectaría); `--fix` corrige
    /// de verdad. Rehúsa correr con `--fix` si no queda ningún admin activo.
    Cleanup {
        #[arg(long)]
        fix: bool,
    },
    /// F-41: el break-glass real — promueve a un usuario a admin directo por SQL, sin
    /// pasar por la API/UI, para "nos quedamos sin ningún admin activo".
    PromoteToAdmin {
        #[arg(long = "user")]
        email: String,
    },
    /// F-41: recupera/genera el setup inicial de una cuenta a medio onboarding — ver
    /// `admin_db::recover_setup` para la limitación real documentada (el registro de
    /// Ellkan es atómico, no hay estado "invitado, pendiente" que recuperar hoy).
    RecoverSetup {
        #[arg(long = "user")]
        email: String,
        #[arg(long)]
        create: bool,
    },
    /// F-41: verifica que la cola de notificaciones + el poller de envío funcionan de
    /// punta a punta, sin disparar un flujo de negocio real sólo para probarlo.
    SendTestEmail {
        #[arg(long)]
        to: String,
    },
    /// F-28: backup/restore cifrado del sistema completo — CLI-only, sin superficie REST.
    Backup {
        #[command(subcommand)]
        accion: BackupAccion,
    },
}

#[derive(Subcommand)]
enum BackupAccion {
    /// Cifrado obligatorio en streaming a una clave pública de operaciones (age) — sin
    /// clave configurada, falla explícitamente antes de tocar la base de datos.
    Create {
        #[arg(long)]
        output: std::path::PathBuf,
        /// Clave pública age del destinatario (`age1...`) — también se puede fijar vía
        /// `ELLKAN_BACKUP_RECIPIENT` para no tipearla en cada corrida (ej. cron).
        #[arg(long)]
        recipient: Option<String>,
    },
    /// Exige la clave privada de operaciones (`AGE-SECRET-KEY-1...`), que nunca vive en
    /// la instancia — se aporta manualmente en el momento del restore (F-28).
    Restore {
        #[arg(long)]
        input: std::path::PathBuf,
        #[arg(long)]
        identity: Option<String>,
    },
}

fn leer_passphrase(prompt: &str) -> anyhow::Result<SecretBox<String>> {
    if let Ok(valor) = std::env::var("ELLKAN_PASSPHRASE") {
        return Ok(SecretBox::new(Box::new(valor)));
    }
    let valor = rpassword::prompt_password(prompt)?;
    Ok(SecretBox::new(Box::new(valor)))
}

/// H-04: mismo criterio que `leer_passphrase` — nunca como argumento de
/// línea de comandos, sólo prompt interactivo o `ELLKAN_RESOURCE_PASSWORD`
/// para scripting (que ya no queda en `ps`/`/proc/*/cmdline`, a diferencia
/// de un `--password`; el `~/.bash_history` de la sesión que exportó la
/// variable sigue siendo responsabilidad de quien scriptea).
fn leer_password_de_recurso() -> anyhow::Result<String> {
    if let Ok(valor) = std::env::var("ELLKAN_RESOURCE_PASSWORD") {
        return Ok(valor);
    }
    Ok(rpassword::prompt_password("Password del recurso: ")?)
}

fn cliente_desde(cli: &Cli) -> anyhow::Result<Cliente> {
    let perfil = config::cargar_perfil().ok();
    let url = cli
        .server_url
        .clone()
        .unwrap_or_else(|| config::resolver_server_url(perfil.as_ref().map(|p| p.server_url.as_str())));

    let cert = cli
        .client_cert
        .clone()
        .or_else(|| config::resolver_client_cert(perfil.as_ref().and_then(|p| p.client_cert_path.as_deref())));
    let clave = cli
        .client_key
        .clone()
        .or_else(|| config::resolver_client_key(perfil.as_ref().and_then(|p| p.client_key_path.as_deref())));
    let ca = cli
        .ca_bundle
        .clone()
        .or_else(|| config::resolver_ca_bundle(perfil.as_ref().and_then(|p| p.ca_bundle_path.as_deref())));

    // F-35: mTLS es todo o nada — nunca cert sin key ni al revés.
    let mtls = match (cert, clave) {
        (Some(client_cert_path), Some(client_key_path)) => Some(api::OpcionesMtls { client_cert_path, client_key_path }),
        (None, None) => None,
        _ => anyhow::bail!("mTLS requiere --client-cert y --client-key juntos (F-35) — falta uno de los dos"),
    };

    Cliente::nuevo(url, mtls, ca)
}

#[allow(clippy::too_many_arguments)]
fn registrar(
    cliente: &Cliente,
    email: &str,
    display_name: &str,
    server_url: &str,
    client_cert_path: Option<String>,
    client_key_path: Option<String>,
    ca_bundle_path: Option<String>,
) -> anyhow::Result<()> {
    let passphrase = leer_passphrase("Passphrase nueva: ")?;
    let keypar = crypto_local::NuevoKeypar::generar();
    let sellada = crypto_local::cifrar_para_registro(&keypar, &passphrase, email)?;
    let blob = &sellada.blob;

    let publica_x25519_b64 = B64.encode(keypar.x25519.publica().as_bytes());
    let publica_ed25519_b64 = B64.encode(keypar.ed25519.verificadora().to_bytes());
    let blob_b64 = B64.encode(&blob.envoltura.ciphertext);
    let nonce_b64 = B64.encode(blob.envoltura.nonce);
    let salt_b64 = B64.encode(blob.salt);
    let auth_key_b64 = B64.encode(sellada.auth_key.expose_secret());

    let resp = cliente.register(
        email,
        display_name,
        &publica_x25519_b64,
        &publica_ed25519_b64,
        &blob_b64,
        &nonce_b64,
        &salt_b64,
        blob.parametros,
        &auth_key_b64,
    )?;

    // Token de dispositivo persistente (F-02) — se genera una sola vez acá,
    // sólo su hash viaja al backend en cada `login` futuro.
    let device_token_b64 = B64.encode(crypto_local::generar_device_token());

    config::guardar_perfil(&config::Perfil {
        server_url: server_url.to_string(),
        email: email.to_string(),
        user_id: resp.user_id,
        public_key_x25519_b64: publica_x25519_b64,
        public_key_ed25519_b64: publica_ed25519_b64,
        encrypted_private_key_blob_b64: blob_b64,
        private_key_nonce_b64: nonce_b64,
        kdf_salt_b64: salt_b64,
        kdf_params: blob.parametros,
        client_cert_path,
        client_key_path,
        ca_bundle_path,
        device_token_b64: Some(device_token_b64),
    })?;

    println!("Usuario registrado: {}", resp.user_id);
    Ok(())
}

fn login(cliente: &Cliente, email: &str) -> anyhow::Result<()> {
    let mut perfil = config::cargar_perfil()?;
    // QA-16: el servidor no distingue mayúsculas en el email, pero el blob
    // local se selló con el email tal como se registró (es su AAD): se usa el
    // del perfil, no el tipeado.
    if perfil.email.to_lowercase() != email.trim().to_lowercase() {
        anyhow::bail!("el perfil local es de {}, no de {email}", perfil.email);
    }
    let email_perfil = perfil.email.clone();
    let email = email_perfil.as_str();
    let passphrase = leer_passphrase("Passphrase: ")?;

    let blob = blob_desde_perfil(&perfil)?;
    let clave = crypto_local::reconstruir_clave_privada(&passphrase, &blob, email, perfil.user_id)?;

    // Perfiles creados antes de F-02 no tienen device token todavía — se
    // genera acá una sola vez y se persiste, en vez de fallar.
    let device_token_b64 = match &perfil.device_token_b64 {
        Some(t) => t.clone(),
        None => {
            let nuevo = B64.encode(crypto_local::generar_device_token());
            perfil.device_token_b64 = Some(nuevo.clone());
            config::guardar_perfil(&perfil)?;
            nuevo
        }
    };
    let device_token = B64.decode(&device_token_b64)?;
    let device_token_hash_b64 = B64.encode(crypto_local::hash_device_token(&device_token));

    let challenge = cliente.challenge(email)?;
    let nonce = B64.decode(&challenge.nonce_b64)?;
    let firma = clave.firmar(&nonce);
    let firma_b64 = B64.encode(firma.to_bytes());

    let resp = cliente.verify(email, &challenge.nonce_b64, &firma_b64, &device_token_hash_b64)?;

    let session_id = match resp.estado.as_str() {
        "completo" => resp.session_id.ok_or_else(|| anyhow::anyhow!("respuesta de verify sin session_id"))?,
        "pendiente_dispositivo" => {
            let device_challenge_id = resp
                .device_challenge_id
                .ok_or_else(|| anyhow::anyhow!("respuesta de verify sin device_challenge_id"))?;
            println!("Dispositivo no reconocido — se envió un código por email.");
            let codigo = leer_codigo_dispositivo()?;
            cliente.verify_device(device_challenge_id, &codigo)?.session_id
        }
        // 2026-08-11: faltaba por completo — `login` bailaba con "estado de
        // verify desconocido" ante una cuenta con passphrase provisoria
        // (`POST /admin/users`, must_change_passphrase). Cambia la
        // passphrase con la misma sesión parcial (SesionValida la acepta a
        // propósito) y termina ahí — la sesión muere al cambiarla (mismo
        // criterio que el resto de la app), hay que loguear de nuevo con la
        // nueva passphrase después.
        "requiere_cambiar_passphrase" => {
            let session_parcial = resp
                .session_id
                .ok_or_else(|| anyhow::anyhow!("respuesta de verify sin session_id (requiere_cambiar_passphrase)"))?;
            println!("Esta cuenta tiene una passphrase provisoria — hay que cambiarla antes de poder operar.");
            let nueva_passphrase = leer_passphrase("Passphrase nueva: ")?;
            let req = reemplazo_firmado(cliente, &clave, &nueva_passphrase, email, perfil.user_id)?;
            cliente.change_passphrase(session_parcial, &req.0)?;
            println!(
                "Passphrase cambiada — la sesión murió (mismo criterio que un cambio de passphrase normal). Corré 'ellkan-cli login --email {email}' de nuevo con la passphrase nueva."
            );
            return Ok(());
        }
        otro => {
            anyhow::bail!("estado de verify desconocido: {otro} (pendiente_mfa/requiere_configurar_mfa todavía no soportados por la CLI)")
        }
    };

    config::guardar_sesion(&config::Sesion { session_id })?;
    println!("Sesión iniciada: {session_id}");

    // QA-03: si la cuenta del servidor sigue sellada con el esquema anterior
    // (el servidor entrega su blob a cualquiera que sepa el email), se
    // re-sella con la misma passphrase y los parámetros actuales. Si falla,
    // la sesión ya está iniciada: se avisa y se reintenta en el próximo login.
    if !cliente.prelogin(email)?.auth_key_required {
        match reemplazo_firmado(cliente, &clave, &passphrase, email, perfil.user_id).and_then(|(req, sellada)| {
            cliente.kdf_upgrade(session_id, &req)?;
            Ok(sellada)
        }) {
            Ok(sellada) => {
                perfil.encrypted_private_key_blob_b64 = B64.encode(&sellada.blob.envoltura.ciphertext);
                perfil.private_key_nonce_b64 = B64.encode(sellada.blob.envoltura.nonce);
                perfil.kdf_salt_b64 = B64.encode(sellada.blob.salt);
                perfil.kdf_params = sellada.blob.parametros;
                config::guardar_perfil(&perfil)?;
                println!("Clave privada re-sellada con los parámetros actuales de Argon2id.");
            }
            Err(e) => eprintln!("Aviso: no se pudo re-sellar la clave con los parámetros nuevos ({e}); se reintenta en el próximo login."),
        }
    }
    Ok(())
}

/// QA-03/QA-06: sella la clave privada con `passphrase` (sal nueva,
/// parámetros actuales) y firma el reemplazo con un challenge nuevo: el
/// body de `change-passphrase` y de `kdf-upgrade`.
fn reemplazo_firmado(
    cliente: &Cliente,
    clave: &crypto_local::ClavePrivadaReconstruida,
    passphrase: &SecretBox<String>,
    email: &str,
    user_id: Uuid,
) -> anyhow::Result<(api::CambiarPassphraseRequest, ellkan_crypto::clave_privada::ClavePrivadaSellada)> {
    // #49: lo que se re-sella ya va con el `user_id` como AAD.
    let aad = ellkan_crypto::clave_privada::aad_de_usuario(&user_id.to_string());
    let sellada = crypto_local::sellar(passphrase, &clave.privadas_concatenadas(), &aad)
        .map_err(|_| anyhow::anyhow!("no se pudo re-sellar la clave privada"))?;
    let blob = &sellada.blob;
    let auth_key = sellada.auth_key.expose_secret();
    // QA-06: el servidor exige probar la posesión de la identidad sobre ESE
    // blob, con un challenge nuevo (el del login ya se usó).
    let desafio = cliente.challenge(email)?;
    let nonce_desafio = B64.decode(&desafio.nonce_b64)?;
    let firma = clave.firmar(&ellkan_crypto::clave_privada::mensaje_reemplazo_clave_privada(
        &nonce_desafio,
        &ellkan_crypto::clave_privada::Reemplazo {
            blob: &blob.envoltura.ciphertext,
            nonce: &blob.envoltura.nonce,
            salt: &blob.salt,
            parametros: &blob.parametros,
            auth_key,
        },
    ));
    let req = api::CambiarPassphraseRequest {
        encrypted_private_key_blob_b64: B64.encode(&blob.envoltura.ciphertext),
        private_key_nonce_b64: B64.encode(blob.envoltura.nonce),
        kdf_salt_b64: B64.encode(blob.salt),
        kdf_params: blob.parametros,
        auth_key_b64: B64.encode(auth_key),
        challenge_nonce_b64: desafio.nonce_b64,
        signature_b64: B64.encode(firma.to_bytes()),
    };
    Ok((req, sellada))
}

fn leer_codigo_dispositivo() -> anyhow::Result<String> {
    if let Ok(valor) = std::env::var("ELLKAN_DEVICE_CODE") {
        return Ok(valor);
    }
    Ok(rpassword::prompt_password("Código recibido por email: ")?)
}

fn leer_codigo_email() -> anyhow::Result<String> {
    if let Ok(valor) = std::env::var("ELLKAN_EMAIL_CODE") {
        return Ok(valor);
    }
    Ok(rpassword::prompt_password("Código de verificación de email: ")?)
}

fn verificar_email(cliente: &Cliente, email: &str) -> anyhow::Result<()> {
    let codigo = leer_codigo_email()?;
    cliente.verify_email(email, &codigo)?;
    println!("Email verificado — 'ellkan-cli login --email {email}' ya funciona.");
    Ok(())
}

fn blob_desde_perfil(perfil: &config::Perfil) -> anyhow::Result<EncryptedPrivateKeyBlob> {
    let ciphertext = B64.decode(&perfil.encrypted_private_key_blob_b64)?;
    let nonce_vec = B64.decode(&perfil.private_key_nonce_b64)?;
    let salt_vec = B64.decode(&perfil.kdf_salt_b64)?;
    let nonce: [u8; 24] = nonce_vec.try_into().map_err(|_| anyhow::anyhow!("nonce corrupto"))?;
    let salt: [u8; 16] = salt_vec.try_into().map_err(|_| anyhow::anyhow!("salt corrupto"))?;
    Ok(EncryptedPrivateKeyBlob { salt, parametros: perfil.kdf_params, envoltura: Envoltura { nonce, ciphertext } })
}

fn crear(cliente: &Cliente, name: &str, username: &str, uri: &str, password: &str, notes: &str) -> anyhow::Result<()> {
    let perfil = config::cargar_perfil()?;
    let sesion = config::cargar_sesion()?;

    let dek = crypto_local::generar_dek();
    // Generado client-side: el AAD (`resource_id` + `created_by`) se fija
    // antes de que la fila exista en el servidor — ver dto.rs del backend.
    let resource_id = Uuid::now_v7();
    let aad = crypto_local::aad_de_recurso(resource_id, perfil.user_id);

    let metadata = json!({ "name": name, "username": username, "uri": uri });
    let secreto = json!({ "password": password, "notes": notes });

    let metadata_env = crypto_local::cifrar_json(&dek, &metadata, &aad)?;
    let secreto_env = crypto_local::cifrar_json(&dek, &secreto, &aad)?;

    let publica_x25519: [u8; 32] = B64
        .decode(&perfil.public_key_x25519_b64)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("clave pública corrupta"))?;
    let sealed_dek = crypto_local::sellar_dek_para(&publica_x25519, &dek);

    let resp = cliente.crear_recurso(
        sesion.session_id,
        &api::CrearRecursoRequest {
            id: resource_id,
            resource_type_slug: "login-password".to_string(),
            metadata_ciphertext_b64: B64.encode(&metadata_env.ciphertext),
            metadata_nonce_b64: B64.encode(metadata_env.nonce),
            sealed_dek_b64: B64.encode(&sealed_dek),
            secret_ciphertext_b64: B64.encode(&secreto_env.ciphertext),
            secret_nonce_b64: B64.encode(secreto_env.nonce),
        },
    )?;

    println!("Recurso creado: {}", resp.id);
    Ok(())
}

/// Reconstruye la DEK en claro del recurso para el usuario autenticado.
fn abrir_dek_del_recurso(
    cliente: &Cliente,
    perfil: &config::Perfil,
    sesion: &config::Sesion,
    resource_id: Uuid,
    passphrase: &SecretBox<String>,
) -> anyhow::Result<(ellkan_crypto::secretos::ClaveSecreta32, api::SecretoResponse)> {
    let blob = blob_desde_perfil(perfil)?;
    let clave = crypto_local::reconstruir_clave_privada(passphrase, &blob, &perfil.email, perfil.user_id)?;
    let secreto = cliente.obtener_secreto(sesion.session_id, resource_id)?;
    let sealed_dek = B64.decode(&secreto.sealed_dek_b64)?;
    let dek = crypto_local::abrir_dek(&clave.x25519, &sealed_dek)?;
    Ok((dek, secreto))
}

type ClavesEquipo = std::collections::HashMap<Uuid, ellkan_crypto::secretos::ClaveSecreta32>;

/// Claves de equipo que este usuario puede abrir. La que no abre deja sin
/// descifrar sólo a sus recursos.
fn claves_de_equipo(cliente: &Cliente, sesion: &config::Sesion, x25519: &x25519_dalek::StaticSecret) -> anyhow::Result<ClavesEquipo> {
    let mut claves = ClavesEquipo::new();
    for clave in cliente.listar_claves_equipo(sesion.session_id)? {
        let Some(sellada) = clave.own_sealed_private_key_b64 else {
            continue;
        };
        if let Ok(abierta) = crypto_local::abrir_dek(x25519, &B64.decode(&sellada)?) {
            claves.insert(clave.id, abierta);
        }
    }
    Ok(claves)
}

/// Fallback cuando el creador fue purgado: sin él no se puede armar el AAD.
fn aad_del_recurso(recurso: &api::RecursoResponse) -> anyhow::Result<Vec<u8>> {
    let creador = recurso
        .created_by
        .ok_or_else(|| anyhow::anyhow!("el recurso no tiene creador, no se puede descifrar"))?;
    Ok(crypto_local::aad_de_recurso(recurso.id, creador))
}

/// Metadata en claro: con la clave de equipo (`shared_key`) o con la DEK propia.
fn descifrar_metadata(
    cliente: &Cliente,
    sesion: &config::Sesion,
    x25519: &x25519_dalek::StaticSecret,
    equipo: &ClavesEquipo,
    recurso: &api::RecursoResponse,
) -> anyhow::Result<serde_json::Value> {
    let dek_propia;
    let clave = match (recurso.metadata_key_type.as_str(), recurso.metadata_key_id) {
        ("shared_key", Some(id)) => equipo.get(&id).ok_or_else(|| anyhow::anyhow!("sin acceso a la clave de equipo {id}"))?,
        _ => {
            let sellada = match &recurso.own_sealed_dek_b64 {
                Some(s) => s.clone(),
                None => cliente.obtener_secreto(sesion.session_id, recurso.id)?.sealed_dek_b64,
            };
            dek_propia = crypto_local::abrir_dek(x25519, &B64.decode(&sellada)?)?;
            &dek_propia
        }
    };
    let nonce: [u8; 24] = B64
        .decode(&recurso.metadata_nonce_b64)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("metadata_nonce corrupto"))?;
    let ciphertext = B64.decode(&recurso.metadata_ciphertext_b64)?;
    crypto_local::descifrar_json(clave, &Envoltura { nonce, ciphertext }, &aad_del_recurso(recurso)?)
}

fn compartir(cliente: &Cliente, resource_id: Uuid, recipient_email: &str, level: &str) -> anyhow::Result<()> {
    let perfil = config::cargar_perfil()?;
    let sesion = config::cargar_sesion()?;
    let passphrase = leer_passphrase("Passphrase (para abrir tu copia de la DEK): ")?;

    let (dek, secreto) = abrir_dek_del_recurso(cliente, &perfil, &sesion, resource_id, &passphrase)?;

    let destinatario = cliente.public_key(sesion.session_id, recipient_email)?;
    let publica_destinatario: [u8; 32] = B64
        .decode(&destinatario.public_key_x25519_b64)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("clave pública del destinatario corrupta"))?;

    let sealed_dek_destinatario = crypto_local::sellar_dek_para(&publica_destinatario, &dek);

    // Mismo ciphertext/nonce que ya tenía el dueño: mismo DEK + mismo nonce +
    // mismo plaintext ⇒ mismo ciphertext, sin volver a tocar el secreto en
    // claro ni exponerlo de nuevo (el servidor nunca lo ve tampoco acá).
    cliente.compartir(
        sesion.session_id,
        resource_id,
        &api::CompartirRequest {
            recipient_user_id: destinatario.user_id,
            sealed_dek_b64: B64.encode(&sealed_dek_destinatario),
            secret_ciphertext_b64: secreto.secret_ciphertext_b64,
            secret_nonce_b64: secreto.secret_nonce_b64,
            level: Some(level.to_string()),
        },
    )?;

    println!("Recurso {resource_id} compartido con {recipient_email} ({level})");
    Ok(())
}

fn grupo_crear(cliente: &Cliente, name: &str, parent_group_id: Option<Uuid>) -> anyhow::Result<()> {
    let sesion = config::cargar_sesion()?;
    let grupo = cliente.crear_grupo(
        sesion.session_id,
        &api::CrearGrupoRequest { id: Uuid::now_v7(), name: name.to_string(), parent_group_id },
    )?;
    println!("Grupo creado: {} ({})", grupo.id, grupo.name);
    Ok(())
}

fn grupo_listar(cliente: &Cliente) -> anyhow::Result<()> {
    let sesion = config::cargar_sesion()?;
    for grupo in cliente.listar_grupos(sesion.session_id)? {
        match grupo.parent_group_id {
            Some(padre) => println!("{}  {}  (subgrupo de {padre})", grupo.id, grupo.name),
            None => println!("{}  {}", grupo.id, grupo.name),
        }
    }
    Ok(())
}

fn grupo_obtener(cliente: &Cliente, group_id: Uuid) -> anyhow::Result<()> {
    let sesion = config::cargar_sesion()?;
    let grupo = cliente.obtener_grupo(sesion.session_id, group_id)?;
    match grupo.parent_group_id {
        Some(padre) => println!("{} ({}) — subgrupo de {padre}", grupo.name, grupo.id),
        None => println!("{} ({})", grupo.name, grupo.id),
    }
    for m in &grupo.members {
        println!("  {} — {} <{}>{}", m.user_id, m.display_name, m.email, if m.is_admin { " [admin]" } else { "" });
    }
    Ok(())
}

fn grupo_agregar_miembro(cliente: &Cliente, group_id: Uuid, user_email: &str, is_admin: bool) -> anyhow::Result<()> {
    let sesion = config::cargar_sesion()?;
    let usuario = cliente.public_key(sesion.session_id, user_email)?;
    cliente.agregar_miembro_grupo(sesion.session_id, group_id, usuario.user_id, is_admin)?;
    println!("{user_email} agregado al grupo {group_id}");
    Ok(())
}

fn grupo_quitar_miembro(cliente: &Cliente, group_id: Uuid, user_email: &str) -> anyhow::Result<()> {
    let sesion = config::cargar_sesion()?;
    let usuario = cliente.public_key(sesion.session_id, user_email)?;
    cliente.quitar_miembro_grupo(sesion.session_id, group_id, usuario.user_id)?;
    println!("{user_email} sacado del grupo {group_id}");
    Ok(())
}

fn leer(cliente: &Cliente, resource_id: Uuid) -> anyhow::Result<()> {
    let perfil = config::cargar_perfil()?;
    let sesion = config::cargar_sesion()?;
    let passphrase = leer_passphrase("Passphrase: ")?;

    let clave = crypto_local::reconstruir_clave_privada(&passphrase, &blob_desde_perfil(&perfil)?, &perfil.email, perfil.user_id)?;
    let secreto = cliente.obtener_secreto(sesion.session_id, resource_id)?;
    let dek = crypto_local::abrir_dek(&clave.x25519, &B64.decode(&secreto.sealed_dek_b64)?)?;
    let recurso = cliente.obtener_recurso(sesion.session_id, resource_id)?;

    // Mismo AAD fijo usado al crear (`resource_id` + `created_by` del dueño
    // original) — no depende de quién esté leyendo.
    let aad = aad_del_recurso(&recurso)?;
    let equipo = claves_de_equipo(cliente, &sesion, &clave.x25519)?;
    let metadata = descifrar_metadata(cliente, &sesion, &clave.x25519, &equipo, &recurso)?;

    let secret_nonce: [u8; 24] = B64
        .decode(&secreto.secret_nonce_b64)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("secret_nonce corrupto"))?;
    let secret_ciphertext = B64.decode(&secreto.secret_ciphertext_b64)?;
    let secreto_json = crypto_local::descifrar_json(&dek, &Envoltura { nonce: secret_nonce, ciphertext: secret_ciphertext }, &aad)?;

    println!("metadata: {metadata}");
    println!("secreto:  {secreto_json}");
    Ok(())
}

/// Lista los recursos visibles, descifrando metadata client-side (F-35:
/// filtro tipo CEL en vez de traer todo y filtrar en el script que llama a
/// la CLI). Los campos disponibles son los que hoy tiene la metadata —
/// `name`/`username`/`uri`/`id`/`created_by` — `tags` (el ejemplo
/// `tags.contains("prod")` de la spec) todavía no existe, es F-10 de Fase 1.
fn listar(cliente: &Cliente, filtro: Option<&str>) -> anyhow::Result<()> {
    let perfil = config::cargar_perfil()?;
    let sesion = config::cargar_sesion()?;
    let passphrase = leer_passphrase("Passphrase: ")?;

    let programa = filtro
        .map(cel_interpreter::Program::compile)
        .transpose()
        .map_err(|e| anyhow::anyhow!("expresión de filtro inválida: {e}"))?;

    // Una sola derivación de la clave privada (Argon2) para toda la lista.
    let clave = crypto_local::reconstruir_clave_privada(&passphrase, &blob_desde_perfil(&perfil)?, &perfil.email, perfil.user_id)?;
    let equipo = claves_de_equipo(cliente, &sesion, &clave.x25519)?;
    let recursos = cliente.listar_recursos(sesion.session_id)?;
    for recurso in recursos {
        // Un recurso que no se puede descifrar se avisa; no corta la lista.
        let metadata = match descifrar_metadata(cliente, &sesion, &clave.x25519, &equipo, &recurso) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("Aviso: {} omitido: {e}", recurso.id);
                continue;
            }
        };

        let coincide = match &programa {
            None => true,
            Some(programa) => {
                let mut contexto = cel_interpreter::Context::default();
                let campo = |clave: &str| metadata.get(clave).and_then(|v| v.as_str()).unwrap_or("").to_string();
                contexto.add_variable("name", campo("name"))?;
                contexto.add_variable("username", campo("username"))?;
                contexto.add_variable("uri", campo("uri"))?;
                contexto.add_variable("id", recurso.id.to_string())?;
                contexto.add_variable("created_by", recurso.created_by.map(|id| id.to_string()).unwrap_or_default())?;
                matches!(programa.execute(&contexto)?, cel_interpreter::Value::Bool(true))
            }
        };

        if coincide {
            println!("{}  {}", recurso.id, metadata);
        }
    }
    Ok(())
}

/// `VARIABLE=<resource-id>` de `exec --env`. El nombre se limita a lo que
/// cualquier shell acepta, para no inyectar algo raro en el entorno del hijo.
fn parsear_env(valor: &str) -> Result<(String, Uuid), String> {
    let (nombre, id) = valor.split_once('=').ok_or("se esperaba VARIABLE=<resource-id>")?;
    let nombre_valido = nombre.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && nombre.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !nombre_valido {
        return Err(format!("nombre de variable inválido: {nombre:?}"));
    }
    let id = Uuid::parse_str(id).map_err(|e| format!("resource-id inválido: {e}"))?;
    Ok((nombre.to_string(), id))
}

/// Secreto principal de un recurso: `password`, o `token` en un `api-token` (F-58).
fn secreto_principal(
    cliente: &Cliente,
    sesion: &config::Sesion,
    x25519: &x25519_dalek::StaticSecret,
    resource_id: Uuid,
) -> anyhow::Result<Zeroizing<String>> {
    let secreto = cliente.obtener_secreto(sesion.session_id, resource_id)?;
    let dek = crypto_local::abrir_dek(x25519, &B64.decode(&secreto.sealed_dek_b64)?)?;
    let recurso = cliente.obtener_recurso(sesion.session_id, resource_id)?;
    let aad = aad_del_recurso(&recurso)?;
    let secret_nonce: [u8; 24] = B64
        .decode(&secreto.secret_nonce_b64)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("secret_nonce corrupto"))?;
    let secret_ciphertext = B64.decode(&secreto.secret_ciphertext_b64)?;
    let secreto_json = crypto_local::descifrar_json(&dek, &Envoltura { nonce: secret_nonce, ciphertext: secret_ciphertext }, &aad)?;
    let valor = ["password", "token"]
        .iter()
        .find_map(|campo| secreto_json.get(*campo).and_then(|v| v.as_str()))
        .ok_or_else(|| anyhow::anyhow!("el recurso {resource_id} no tiene 'password' ni 'token'"))?;
    Ok(Zeroizing::new(valor.to_string()))
}

fn ejecutar(cliente: &Cliente, resource_id: Option<Uuid>, env_var: &str, env: &[(String, Uuid)], comando: &[String]) -> anyhow::Result<()> {
    let perfil = config::cargar_perfil()?;
    let sesion = config::cargar_sesion()?;
    let passphrase = leer_passphrase("Passphrase: ")?;
    // Una sola derivación de la clave privada (Argon2) para todos los recursos.
    let clave = crypto_local::reconstruir_clave_privada(&passphrase, &blob_desde_perfil(&perfil)?, &perfil.email, perfil.user_id)?;

    let pedidos = resource_id.map(|id| (env_var.to_string(), id)).into_iter().chain(env.iter().cloned());
    let mut variables = Vec::new();
    for (nombre, id) in pedidos {
        variables.push((nombre, secreto_principal(cliente, &sesion, &clave.x25519, id)?));
    }

    // `.env()` sólo modifica el entorno del proceso hijo — nunca el del shell
    // padre, ni aparece en `ps`/argv (F-21, mismo patrón que go-passbolt-cli).
    let mut hijo = std::process::Command::new(&comando[0]);
    hijo.args(&comando[1..]);
    for (nombre, valor) in &variables {
        hijo.env(nombre, valor.as_str());
    }
    let estado = hijo.status()?;
    drop(variables);

    std::process::exit(estado.code().unwrap_or(1));
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cliente = cliente_desde(&cli)?;
    let server_url_efectiva = cli.server_url.clone().unwrap_or_else(|| config::resolver_server_url(None));

    match &cli.comando {
        Comando::Register { email, display_name } => registrar(
            &cliente,
            email,
            display_name,
            &server_url_efectiva,
            cli.client_cert.clone(),
            cli.client_key.clone(),
            cli.ca_bundle.clone(),
        )?,
        Comando::Login { email } => login(&cliente, email)?,
        Comando::VerifyEmail { email } => verificar_email(&cliente, email)?,
        Comando::Create { name, username, uri, notes } => {
            let password = leer_password_de_recurso()?;
            crear(&cliente, name, username, uri, &password, notes)?
        }
        Comando::Share { resource_id, recipient_email, level } => compartir(&cliente, *resource_id, recipient_email, level)?,
        Comando::Read { resource_id } => leer(&cliente, *resource_id)?,
        Comando::List { filter } => listar(&cliente, filter.as_deref())?,
        Comando::Exec { resource_id, env_var, env, comando } => ejecutar(&cliente, *resource_id, env_var, env, comando)?,
        Comando::Run { env, comando } => correr_con_app(env, comando)?,
        Comando::Env { recurso, prefijo, shell } => imprimir_env(recurso, prefijo, shell.as_deref())?,
        Comando::GitCredential { accion } => credencial_git(accion)?,
        Comando::Admin { accion } => match accion {
            AdminAccion::CreateUser { email, display_name, role } => {
                if role != "user" && role != "admin" {
                    anyhow::bail!("--role debe ser 'user' o 'admin', recibido '{role}'");
                }
                registrar(
                    &cliente,
                    email,
                    display_name,
                    &server_url_efectiva,
                    cli.client_cert.clone(),
                    cli.client_key.clone(),
                    cli.ca_bundle.clone(),
                )?;
                if role == "admin" {
                    // Ninguna ruta HTTP permite auto-asignarse admin — la
                    // promoción real siempre exige acceso directo a la base
                    // (mismo nivel de confianza que un backup del sistema),
                    // así que esto pasa por SQL igual que `promote-to-admin`,
                    // no por la API que `registrar()` acaba de usar.
                    let perfil = config::cargar_perfil()?;
                    let device_token_b64 = perfil
                        .device_token_b64
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("perfil recién creado sin device token — no debería pasar"))?;
                    let device_token = B64.decode(&device_token_b64)?;
                    let device_token_hash = crypto_local::hash_device_token(&device_token);
                    admin_db::bloquear(async {
                        let pool = admin_db::conectar().await?;
                        admin_db::promote_to_admin(&pool, email).await?;
                        admin_db::marcar_dispositivo_conocido(&pool, perfil.user_id, &device_token_hash).await?;
                        anyhow::Ok(())
                    })?;
                    println!(
                        "Promovido a admin — 'ellkan-cli login --email {email}' ya funciona ahora mismo, sin esperar ningún email (este dispositivo quedó marcado como conocido)."
                    );
                } else {
                    println!(
                        "Nota: usuario creado con rol 'user'. Para promoverlo a admin después, corré 'ellkan-cli admin promote-to-admin --user {email}'."
                    );
                }
            }
            AdminAccion::Healthcheck => println!("{}", cliente.healthz()?),
            AdminAccion::Datacheck => admin_db::bloquear(async {
                let pool = admin_db::conectar().await?;
                let huerfanas = admin_db::datacheck(&pool).await?;
                if huerfanas.is_empty() {
                    println!("datacheck: sin filas huérfanas.");
                } else {
                    println!("datacheck: {} fila(s) huérfana(s) encontradas:", huerfanas.len());
                    for h in &huerfanas {
                        println!("  [{}] {} — {}", h.tabla, h.id, h.detalle);
                    }
                }
                anyhow::Ok(())
            })?,
            AdminAccion::Cleanup { fix } => admin_db::bloquear(async {
                let pool = admin_db::conectar().await?;
                let huerfanas = admin_db::cleanup(&pool, *fix).await?;
                if huerfanas.is_empty() {
                    println!("cleanup: nada que limpiar.");
                } else if *fix {
                    println!("cleanup --fix: {} fila(s) corregidas.", huerfanas.len());
                } else {
                    println!("cleanup (dry-run): {} fila(s) se corregirían con --fix:", huerfanas.len());
                    for h in &huerfanas {
                        println!("  [{}] {} — {}", h.tabla, h.id, h.detalle);
                    }
                }
                anyhow::Ok(())
            })?,
            AdminAccion::PromoteToAdmin { email } => admin_db::bloquear(async {
                let pool = admin_db::conectar().await?;
                let user_id = admin_db::promote_to_admin(&pool, email).await?;
                println!("'{email}' ({user_id}) promovido a admin.");
                anyhow::Ok(())
            })?,
            AdminAccion::RecoverSetup { email, create } => admin_db::bloquear(async {
                let pool = admin_db::conectar().await?;
                match admin_db::recover_setup(&pool, email, *create).await? {
                    admin_db::EstadoRecoverySetup::NoExiste => {
                        println!("'{email}' no tiene ninguna cuenta en Ellkan.");
                    }
                    admin_db::EstadoRecoverySetup::YaRegistrado { user_id, active } => {
                        println!(
                            "'{email}' ({user_id}) ya está completamente registrado (active={active}) — no hay ningún setup pendiente que recuperar."
                        );
                    }
                }
                anyhow::Ok(())
            })?,
            AdminAccion::SendTestEmail { to } => admin_db::bloquear(async {
                let pool = admin_db::conectar().await?;
                if admin_db::send_test_email(&pool, to).await? {
                    println!("OK: el email de prueba a '{to}' fue encolado y procesado por el poller.");
                } else {
                    println!(
                        "ADVERTENCIA: el email a '{to}' se encoló pero el poller no lo marcó 'enviado' a tiempo — revisá que el backend esté corriendo."
                    );
                }
                anyhow::Ok(())
            })?,
            AdminAccion::Backup { accion } => match accion {
                BackupAccion::Create { output, recipient } => {
                    let recipient = recipient
                        .clone()
                        .or_else(|| std::env::var("ELLKAN_BACKUP_RECIPIENT").ok())
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "no hay clave pública de backup configurada — pasá --recipient o seteá ELLKAN_BACKUP_RECIPIENT (F-28: sin esto, el comando rehúsa correr, no hay modo 'sin cifrar')"
                            )
                        })?;
                    let database_url = admin_db::database_url()?;
                    admin_db::backup_create(&database_url, output, &recipient)?;
                    println!("Backup cifrado escrito en '{}'.", output.display());
                }
                BackupAccion::Restore { input, identity } => {
                    let identity = identity.clone().ok_or_else(|| {
                        anyhow::anyhow!(
                            "--identity es obligatorio para restore (la clave privada de operaciones, nunca almacenada en la instancia)"
                        )
                    })?;
                    let database_url = admin_db::database_url()?;
                    admin_db::backup_restore(&database_url, input, &identity)?;
                    println!("Restore completado desde '{}'.", input.display());
                }
            },
        },
        Comando::Group { accion } => match accion {
            GroupAccion::Create { name, parent_group_id } => grupo_crear(&cliente, name, *parent_group_id)?,
            GroupAccion::List => grupo_listar(&cliente)?,
            GroupAccion::Get { group_id } => grupo_obtener(&cliente, *group_id)?,
            GroupAccion::AddMember { group_id, user_email, is_admin } => grupo_agregar_miembro(&cliente, *group_id, user_email, *is_admin)?,
            GroupAccion::RemoveMember { group_id, user_email } => grupo_quitar_miembro(&cliente, *group_id, user_email)?,
        },
    }

    Ok(())
}

/// F-55: `run` — variables sólo para el hijo; el código de salida es el suyo.
fn correr_con_app(env: &[(String, String, String)], comando: &[String]) -> anyhow::Result<()> {
    let mut valores: Vec<(String, zeroize::Zeroizing<String>)> = Vec::new();
    let mut cache: std::collections::HashMap<String, app_local::Campos> = std::collections::HashMap::new();
    for (var, recurso, campo) in env {
        if !cache.contains_key(recurso) {
            cache.insert(recurso.clone(), app_local::campos(recurso)?);
        }
        let valor = cache[recurso].campo(campo)?;
        valores.push((var.clone(), zeroize::Zeroizing::new(valor.to_string())));
    }
    drop(cache);
    let mut hijo = std::process::Command::new(&comando[0]);
    hijo.args(&comando[1..]);
    for (var, valor) in &valores {
        hijo.env(var, valor.as_str());
    }
    let estado = hijo.status().map_err(|e| anyhow::anyhow!("no se pudo ejecutar {}: {e}", comando[0]))?;
    drop(valores);
    std::process::exit(estado.code().unwrap_or(1));
}

/// F-55: `env` — para cargar en la shell (las variables sí quedan en ella).
fn imprimir_env(recurso: &str, prefijo: &str, shell: Option<&str>) -> anyhow::Result<()> {
    if !prefijo.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || prefijo.is_empty() {
        anyhow::bail!("prefijo inválido: {prefijo}");
    }
    let powershell = match shell {
        Some("powershell") | Some("pwsh") => true,
        Some("posix") | Some("bash") | Some("zsh") => false,
        Some(otra) => anyhow::bail!("shell desconocida: {otra} (posix o powershell)"),
        None => cfg!(windows),
    };
    let c = app_local::campos(recurso)?;
    for (sufijo, valor) in [("USER", c.usuario.as_str()), ("PASSWORD", c.password.as_str()), ("URL", c.uri.as_str())] {
        let v = app_local::citar(valor, powershell);
        if powershell {
            println!("$env:{prefijo}_{sufijo} = {v}");
        } else {
            println!("export {prefijo}_{sufijo}={v}");
        }
    }
    Ok(())
}

/// F-55: protocolo de credential helper de git (`git help credential`).
fn credencial_git(accion: &str) -> anyhow::Result<()> {
    use std::io::BufRead;
    let mut host = String::new();
    let mut protocolo = String::new();
    for linea in std::io::stdin().lock().lines() {
        let linea = linea?;
        if linea.is_empty() {
            break;
        }
        if let Some((k, v)) = linea.split_once('=') {
            match k {
                "host" => host = v.to_string(),
                "protocol" => protocolo = v.to_string(),
                _ => {}
            }
        }
    }
    if accion != "get" || host.is_empty() || (protocolo != "https" && !protocolo.is_empty()) {
        return Ok(());
    }
    // Si no hay credencial (o la app está cerrada/bloqueada), git sigue con el
    // siguiente helper o la pide: no se imprime nada.
    if let Ok(r) = app_local::pedir("credencial_git", json!({ "host": host })) {
        let usuario = r.get("username").and_then(|v| v.as_str()).unwrap_or("");
        let password = zeroize::Zeroizing::new(r.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string());
        if !password.is_empty() {
            println!("username={usuario}");
            println!("password={}", password.as_str());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sin red: las dos ramas de clave de metadata salen de lo ya descargado.
    #[test]
    fn metadata_con_clave_de_equipo_o_con_dek_propia() {
        let privada = x25519_dalek::StaticSecret::from([7u8; 32]);
        let publica = x25519_dalek::PublicKey::from(&privada).to_bytes();
        let cliente = Cliente::nuevo("http://127.0.0.1:1".into(), None, None).unwrap();
        let sesion = config::Sesion { session_id: Uuid::now_v7() };
        let (id, creador, id_equipo) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let aad = crypto_local::aad_de_recurso(id, creador);
        let valor = json!({ "name": "banco" });

        for tipo in ["shared_key", "user_key"] {
            let clave = crypto_local::generar_dek();
            let sobre = crypto_local::cifrar_json(&clave, &valor, &aad).unwrap();
            let recurso = api::RecursoResponse {
                id,
                metadata_ciphertext_b64: B64.encode(&sobre.ciphertext),
                metadata_nonce_b64: B64.encode(sobre.nonce),
                created_by: Some(creador),
                metadata_key_type: tipo.to_string(),
                metadata_key_id: (tipo == "shared_key").then_some(id_equipo),
                own_sealed_dek_b64: (tipo == "user_key").then(|| B64.encode(crypto_local::sellar_dek_para(&publica, &clave))),
            };
            let equipo = ClavesEquipo::from([(id_equipo, clave)]);
            assert_eq!(descifrar_metadata(&cliente, &sesion, &privada, &equipo, &recurso).unwrap(), valor);
        }
    }
}
