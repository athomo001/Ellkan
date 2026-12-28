// Autor: Athan Espinoza

//! F-28/F-41: comandos de mantenimiento con acceso **directo** a Postgres —
//! rompe a propósito el patrón "CLI = 100% cliente HTTP" del resto del
//! binario. Mismo nivel de confianza que el backup del sistema (spec
//! `03-api-contrato.md`): "quien puede ejecutar esto ya tiene control
//! total de la infraestructura, exponerlo por HTTP sólo agregaría
//! superficie de ataque sin ganar nada".

use std::path::Path;
use std::process::{Command, Stdio};

use sqlx::PgPool;
use uuid::Uuid;

pub fn database_url() -> anyhow::Result<String> {
    std::env::var("DATABASE_URL").map_err(|_| {
        anyhow::anyhow!(
            "falta DATABASE_URL — estos comandos necesitan acceso directo a Postgres, mismo nivel de confianza que un backup del sistema"
        )
    })
}

pub async fn conectar() -> anyhow::Result<PgPool> {
    Ok(PgPool::connect(&database_url()?).await?)
}

/// El resto de la CLI es síncrona (`reqwest::blocking`) — los comandos de
/// este módulo son la única excepción, cada uno abre su propio runtime de
/// un solo hilo en vez de convertir todo `main()` a async.
pub fn bloquear<F: std::future::Future>(fut: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime tokio")
        .block_on(fut)
}

async fn auditar(
    pool: &PgPool,
    event_type: &str,
    subject_type: Option<&str>,
    subject_id: Option<Uuid>,
    metadata: serde_json::Value,
) -> anyhow::Result<()> {
    // `actor_user_id` va `null` literal (no bind) — F-41: "actor system-cli",
    // no atribuible a un `user_id` real (no hay sesión HTTP corriendo esto).
    sqlx::query!(
        r#"insert into audit_log_entries (actor_user_id, event_type, subject_type, subject_id, metadata)
           values (null, $1, $2, $3, $4)"#,
        event_type,
        subject_type,
        subject_id,
        metadata,
    )
    .execute(pool)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------
// datacheck / cleanup
// ---------------------------------------------------------------------

pub struct FilaHuerfana {
    pub tabla: &'static str,
    pub id: Uuid,
    pub detalle: String,
}

/// F-41: `permissions.grantee_id` es la única columna verdaderamente
/// polimórfica sin FK real de todo el schema (documentado explícitamente
/// en `backend/migrations/0019_purge_usuario.sql`: "no tiene FK real —
/// columna polimórfica user/group"). El resto de las tablas ya tiene
/// integridad referencial forzada por Postgres (`references ... on delete
/// cascade/set null`), así que ahí no hay nada real que `datacheck` pueda
/// encontrar que la propia base no rechace de entrada — un `datacheck` que
/// "revisara" esas otras tablas sería teatro, no una verificación real.
pub async fn datacheck(pool: &PgPool) -> anyhow::Result<Vec<FilaHuerfana>> {
    let filas = sqlx::query!(
        r#"
        select p.id, p.grantee_type, p.grantee_id
        from permissions p
        where (p.grantee_type = 'user' and not exists (select 1 from users u where u.id = p.grantee_id))
           or (p.grantee_type = 'group' and not exists (select 1 from groups g where g.id = p.grantee_id))
        "#,
    )
    .fetch_all(pool)
    .await?;

    Ok(filas
        .into_iter()
        .map(|fila| FilaHuerfana {
            tabla: "permissions",
            id: fila.id,
            detalle: format!(
                "grantee_type={} grantee_id={} no existe en la tabla correspondiente",
                fila.grantee_type, fila.grantee_id
            ),
        })
        .collect())
}

async fn hay_algun_admin_activo(pool: &PgPool) -> anyhow::Result<bool> {
    let fila = sqlx::query!(
        r#"
        select exists(
            select 1 from users u
            join role_permissions rp on rp.role_id = u.role_id
            where rp.permission = '*' and u.active and u.deleted_at is null
        ) as "existe!"
        "#,
    )
    .fetch_one(pool)
    .await?;
    Ok(fila.existe)
}

/// Dry-run por default (sólo reporta lo que `datacheck` detectaría);
/// `fix=true` borra de verdad las filas huérfanas encontradas. Guard F-41
/// ("mismo verificado en Passbolt, `CleanupCommand::assertDatabaseState()`"):
/// con `fix=true` rehúsa correr si no queda ningún admin activo — el
/// dry-run no muta nada, así que no necesita el guard.
pub async fn cleanup(pool: &PgPool, fix: bool) -> anyhow::Result<Vec<FilaHuerfana>> {
    let huerfanas = datacheck(pool).await?;

    if fix {
        if !hay_algun_admin_activo(pool).await? {
            anyhow::bail!("cleanup --fix rehúsa correr: no queda ningún admin activo en la instancia");
        }
        if !huerfanas.is_empty() {
            let ids: Vec<Uuid> = huerfanas.iter().map(|h| h.id).collect();
            sqlx::query!("delete from permissions where id = any($1)", &ids).execute(pool).await?;
            auditar(
                pool,
                "cli.cleanup_ran",
                None,
                None,
                serde_json::json!({ "fixed": true, "orphans_removed": ids.len() }),
            )
            .await?;
        }
    }

    Ok(huerfanas)
}

// ---------------------------------------------------------------------
// promote-to-admin
// ---------------------------------------------------------------------

/// El break-glass real (F-41): promueve a un usuario a admin directo por
/// SQL, sin pasar por la API/UI — para "nos quedamos sin ningún admin
/// activo". Exige acceso directo al servidor, mismo nivel de confianza que
/// el backup (F-28): quien puede correr esto ya controla la instancia.
pub async fn promote_to_admin(pool: &PgPool, email: &str) -> anyhow::Result<Uuid> {
    let rol = sqlx::query!("select id from roles where name = 'admin'")
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no existe el rol 'admin' — instancia sin seed de roles (¿corrieron las migraciones?)"))?;

    let actualizado = sqlx::query!("update users set role_id = $1 where email = $2 and deleted_at is null returning id", rol.id, email,)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no existe un usuario activo (no eliminado) con email '{email}'"))?;

    auditar(pool, "cli.user_promoted", Some("user"), Some(actualizado.id), serde_json::json!({ "email": email })).await?;
    Ok(actualizado.id)
}

/// F-21: usada sólo por `admin create-user --role admin` — marca el
/// dispositivo de ESTE bootstrap (el perfil que `registrar()` acaba de
/// guardar en `~/.ellkan/`) como conocido, para que el primer `login` de
/// la cuenta recién creada no dependa de F-02 (código de verificación por
/// email) — exactamente lo que pide 01-requisitos-funcionales.md F-21:
/// bootstrap "sin depender de... que el email ya esté funcionando".
pub async fn marcar_dispositivo_conocido(pool: &PgPool, user_id: Uuid, device_token_hash: &[u8]) -> anyhow::Result<()> {
    sqlx::query!(
        "insert into known_devices (user_id, device_token_hash) values ($1, $2)
         on conflict (user_id, device_token_hash) do nothing",
        user_id,
        device_token_hash,
    )
    .execute(pool)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------
// recover-setup
// ---------------------------------------------------------------------

pub enum EstadoRecoverySetup {
    NoExiste,
    YaRegistrado { user_id: Uuid, active: bool },
}

/// F-41 mapea directo al `recover_user` de Passbolt, que sí tiene sentido
/// ahí porque su registro es "el admin invita, la persona después completa
/// el setup con su propia passphrase" (un estado intermedio real). El
/// registro de Ellkan es atómico y 100% client-side (F-01): el cliente
/// genera su keypair y sube todo el material cifrado en un solo request —
/// no existe ningún estado "invitado, pendiente de configurar" en el
/// schema hoy (eso llegaría con F-24 self-registration, que no está
/// implementado todavía). Documentado acá en vez de fingir un mecanismo
/// que no existe: sin `--create` el comando sólo reporta si la cuenta ya
/// está completamente configurada (siempre lo está, si existe); con
/// `--create` sobre un email que no existe, falla explicando por qué no
/// puede "crear" nada sin la cooperación de esa persona.
pub async fn recover_setup(pool: &PgPool, email: &str, crear: bool) -> anyhow::Result<EstadoRecoverySetup> {
    let fila = sqlx::query!("select id, active from users where email = $1", email).fetch_optional(pool).await?;

    match fila {
        Some(f) => {
            if crear {
                auditar(
                    pool,
                    "cli.recovery_setup_issued",
                    Some("user"),
                    Some(f.id),
                    serde_json::json!({ "email": email, "outcome": "already_registered_no_pending_state" }),
                )
                .await?;
            }
            Ok(EstadoRecoverySetup::YaRegistrado { user_id: f.id, active: f.active })
        }
        None => {
            if crear {
                anyhow::bail!(
                    "no existe ningún usuario con email '{email}', y --create no puede generar la cuenta: el registro de Ellkan es atómico y 100% client-side (F-01) — no hay un estado 'invitado, pendiente de configurar' que este comando pueda completar sin la cooperación de esa persona. Alternativa real: 'ellkan-cli admin create-user' (bootstrap) y que la persona corra 'ellkan-cli register' con su propia passphrase."
                );
            }
            Ok(EstadoRecoverySetup::NoExiste)
        }
    }
}

// ---------------------------------------------------------------------
// send-test-email
// ---------------------------------------------------------------------

/// Verifica el pipeline interno (cola `outbound_emails` → poller) encolando
/// un email real, igual que `POST /admin/smtp-config/test` (Parte C). Si
/// `smtp_config` está configurada el poller manda de verdad vía SMTP
/// (`backend/src/notificaciones.rs`); si no, cae al stub de dev que sólo
/// marca `enviado` sin mandar nada — este comando no distingue los dos
/// casos, sólo espera a que la fila deje de estar `pendiente`.
pub async fn send_test_email(pool: &PgPool, destinatario: &str) -> anyhow::Result<bool> {
    sqlx::query!(
        r#"insert into outbound_emails (recipient, subject, body) values ($1, $2, $3)"#,
        destinatario,
        "Ellkan — email de prueba (ellkan-cli admin send-test-email)",
        "Generado por 'ellkan-cli admin send-test-email' para verificar la cola de notificaciones y el poller de envío.",
    )
    .execute(pool)
    .await?;

    for _ in 0..20 {
        let fila = sqlx::query!(
            r#"select status from outbound_emails where recipient = $1 order by created_at desc limit 1"#,
            destinatario,
        )
        .fetch_one(pool)
        .await?;
        if fila.status == "enviado" {
            return Ok(true);
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    Ok(false)
}

// ---------------------------------------------------------------------
// backup create / restore (F-28) — síncrono, no toca sqlx/tokio: shell-out
// a pg_dump/psql + streaming a través de `age`.
// ---------------------------------------------------------------------

/// Cifra el artefacto completo en streaming, nunca escribe un dump en claro
/// a disco ni siquiera transitoriamente — `pg_dump` escribe a un pipe,
/// leído directo hacia el `StreamWriter` de `age`, que escribe ciphertext
/// directo al archivo de salida. **Obligatorio, sin modo "sin cifrar"**:
/// `recipient_str` no tiene default en ningún nivel de este código, y un
/// `--recipient` vacío/ausente falla en el parseo de `clap`, antes de
/// llegar acá.
pub fn backup_create(database_url: &str, output_path: &Path, recipient_str: &str) -> anyhow::Result<()> {
    // Se escribe a un temporal y sólo un backup completo reemplaza al destino:
    // una corrida fallida (ej. cron con la base caída) no destruye el anterior
    // ni deja un `.age` a medias que parezca válido.
    let mut nombre = output_path.as_os_str().to_owned();
    nombre.push(format!(".{}.parcial", Uuid::now_v7()));
    let temporal = std::path::PathBuf::from(nombre);
    let resultado = backup_create_interno(database_url, &temporal, recipient_str).and_then(|()| {
        std::fs::rename(&temporal, output_path)
            .map_err(|e| anyhow::anyhow!("no se pudo dejar el backup en '{}': {e}", output_path.display()))
    });
    if resultado.is_err() {
        let _ = std::fs::remove_file(&temporal);
    }
    resultado
}

/// QA-36: separa la contraseña de `DATABASE_URL` (del userinfo o del
/// parámetro `password` de la query) para pasársela a `pg_dump`/`psql` por
/// `PGPASSWORD` en el entorno del hijo, en vez de como argumento: los
/// argumentos los ve cualquier usuario del host (`ps`, `/proc/*/cmdline`).
fn separar_password(database_url: &str) -> anyhow::Result<(String, Option<String>)> {
    let mut url = reqwest::Url::parse(database_url).map_err(|_| anyhow::anyhow!("DATABASE_URL no es una URL válida"))?;
    let mut password = match url.password() {
        Some(p) => Some(decodificar_porcentaje(p)?),
        None => None,
    };
    url.set_password(None)
        .map_err(|_| anyhow::anyhow!("DATABASE_URL no admite quitarle la contraseña"))?;

    let pares: Vec<(String, String)> = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    if pares.iter().any(|(k, _)| k == "password") {
        let resto: Vec<&(String, String)> = pares.iter().filter(|(k, _)| k != "password").collect();
        if let Some((_, v)) = pares.iter().find(|(k, _)| k == "password") {
            password.get_or_insert_with(|| v.clone());
        }
        if resto.is_empty() {
            url.set_query(None);
        } else {
            url.query_pairs_mut().clear().extend_pairs(resto.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
    }
    Ok((url.to_string(), password))
}

/// Decodifica `%XX` (el userinfo de una URL llega codificado).
fn decodificar_porcentaje(valor: &str) -> anyhow::Result<String> {
    let bytes = valor.as_bytes();
    let mut salida = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let byte = bytes
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| anyhow::anyhow!("DATABASE_URL tiene una secuencia %XX inválida en la contraseña"))?;
            salida.push(byte);
            i += 3;
        } else {
            salida.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(salida).map_err(|_| anyhow::anyhow!("la contraseña de DATABASE_URL no es UTF-8 válido"))
}

/// `Command` de `pg_dump`/`psql` con la URL sin contraseña como argumento y
/// la contraseña (si la hay) sólo en el entorno del proceso hijo.
fn comando_postgres(programa: &str, database_url: &str) -> anyhow::Result<Command> {
    let (url_sin_password, password) = separar_password(database_url)?;
    let mut comando = Command::new(programa);
    // Como opción y no posicional: el orden con el resto de los argumentos no importa.
    comando.arg("--dbname").arg(url_sin_password);
    if let Some(p) = password {
        comando.env("PGPASSWORD", p);
    }
    Ok(comando)
}

fn backup_create_interno(database_url: &str, output_path: &Path, recipient_str: &str) -> anyhow::Result<()> {
    let recipient: age::x25519::Recipient =
        recipient_str.parse().map_err(|e| anyhow::anyhow!("clave pública de backup (age) inválida: {e}"))?;
    let encryptor = age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
        .map_err(|e| anyhow::anyhow!("no se pudo preparar el cifrado: {e}"))?;

    let salida = std::fs::File::create(output_path).map_err(|e| anyhow::anyhow!("no se pudo crear '{}': {e}", output_path.display()))?;
    let mut writer = encryptor.wrap_output(salida)?;

    let mut hijo = comando_postgres("pg_dump", database_url)?
        // Sin `OWNER TO`: restaurar con otro usuario de Postgres no debe fallar.
        .arg("--no-owner")
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| anyhow::anyhow!("no se pudo ejecutar pg_dump (¿está en PATH? paquete postgresql-client): {e}"))?;
    let mut stdout_hijo = hijo.stdout.take().expect("stdout redirigido a un pipe");
    std::io::copy(&mut stdout_hijo, &mut writer)?;
    writer.finish()?.sync_all()?;

    let estado = hijo.wait()?;
    if !estado.success() {
        anyhow::bail!("pg_dump terminó con error (código {:?})", estado.code());
    }
    Ok(())
}

/// Primera sentencia del restore: sólo se restaura sobre una base sin tablas.
/// Mezclar un dump con un esquema existente deja datos a medias.
const EXIGIR_BASE_VACIA: &str = "do $$ begin
  if exists (select 1 from pg_tables where schemaname not in ('pg_catalog', 'information_schema')) then
    raise exception 'la base destino no está vacía: restaurá sobre una base recién creada, antes de arrancar el servidor';
  end if;
end $$;
";

/// Descifra en streaming (nunca un archivo intermedio en claro) y lo
/// canaliza directo al stdin de `psql` — la clave privada de operaciones
/// vive fuera de la instancia, se aporta explícitamente en el momento del
/// restore (F-28: "Ellkan nunca la posee ni la almacena").
pub fn backup_restore(database_url: &str, input_path: &Path, identity_str: &str) -> anyhow::Result<()> {
    let identity: age::x25519::Identity =
        identity_str.parse().map_err(|e| anyhow::anyhow!("clave privada de backup (age) inválida: {e}"))?;

    let entrada = std::io::BufReader::new(
        std::fs::File::open(input_path).map_err(|e| anyhow::anyhow!("no se pudo abrir '{}': {e}", input_path.display()))?,
    );
    let decryptor = age::Decryptor::new_buffered(entrada).map_err(|e| anyhow::anyhow!("no se pudo leer el artefacto cifrado: {e}"))?;
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|_| anyhow::anyhow!("no se pudo descifrar — clave privada incorrecta o archivo corrupto"))?;

    // Todo o nada: cualquier error de SQL corta y deshace la transacción entera.
    let mut hijo = comando_postgres("psql", database_url)?
        .args(["--no-psqlrc", "--quiet", "--set", "ON_ERROR_STOP=1", "--single-transaction", "--file", "-"])
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|e| anyhow::anyhow!("no se pudo ejecutar psql (¿está en PATH? paquete postgresql-client): {e}"))?;
    let mut stdin_hijo = hijo.stdin.take().expect("stdin redirigido a un pipe");
    let copiado =
        std::io::Write::write_all(&mut stdin_hijo, EXIGIR_BASE_VACIA.as_bytes()).and_then(|()| std::io::copy(&mut reader, &mut stdin_hijo));
    if copiado.is_err() {
        // Antes de cerrar el pipe: un EOF haría que `psql` confirme lo que
        // alcanzó a recibir de un artefacto truncado o corrupto.
        let _ = hijo.kill();
    }
    // Cerrar el pipe es la señal de que el input terminó.
    drop(stdin_hijo);

    let estado = hijo.wait()?;
    // `BrokenPipe` = `psql` ya había salido; vale su código de salida.
    if let Err(e) = copiado
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        anyhow::bail!("el artefacto está incompleto o corrupto, no se restauró nada: {e}");
    }
    if !estado.success() {
        anyhow::bail!("psql (restore) terminó con error (código {:?}); no se restauró nada", estado.code());
    }
    Ok(())
}

#[cfg(test)]
mod tests_password {
    use super::separar_password;

    #[test]
    fn la_password_sale_de_la_url_y_queda_decodificada() {
        let (url, password) = separar_password("postgres://ellkan:p%40ss%3Aw0rd@db:5432/ellkan?sslmode=require").unwrap();
        assert_eq!(password.as_deref(), Some("p@ss:w0rd"));
        assert!(!url.contains("p%40ss"), "la URL que va al argv no lleva la contraseña: {url}");
        assert_eq!(url, "postgres://ellkan@db:5432/ellkan?sslmode=require");
    }

    #[test]
    fn la_password_en_la_query_tambien_se_separa() {
        let (url, password) = separar_password("postgres://ellkan@db/ellkan?password=secreta&sslmode=disable").unwrap();
        assert_eq!(password.as_deref(), Some("secreta"));
        assert_eq!(url, "postgres://ellkan@db/ellkan?sslmode=disable");
    }

    #[test]
    fn sin_password_no_cambia_nada() {
        let (url, password) = separar_password("postgres://ellkan@db/ellkan").unwrap();
        assert_eq!(password, None);
        assert_eq!(url, "postgres://ellkan@db/ellkan");
    }

    #[test]
    fn secuencia_porcentual_invalida_se_rechaza() {
        assert!(separar_password("postgres://ellkan:abc%2@db/ellkan").is_err());
    }
}

#[cfg(test)]
mod tests {
    //! `pg_dump`/`psql` no están instalados en toda máquina de desarrollo
    //! (no lo están en la que escribió esto) — estos tests aíslan
    //! exactamente la parte que `backup_create`/`backup_restore` sí
    //! controlan por completo, la cadena de cifrado `age` en streaming,
    //! alimentándola con datos de prueba en vez de shellear a un binario
    //! externo. El plumbing de `Command`/pipes en sí (E/S estándar, sin
    //! lógica propia) no se simula acá: se verificó a mano con un ciclo
    //! completo `backup create` → `restore` contra `pg_dump`/`psql` reales.

    #[test]
    fn streaming_encrypt_decrypt_recupera_el_contenido_exacto() {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();

        let contenido_de_prueba = b"contenido de prueba con acentos/\xc3\xb1: simula un dump de Postgres";

        let encryptor = age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient)).unwrap();
        let mut ciphertext = Vec::new();
        let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
        std::io::Write::write_all(&mut writer, contenido_de_prueba).unwrap();
        writer.finish().unwrap();

        assert_ne!(ciphertext, contenido_de_prueba, "el artefacto debe ser ciphertext, no el contenido en claro");

        let decryptor = age::Decryptor::new_buffered(ciphertext.as_slice()).unwrap();
        let mut reader = decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity)).unwrap();
        let mut recuperado = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut recuperado).unwrap();

        assert_eq!(recuperado, contenido_de_prueba);
    }

    #[test]
    fn un_backup_fallido_conserva_el_anterior() {
        let ruta = std::env::temp_dir().join(format!("ellkan-backup-{}.age", uuid::Uuid::now_v7()));
        std::fs::write(&ruta, b"backup anterior").unwrap();
        assert!(super::backup_create("postgres://x@127.0.0.1:1/x", &ruta, "clave-invalida").is_err());
        assert_eq!(std::fs::read(&ruta).unwrap(), b"backup anterior");
        std::fs::remove_file(&ruta).ok();
    }

    #[test]
    fn identity_incorrecta_no_puede_descifrar() {
        let identity_real = age::x25519::Identity::generate();
        let recipient = identity_real.to_public();
        let identity_ajena = age::x25519::Identity::generate();

        let encryptor = age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient)).unwrap();
        let mut ciphertext = Vec::new();
        let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
        std::io::Write::write_all(&mut writer, b"secreto de operaciones").unwrap();
        writer.finish().unwrap();

        let decryptor = age::Decryptor::new_buffered(ciphertext.as_slice()).unwrap();
        let resultado = decryptor.decrypt(std::iter::once(&identity_ajena as &dyn age::Identity));
        assert!(resultado.is_err(), "una identity que no es la del recipient nunca debe poder descifrar");
    }

    #[test]
    fn recipient_y_identity_hacen_roundtrip_por_su_representacion_en_texto() {
        // `backup create`/`restore` reciben la clave como string (`age1...`
        // / `AGE-SECRET-KEY-1...`), nunca como el tipo nativo — confirma
        // que el parseo desde texto (lo que realmente usan las funciones
        // públicas de este módulo) funciona igual que el tipo nativo.
        use secrecy::ExposeSecret;

        let identity = age::x25519::Identity::generate();
        let recipient_str = identity.to_public().to_string();
        let identity_str = identity.to_string().expose_secret().to_string();

        let recipient: age::x25519::Recipient = recipient_str.parse().unwrap();
        let identity_parseada: age::x25519::Identity = identity_str.parse().unwrap();

        let encryptor = age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient)).unwrap();
        let mut ciphertext = Vec::new();
        let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
        std::io::Write::write_all(&mut writer, b"probando el camino de string, no el tipo nativo").unwrap();
        writer.finish().unwrap();

        let decryptor = age::Decryptor::new_buffered(ciphertext.as_slice()).unwrap();
        let mut reader = decryptor.decrypt(std::iter::once(&identity_parseada as &dyn age::Identity)).unwrap();
        let mut recuperado = Vec::new();
        std::io::Read::read_to_end(&mut reader, &mut recuperado).unwrap();

        assert_eq!(recuperado, b"probando el camino de string, no el tipo nativo");
    }
}
