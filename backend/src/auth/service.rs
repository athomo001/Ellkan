// Autor: Athan Espinoza

//! Service de auth — nunca importa nada de `axum`. Recibe argumentos ya
//! extraídos, devuelve `Result<T, DomainError>`.

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit::models::{AuditEventType, EventoAuditoria};
use crate::error::DomainError;
use crate::eventos::{DomainEvent, EmisorDeEventos};
use crate::mfa::models::DecisionMfa;
use crate::mfa::repository::{MfaChallengeRepository, MfaPolicyRepository, TotpCredentialRepository};
use crate::self_registration::repository::SelfRegistrationPolicyRepository;
use crate::smtp_config::repository::SmtpConfigRepository;
use ellkan_crypto::aleatoriedad::bytes_aleatorios;
use ellkan_crypto::comparacion::secreto_coincide;

use super::models::{DeviceChallengeRow, NuevoUsuario, PropositoSesion, ResultadoRegistro, ResultadoVerify, User};
use super::repository::{
    AuthChallengeRepository, DeviceChallengeRepository, EmailVerificationRepository, KnownDeviceRepository, SessionRepository,
    UserRepository,
};

const TTL_CHALLENGE_SEGUNDOS: i64 = 120;
const TTL_DEVICE_CHALLENGE_SEGUNDOS: i64 = 600;
/// F-24: a diferencia de los TTL de arriba, éste vive en el email del
/// usuario, no en una sesión activa — 24h le da margen razonable a alguien
/// que no revisa el correo de inmediato.
const TTL_EMAIL_VERIFICATION_SEGUNDOS: i64 = 24 * 3600;

/// QA-17: por cuenta, en 24 h: códigos de verificación emitidos (el del
/// registro + 5 reenvíos) e intentos fallidos sumados entre todos ellos.
const MAX_CODIGOS_VERIFICACION_24H: i64 = 6;
const MAX_INTENTOS_VERIFICACION_24H: i64 = 20;
/// Lo mismo para el código de dispositivo.
const MAX_FALLOS_DISPOSITIVO_24H: i64 = 20;

fn hash_de_codigo(codigo: &str) -> Vec<u8> {
    Sha256::digest(codigo.as_bytes()).to_vec()
}

/// QA-03/QA-15: prelogin de un email sin cuenta, igual al de una cuenta
/// real ya migrada: sal de 16 bytes por HKDF-SHA256 sobre la clave del
/// servidor (con el email normalizado en el `info`, estable entre llamadas e
/// indistinguible de bytes aleatorios para quien no tiene la clave), los
/// parámetros actuales y `auth_key` obligatoria.
fn prelogin_falso(secrets_key: &ellkan_crypto::secretos::ClaveSecreta32, email: &str) -> crate::auth::models::Prelogin {
    use secrecy::ExposeSecret;
    let email = email.trim().to_lowercase();
    let mut info = b"ellkan:v1:prelogin-falso:".to_vec();
    info.extend_from_slice(email.as_bytes());
    let bloque = ellkan_crypto::derivacion::derivar_clave_desde_secreto(secrets_key.expose_secret(), &info);
    crate::auth::models::Prelogin {
        email,
        kdf_salt: bloque.expose_secret()[..16].to_vec(),
        kdf_params: ellkan_crypto::derivacion::ParametrosKdf::ACTUAL,
        auth_key_required: true,
    }
}

/// Código de un solo uso de 6 dígitos — CSPRNG y sin sesgo (QA-41).
fn generar_codigo_device() -> String {
    ellkan_crypto::aleatoriedad::codigo_numerico(6)
}

pub struct AuthService<'a, U, C, S, KD, DC, MP, MT, MC, SC, SR, EV> {
    pub usuarios: &'a U,
    pub challenges: &'a C,
    pub sesiones: &'a S,
    pub dispositivos: &'a KD,
    pub desafios_dispositivo: &'a DC,
    /// F-14: sólo se consultan para decidir el estado del login una vez que
    /// F-02 (dispositivo conocido) ya se resolvió — la verificación del
    /// código en sí vive en `mfa::service::MfaService`, no acá.
    pub mfa_policy: &'a MP,
    pub mfa_totp: &'a MT,
    pub mfa_challenges: &'a MC,
    /// Parte A/B: si no está configurado, F-02 no puede pedir un código que
    /// nunca va a llegar — se relee en cada intento de login (nunca
    /// cacheado), así que un cambio del admin aplica de inmediato. F-24
    /// también lo relee para el mismo motivo: si SMTP se cae, el
    /// auto-registro se cierra en vez de emitir códigos que nunca llegan.
    pub smtp_config: &'a SC,
    /// F-24: allowlist de dominios — el toggle `enabled` también vive acá.
    pub self_registration: &'a SR,
    pub email_verification: &'a EV,
    pub eventos: EmisorDeEventos,
    /// spec/15 §3.1 (#52): verificación contra el directorio LDAP después de
    /// la firma y antes de emitir cualquier sesión. `None` en el escritorio
    /// (cuenta local, sin directorio).
    pub directorio: Option<&'a crate::directory_sync::verificacion::VerificadorDirectorio>,
}

impl<'a, U, C, S, KD, DC, MP, MT, MC, SC, SR, EV> AuthService<'a, U, C, S, KD, DC, MP, MT, MC, SC, SR, EV>
where
    U: UserRepository,
    C: AuthChallengeRepository,
    S: SessionRepository,
    KD: KnownDeviceRepository,
    DC: DeviceChallengeRepository,
    MP: MfaPolicyRepository,
    MT: TotpCredentialRepository,
    MC: MfaChallengeRepository,
    SC: SmtpConfigRepository,
    SR: SelfRegistrationPolicyRepository,
    EV: EmailVerificationRepository,
{
    /// F-24: el bootstrap (primer usuario de la instancia) nace verificado
    /// y no pasa por la política/SMTP — sin esto, una instancia recién
    /// levantada nunca podría crear su primer admin (no hay nadie todavía
    /// para configurar SMTP). Cualquier registro posterior sí las exige:
    /// política habilitada + dominio permitido + SMTP configurado (el
    /// código de verificación tiene que poder llegar), y queda
    /// `pending_verification` hasta confirmar el email.
    /// `setup_token_presentado`/`setup_token_esperado` (QA-11): si el
    /// operador configuró un token de instalación, el registro que nacería
    /// admin en una instancia vacía tiene que presentarlo (comparación en
    /// tiempo constante); cualquier otro registro lo ignora.
    pub async fn registrar(
        &self,
        nuevo: NuevoUsuario<'_>,
        setup_token_presentado: Option<&str>,
        setup_token_esperado: Option<&secrecy::SecretBox<String>>,
    ) -> Result<ResultadoRegistro, DomainError> {
        if nuevo.public_key_x25519.len() != 32 || nuevo.public_key_ed25519.len() != 32 {
            return Err(DomainError::ValidacionInvalida("las claves públicas deben ser de 32 bytes".to_string()));
        }

        let bootstrap = !self.usuarios.existe_alguno().await?;
        if bootstrap {
            match setup_token_esperado {
                Some(esperado) => {
                    use secrecy::ExposeSecret;
                    let presentado = setup_token_presentado.unwrap_or_default();
                    if !secreto_coincide(esperado.expose_secret().as_bytes(), presentado.as_bytes()) {
                        return Err(DomainError::PermissionDenied);
                    }
                }
                None => tracing::warn!(
                    "ELLKAN_SETUP_TOKEN no configurado: el primer registro de esta instancia nace admin sin token de instalación"
                ),
            }
        } else {
            let politica = self.self_registration.obtener().await?;
            if !politica.enabled {
                return Err(DomainError::ValidacionInvalida("auto-registro desactivado".into()));
            }
            crate::self_registration::service::verificar_dominio_permitido(&politica, nuevo.email)?;
            if !self.smtp_config.obtener().await?.esta_configurado() {
                return Err(DomainError::ValidacionInvalida("auto-registro no disponible: SMTP no configurado".into()));
            }
        }

        let email = nuevo.email.to_string();
        let user = self.usuarios.crear(nuevo, false).await.map_err(|e| match e {
            crate::error::RepoError::Conflict => DomainError::Conflict,
            otro => DomainError::Interno(otro),
        })?;

        if bootstrap {
            return Ok(ResultadoRegistro::Completo(user));
        }

        let codigo = generar_codigo_device();
        let expires_at = OffsetDateTime::now_utc() + time::Duration::seconds(TTL_EMAIL_VERIFICATION_SEGUNDOS);
        self.email_verification.crear(user.id, &hash_de_codigo(&codigo), expires_at).await?;
        let _ = self.eventos.send(DomainEvent::RegistroPendienteVerificacion { user_id: user.id, email, codigo });

        Ok(ResultadoRegistro::PendienteVerificacion { user_id: user.id })
    }

    /// `POST /admin/users` — hallazgo real de uso: sin SMTP configurado, un
    /// admin no podía crear ninguna cuenta nueva (la pantalla de "Crear
    /// usuario" corre la misma ceremonia que el registro público, que exige
    /// SMTP para poder mandar el código de verificación). Un admin
    /// autenticado ya vouches por el email de la misma forma que el
    /// bootstrap de la primera cuenta o el JIT provisioning de SSO — nace
    /// verificada, sin política de auto-registro ni SMTP de por medio, sin
    /// código ni email. La passphrase que se tipeó en la ceremonia la
    /// conoce el admin (zero-knowledge roto para esa cuenta puntual hasta
    /// que cambie) — el próximo login fuerza el cambio antes de operar
    /// (`must_change_passphrase`, ver `resolver_tras_f02`), no es sólo una
    /// recomendación de la UI.
    pub async fn crear_por_admin(&self, nuevo: NuevoUsuario<'_>) -> Result<crate::auth::models::User, DomainError> {
        if nuevo.public_key_x25519.len() != 32 || nuevo.public_key_ed25519.len() != 32 {
            return Err(DomainError::ValidacionInvalida("las claves públicas deben ser de 32 bytes".to_string()));
        }
        let user = self.usuarios.crear(nuevo, true).await.map_err(|e| match e {
            crate::error::RepoError::Conflict => DomainError::Conflict,
            otro => DomainError::Interno(otro),
        })?;
        self.usuarios.marcar_debe_cambiar_passphrase(user.id).await?;
        Ok(crate::auth::models::User { must_change_passphrase: true, ..user })
    }

    /// Anti user-enumeration: misma forma exista o no la cuenta, ya esté
    /// verificada o no — `buscar_no_verificado_por_email` sólo encuentra
    /// cuentas todavía pendientes, así que una ya verificada cae en el
    /// mismo `InvalidCredentials` genérico que una inexistente.
    pub async fn verificar_email(&self, email: &str, codigo: &str) -> Result<(), DomainError> {
        let user = self.usuarios.buscar_no_verificado_por_email(email).await?.ok_or(DomainError::InvalidCredentials)?;
        // QA-17: tope de intentos por cuenta (no sólo por desafío): sin él,
        // reenviar el código reiniciaba los intentos indefinidamente.
        let (_, fallidos) = self.email_verification.uso_ultimas_24h(user.id).await?;
        if fallidos >= MAX_INTENTOS_VERIFICACION_24H {
            return Err(DomainError::InvalidCredentials);
        }
        let desafio = self
            .email_verification
            .buscar_pendiente_por_usuario(user.id)
            .await?
            .ok_or(DomainError::InvalidCredentials)?;

        if !secreto_coincide(&desafio.code_hash, &hash_de_codigo(codigo)) {
            // Tope por desafío (migración 0052), mismo criterio que F-02.
            self.email_verification.registrar_intento_fallido(desafio.id).await?;
            return Err(DomainError::InvalidCredentials);
        }

        self.email_verification.consumir(desafio.id).await?;
        self.email_verification.marcar_verificado(user.id).await?;

        let _ = self.eventos.send(DomainEvent::Auditoria(
            EventoAuditoria::nuevo(AuditEventType::EmailVerified, Some(user.id)).con_sujeto("user", user.id),
        ));

        Ok(())
    }

    /// Sin esto, un email perdido o un código vencido dejarían la cuenta
    /// bloqueada para siempre sin ninguna salida — misma forma de respuesta
    /// exista o no la cuenta, ya esté verificada o no (anti-enumeration).
    pub async fn reenviar_verificacion(&self, email: &str) -> Result<(), DomainError> {
        let Some(user) = self.usuarios.buscar_no_verificado_por_email(email).await? else {
            return Ok(());
        };

        // QA-17: tope de códigos por cuenta; misma respuesta (anti-enumeration).
        let (emitidos, _) = self.email_verification.uso_ultimas_24h(user.id).await?;
        if emitidos >= MAX_CODIGOS_VERIFICACION_24H {
            tracing::warn!(user_id = %user.id, "tope de reenvíos de verificación de correo alcanzado");
            return Ok(());
        }

        self.email_verification.invalidar_pendientes_de_usuario(user.id).await?;

        let codigo = generar_codigo_device();
        let expires_at = OffsetDateTime::now_utc() + time::Duration::seconds(TTL_EMAIL_VERIFICATION_SEGUNDOS);
        self.email_verification.crear(user.id, &hash_de_codigo(&codigo), expires_at).await?;
        let _ = self
            .eventos
            .send(DomainEvent::RegistroPendienteVerificacion { user_id: user.id, email: email.to_string(), codigo });

        Ok(())
    }

    /// Anti user-enumeration: misma forma y mismo costo de respuesta exista o
    /// no el email — si no existe, el nonce se genera pero nunca se persiste.
    pub async fn challenge(&self, email: &str) -> Result<Vec<u8>, DomainError> {
        let nonce: [u8; 32] = bytes_aleatorios();
        let expires_at = OffsetDateTime::now_utc() + time::Duration::seconds(TTL_CHALLENGE_SEGUNDOS);

        if let Some(user) = self.usuarios.buscar_por_email(email).await? {
            self.challenges.guardar_challenge(user.id, &nonce, expires_at).await?;
        }

        Ok(nonce.to_vec())
    }

    /// F-01 (frontend web): material de desbloqueo por email — mismo
    /// criterio anti-enumeración que `challenge()`: si el email no existe,
    /// devuelve material con exactamente el mismo largo que el real
    /// (80/24/16 bytes); el intento de desbloqueo falla igual en los dos
    /// casos (passphrase "incorrecta").
    ///
    /// QA-03/QA-15: el material falso es determinístico por email (HKDF con
    /// la clave de servidor), igual que el real: antes eran bytes aleatorios
    /// distintos en cada llamada, y comparar dos respuestas alcanzaba para
    /// saber si la cuenta existía.
    /// QA-03: sal y parámetros para derivar la `auth_key`. Un email sin
    /// cuenta recibe lo mismo que una cuenta migrada (ver `prelogin_falso`);
    /// sólo una cuenta todavía sellada con el esquema anterior se distingue,
    /// hasta su siguiente desbloqueo.
    pub async fn prelogin(
        &self,
        email: &str,
        secrets_key: &ellkan_crypto::secretos::ClaveSecreta32,
    ) -> Result<crate::auth::models::Prelogin, DomainError> {
        Ok(match self.usuarios.material_desbloqueo_por_email(email).await? {
            Some(m) => crate::auth::models::Prelogin {
                email: m.email,
                kdf_salt: m.kdf_salt,
                kdf_params: m.kdf_params,
                auth_key_required: m.auth_verifier.is_some(),
            },
            None => prelogin_falso(secrets_key, email),
        })
    }

    /// QA-03: el blob sólo contra la `auth_key` correcta, comparada en tiempo
    /// constante con el verificador. Una cuenta sellada antes de QA-03 (sin
    /// verificador) lo sigue recibiendo sin prueba hasta que el cliente la
    /// re-selle. Email sin cuenta, `auth_key` equivocada o ausente: el mismo
    /// `InvalidCredentials`, auditado como intento fallido.
    pub async fn material_desbloqueo(
        &self,
        email: &str,
        auth_key: Option<&[u8]>,
    ) -> Result<crate::auth::models::MaterialDesbloqueo, DomainError> {
        let material = self.usuarios.material_desbloqueo_por_email(email).await?;
        let aceptado = match (&material, auth_key) {
            (Some(m), _) if m.auth_verifier.is_none() => true,
            (Some(m), Some(k)) => m.auth_verifier.as_deref().is_some_and(|v| ellkan_crypto::derivacion::auth_key_coincide(k, v)),
            _ => false,
        };
        if let (true, Some(m)) = (aceptado, material) {
            return Ok(m);
        }
        let actor = self.usuarios.buscar_por_email(email).await?.map(|u| u.id);
        let _ = self
            .eventos
            .send(DomainEvent::Auditoria(EventoAuditoria::nuevo(AuditEventType::AuthLoginFailed, actor)));
        Err(DomainError::InvalidCredentials)
    }

    /// F-13: envuelve `verify_con_usuario` para poder auditar exactamente una
    /// vez por intento, con el `actor_user_id` correcto (`None` si el email
    /// no corresponde a ninguna cuenta — anti user-enumeration en el propio
    /// log: el intento queda registrado internamente aunque la respuesta
    /// HTTP no distinga los dos casos).
    pub async fn verify(
        &self,
        email: &str,
        nonce: &[u8],
        signature: &[u8],
        device_token_hash: &[u8],
        force_mfa: bool,
    ) -> Result<ResultadoVerify, DomainError> {
        let user_encontrado = self.usuarios.buscar_por_email(email).await?;
        let actor_conocido = user_encontrado.as_ref().map(|u| u.id);

        let resultado = self
            .verify_con_usuario(user_encontrado, email, nonce, signature, device_token_hash, force_mfa)
            .await;

        match &resultado {
            Ok(ResultadoVerify::SesionCompleta(sesion)) => {
                let _ = self.eventos.send(DomainEvent::Auditoria(
                    EventoAuditoria::nuevo(AuditEventType::AuthLoginSucceeded, Some(sesion.user_id)).con_sujeto("user", sesion.user_id),
                ));
            }
            // El caso "dispositivo no reconocido" ya se audita en el punto
            // donde se detecta, más abajo — acá no es ni éxito ni fallo.
            // Los estados de MFA/cambio de passphrase obligatorio tampoco
            // son éxito ni fallo todavía: se resuelven (y se auditan si
            // corresponde) más adelante en su propio flujo.
            Ok(ResultadoVerify::PendienteDispositivo { .. })
            | Ok(ResultadoVerify::PendienteMfa { .. })
            | Ok(ResultadoVerify::RequiereConfigurarMfa { .. })
            | Ok(ResultadoVerify::RequiereCambiarPassphrase { .. }) => {}
            Err(_) => {
                let _ = self
                    .eventos
                    .send(DomainEvent::Auditoria(EventoAuditoria::nuevo(AuditEventType::AuthLoginFailed, actor_conocido)));
            }
        }

        resultado
    }

    async fn verify_con_usuario(
        &self,
        user: Option<User>,
        email: &str,
        nonce: &[u8],
        signature: &[u8],
        device_token_hash: &[u8],
        force_mfa: bool,
    ) -> Result<ResultadoVerify, DomainError> {
        let user = user.ok_or(DomainError::InvalidCredentials)?;

        let consumido = self.challenges.consumir_challenge(user.id, nonce).await?;
        if !consumido {
            return Err(DomainError::InvalidCredentials);
        }

        // ELK-01 (b): cuenta sin claves enroladas (SSO-JIT/SCIM/LDAP antes del
        // enrolamiento, blob vacío) -> no hay login por firma posible. Se
        // rechaza antes de mirar la firma, con el mismo criterio que
        // `me/repository.rs` (`octet_length(...) = 0`). Va después de consumir
        // el challenge para que el nonce no quede reutilizable.
        let enrolada = self
            .usuarios
            .material_desbloqueo_por_email(email)
            .await?
            .is_some_and(|m| !m.encrypted_private_key_blob.is_empty());
        if !enrolada {
            return Err(DomainError::InvalidCredentials);
        }

        let keys = self.usuarios.buscar_keys(user.id).await?.ok_or(DomainError::InvalidCredentials)?;

        let clave_publica_bytes: [u8; 32] = keys.public_key_ed25519.try_into().map_err(|_| DomainError::InvalidCredentials)?;
        let firma_bytes: [u8; 64] = signature.try_into().map_err(|_| DomainError::InvalidCredentials)?;

        let verificadora = VerifyingKey::from_bytes(&clave_publica_bytes).map_err(|_| DomainError::InvalidCredentials)?;
        let firma = Signature::from_bytes(&firma_bytes);

        // ELK-01: `verify_strict`, no `verify`. La variante laxa no rechaza
        // claves públicas de orden pequeño (como el relleno `[0;32]` que dejan
        // SSO-JIT/SCIM/LDAP antes del enrolamiento) ni firmas con `R` de orden
        // pequeño, y con eso se puede forjar una firma válida sin clave privada.
        verificadora.verify_strict(nonce, &firma).map_err(|_| DomainError::InvalidCredentials)?;

        // spec/15 §3.1 (#52): una cuenta del directorio tiene que seguir
        // vigente ahí. Después de la firma (nadie sin la clave dispara
        // consultas al LDAP) y antes de cualquier sesión, aunque sea parcial.
        if let Some(directorio) = self.directorio {
            directorio.exigir_vigente(user.id).await?;
        }

        // F-02: dispositivo no reconocido -> sesión parcial + código por email,
        // salvo que ya haya MFA/SSO activo — ninguno de los dos existe todavía
        // (F-14/F-17 son Fase 1/2), así que hoy la condición siempre aplica.
        let conocido = self.dispositivos.es_conocido(user.id, device_token_hash).await?;
        if !conocido {
            // Parte A/B: sin SMTP configurado, un código que nunca va a
            // llegar bloquearía a cualquier usuario (incluido el primer
            // admin) para siempre — se marca el dispositivo conocido sin
            // pedirlo, mismo método que usa el camino de éxito real
            // (`verify_device_con_desafio`), y queda trazado en el audit
            // log para que no sea un bypass silencioso. Si el admin
            // configura SMTP después, el próximo dispositivo nuevo sí
            // vuelve a pedir verificación real — esto no marca nada más
            // allá de este dispositivo puntual.
            let smtp_configurado = self.smtp_config.obtener().await?.esta_configurado();
            if !smtp_configurado {
                tracing::warn!(
                    user_id = %user.id,
                    "SMTP no configurado — dispositivo nuevo marcado conocido sin verificación real (F-02 desactivado)"
                );
                self.dispositivos.marcar_conocido(user.id, device_token_hash).await?;
                let _ = self.eventos.send(DomainEvent::Auditoria(
                    EventoAuditoria::nuevo(AuditEventType::AuthDeviceAutoVerifiedNoSmtp, Some(user.id)).con_sujeto("user", user.id),
                ));
                return self.resolver_tras_f02(user, device_token_hash, force_mfa).await;
            }

            self.exigir_cupo_de_dispositivo(user.id).await?;
            let codigo = generar_codigo_device();
            let expires_at = OffsetDateTime::now_utc() + time::Duration::seconds(TTL_DEVICE_CHALLENGE_SEGUNDOS);
            let device_challenge_id = self
                .desafios_dispositivo
                .crear(user.id, device_token_hash, &hash_de_codigo(&codigo), expires_at)
                .await?;

            // Nunca síncrono dentro del request — el consumidor real corre en
            // su propia tarea, suscripto al broadcast.
            let _ = self
                .eventos
                .send(DomainEvent::DispositivoNoReconocido { user_id: user.id, email: email.to_string(), codigo });
            let _ = self.eventos.send(DomainEvent::Auditoria(
                EventoAuditoria::nuevo(AuditEventType::AuthDeviceUnrecognized, Some(user.id)).con_sujeto("user", user.id),
            ));

            return Ok(ResultadoVerify::PendienteDispositivo { device_challenge_id });
        }

        self.resolver_tras_f02(user, device_token_hash, force_mfa).await
    }

    /// F-14: una vez que F-02 (dispositivo conocido) ya se resolvió —ya sea
    /// porque el dispositivo ya era conocido, o porque se lo acaba de
    /// verificar—, decide si el login queda completo, pendiente de un
    /// código MFA, o forzado a configurar un segundo factor por primera
    /// vez. Compartido entre `verify_con_usuario` y
    /// `verify_device_con_desafio` — la decisión de MFA es la misma en los
    /// dos casos, sólo cambia cómo se llegó hasta acá.
    pub(crate) async fn resolver_tras_f02(
        &self,
        user: User,
        device_token_hash: &[u8],
        force_mfa: bool,
    ) -> Result<ResultadoVerify, DomainError> {
        // Passphrase provisoria (creada por un admin): se resuelve ANTES que
        // MFA, a propósito — nunca tiene sentido dejar que alguien configure
        // un segundo factor atado a una passphrase que todavía conoce otra
        // persona. Sesión parcial con propósito `cambiar_passphrase`: sólo
        // `/me/change-passphrase` la acepta hasta que se limpie la marca.
        if user.must_change_passphrase {
            let parcial = self
                .sesiones
                .crear_parcial(user.id, user.security_stamp, PropositoSesion::CambiarPassphrase)
                .await?;
            return Ok(ResultadoVerify::RequiereCambiarPassphrase { session_id: parcial.id });
        }

        let politica = self.mfa_policy.obtener().await?;
        let tiene_confirmado = self.mfa_totp.buscar_confirmado(user.id).await?.is_some();

        // 2026-08-13: mismo criterio de confianza que F-02 — si este
        // dispositivo puntual ya pasó MFA una vez, no se lo vuelve a pedir
        // (ni Passbolt ni Proton lo repiten en cada login). Sólo aplica
        // cuando ya habría un credential que verificar; nunca salta la
        // configuración inicial (`DebeConfigurar`).
        // 2026-08-15: `force_mfa` (extensión, tras un lock por inactividad)
        // apaga este bypass puntualmente — el dispositivo sigue "conocido"
        // (F-02 no se repite), pero si la organización tiene MFA activo se
        // exige un código real de nuevo. Sin `require_mfa` activo, `decidir`
        // sigue devolviendo `NoRequerido` igual: no hay nada que forzar.
        let decision = crate::mfa::service::decidir(&politica, tiene_confirmado, user.created_at);
        let ya_confirmado_en_este_dispositivo =
            !force_mfa && decision == DecisionMfa::DebeVerificar && self.dispositivos.mfa_confirmado(user.id, device_token_hash).await?;

        match if ya_confirmado_en_este_dispositivo {
            DecisionMfa::NoRequerido
        } else {
            decision
        } {
            DecisionMfa::NoRequerido => {
                let sesion = self.sesiones.crear(user.id, user.security_stamp).await?;
                Ok(ResultadoVerify::SesionCompleta(sesion))
            }
            DecisionMfa::DebeVerificar => {
                // ELK-03 (#149): un solo login pendiente de MFA por cuenta. Los
                // anteriores (sesión parcial y su desafío) dejan de servir, así
                // no se acumulan sesiones parciales para repartir intentos.
                self.sesiones.revocar_parciales(user.id, PropositoSesion::MfaPendiente).await?;
                self.mfa_challenges.invalidar_pendientes(user.id).await?;
                let parcial = self.sesiones.crear_parcial(user.id, user.security_stamp, PropositoSesion::MfaPendiente).await?;
                let hash = crate::mfa::service::hash_de_sesion(parcial.id);
                let expires_at = OffsetDateTime::now_utc() + time::Duration::seconds(crate::mfa::service::TTL_CHALLENGE_SEGUNDOS);

                // Método `email` (2026-08-11): a diferencia de `totp` (el
                // código vive en la app del usuario, nada que mandar acá),
                // el servidor tiene que generar el código y mandarlo — no
                // hay ningún otro momento en el que este código pueda
                // originarse.
                if politica.allowed_methods.first().map(String::as_str) == Some("email") {
                    let (email, _nombre) = self.usuarios.email_y_nombre(user.id).await?.ok_or(DomainError::InvalidCredentials)?;
                    let codigo = generar_codigo_device();
                    self.mfa_challenges.crear(user.id, &hash, Some(&hash_de_codigo(&codigo)), expires_at).await?;
                    let _ = self.eventos.send(DomainEvent::MfaCodigoPorCorreo { user_id: user.id, email, codigo });
                } else {
                    self.mfa_challenges.crear(user.id, &hash, None, expires_at).await?;
                }

                Ok(ResultadoVerify::PendienteMfa { session_id: parcial.id })
            }
            DecisionMfa::DebeConfigurar => {
                let parcial = self.sesiones.crear_parcial(user.id, user.security_stamp, PropositoSesion::MfaConfigurar).await?;
                Ok(ResultadoVerify::RequiereConfigurarMfa { session_id: parcial.id })
            }
        }
    }

    /// Confirma el código de un dispositivo no reconocido (F-02) — da de alta
    /// el dispositivo y emite la sesión completa que `verify` no pudo emitir.
    /// F-13: mismo criterio que `verify` — se audita exactamente una vez por
    /// intento, con el `actor_user_id` que ya se conoce en cada punto.
    pub async fn verify_device(&self, device_challenge_id: Uuid, codigo: &str) -> Result<ResultadoVerify, DomainError> {
        let desafio = self.desafios_dispositivo.buscar_pendiente(device_challenge_id).await?;
        let actor_conocido = desafio.as_ref().map(|d| d.user_id);

        let resultado = self.verify_device_con_desafio(desafio, codigo).await;

        // "Dispositivo verificado" es un hecho consumado apenas el código de
        // F-02 es correcto, sin importar qué decida F-14 después — un fallo
        // acá es siempre sobre el código de dispositivo en sí, nunca sobre MFA.
        match &resultado {
            Ok(_) => {
                if let Some(user_id) = actor_conocido {
                    let _ = self.eventos.send(DomainEvent::Auditoria(
                        EventoAuditoria::nuevo(AuditEventType::AuthDeviceVerified, Some(user_id)).con_sujeto("user", user_id),
                    ));
                }
            }
            Err(_) => {
                let _ = self.eventos.send(DomainEvent::Auditoria(EventoAuditoria::nuevo(
                    AuditEventType::AuthDeviceVerificationFailed,
                    actor_conocido,
                )));
            }
        }

        resultado
    }

    async fn exigir_cupo_de_dispositivo(&self, user_id: Uuid) -> Result<(), DomainError> {
        if self.desafios_dispositivo.fallidos_ultimas_24h(user_id).await? >= MAX_FALLOS_DISPOSITIVO_24H {
            return Err(DomainError::RateLimited);
        }
        Ok(())
    }

    async fn verify_device_con_desafio(&self, desafio: Option<DeviceChallengeRow>, codigo: &str) -> Result<ResultadoVerify, DomainError> {
        let desafio = desafio.ok_or(DomainError::InvalidCredentials)?;
        // También acá: los desafíos abiertos antes de llegar al tope siguen vivos.
        self.exigir_cupo_de_dispositivo(desafio.user_id).await?;

        // Comparación en tiempo constante — nunca en SQL.
        if !secreto_coincide(&desafio.code_hash, &hash_de_codigo(codigo)) {
            // Tope por desafío (migración 0052): el límite por IP ya no es la
            // única barrera contra adivinar el código.
            self.desafios_dispositivo.registrar_intento_fallido(desafio.id).await?;
            return Err(DomainError::InvalidCredentials);
        }
        self.desafios_dispositivo.consumir(desafio.id).await?;
        self.dispositivos.marcar_conocido(desafio.user_id, &desafio.device_token_hash).await?;

        let user = self.usuarios.buscar_por_id(desafio.user_id).await?.ok_or(DomainError::InvalidCredentials)?;
        // Dispositivo recién verificado por F-02 — `force_mfa` no aplica acá,
        // sólo tiene sentido en un re-login sobre un dispositivo ya conocido.
        self.resolver_tras_f02(user, &desafio.device_token_hash, false).await
    }

    pub async fn logout(&self, session_id: Uuid, user_id: Uuid) -> Result<(), DomainError> {
        self.sesiones.revocar(session_id).await?;
        let _ = self.eventos.send(DomainEvent::Auditoria(
            EventoAuditoria::nuevo(AuditEventType::AuthLogout, Some(user_id)).con_sujeto("user", user_id),
        ));
        Ok(())
    }
}
