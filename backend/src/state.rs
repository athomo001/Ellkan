// Autor: Athan Espinoza

use std::num::NonZeroU32;
use std::sync::Arc;

use governor::{DefaultKeyedRateLimiter, Quota};
use uuid::Uuid;

use crate::account_recovery::repository::{
    PgAccountRecoveryPolicyRepository, PgEscrowRepository, PgOrgRecoveryKeyRepository, PgRecoveryRequestRepository,
};
use crate::admin::repository::PgRoleRepository;
use crate::audit::repository::PgAuditLogRepository;
use crate::auth::repository::{
    PgAuthChallengeRepository, PgDeviceChallengeRepository, PgKnownDeviceRepository, PgSessionRepository, PgUserRepository,
};
use crate::datos_personales::repository::PgDatosPersonalesRepository;
use crate::directory_sync::repository::PgDirectorySyncConfigRepository;
use crate::emergency_access::repository::{
    PgEmergencyAccessPolicyRepository, PgEmergencyAccessRepository, PgEmergencyAccessRequestRepository,
};
use crate::eventos::{self, EmisorDeEventos};
use crate::export::repository::{PgExportPolicyRepository, PgExportRepository};
use crate::external_shares::repository::{PgExternalSharePolicyRepository, PgExternalShareRepository};
use crate::folders::repository::{PgFolderItemRepository, PgFolderRepository};
use crate::groups::repository::{PgGroupMemberRepository, PgGroupRepository, PgOrganizationRepository};
use crate::legal_links::repository::PgLegalLinksRepository;
use crate::me::repository::PgPreferenciasRepository;
use crate::metadata::repository::{PgMetadataKeyEnvelopeRepository, PgMetadataKeyRepository};
use crate::mfa::repository::{PgMfaChallengeRepository, PgMfaPolicyRepository, PgTotpCredentialRepository};
use crate::notificaciones::PgOutboundEmailRepository;
use crate::passkeys::repository::{PgCeremonyStateRepository, PgPasskeyRepository};
use crate::password_policy::repository::PgPasswordPolicyRepository;
use crate::recovery_kit::repository::{PgRecoveryKitRepository, PgResetTokenRepository};
use crate::reports::repository::PgReportsRepository;
use crate::resources::repository::{PgPermissionRepository, PgResourceRepository, PgResourceTypeRepository, PgSecretEnvelopeRepository};
use crate::retention::repository::{PgPurgeRepository, PgRetentionPolicyRepository};
use crate::scim::repository::{PgScimTokenRepository, PgScimUserRepository};
use crate::self_registration::repository::PgSelfRegistrationPolicyRepository;
use crate::sharing_policy::repository::PgSharingPolicyRepository;
use crate::smtp_config::repository::PgSmtpConfigRepository;
use crate::sso::repository::{PgLoginStateRepository, PgSsoConfigRepository, PgSsoIdentityRepository};
use crate::system_status::repository::PgSystemStatusRepository;
use crate::tags::repository::PgTagRepository;
use crate::update_check::repository::PgUpdateCheckRepository;
use crate::users_admin::repository::PgUserPurgeRepository;
use ellkan_crypto::secretos::ClaveSecreta32;

#[derive(Clone)]
pub struct AppState {
    pub pool: sqlx::PgPool,
    pub server_public_key_ed25519: Arc<[u8; 32]>,
    pub usuarios: PgUserRepository,
    pub challenges: PgAuthChallengeRepository,
    pub sesiones: PgSessionRepository,
    pub dispositivos: PgKnownDeviceRepository,
    pub desafios_dispositivo: PgDeviceChallengeRepository,
    pub emails: PgOutboundEmailRepository,
    pub eventos: EmisorDeEventos,
    /// F-47: avisos en vivo a la app de escritorio (`sync::avisos`).
    pub avisos_sync: crate::sync::avisos::CanalAvisos,
    /// QA-39: conexiones de avisos abiertas por usuario (tope en `sync::avisos`).
    pub conexiones_sse: crate::sync::avisos::ConexionesPorUsuario,
    pub recursos: PgResourceRepository,
    pub tipos_recurso: PgResourceTypeRepository,
    pub envolturas: PgSecretEnvelopeRepository,
    pub permisos: PgPermissionRepository,
    pub roles: PgRoleRepository,
    pub audit_log: PgAuditLogRepository,
    pub carpetas: PgFolderRepository,
    pub items_de_carpeta: PgFolderItemRepository,
    pub tags: PgTagRepository,
    pub claves_metadata: PgMetadataKeyRepository,
    pub envelopes_metadata: PgMetadataKeyEnvelopeRepository,
    pub grupos: PgGroupRepository,
    pub miembros_de_grupo: PgGroupMemberRepository,
    pub organizacion: PgOrganizationRepository,
    pub passkeys: PgPasskeyRepository,
    pub ceremonias_webauthn: PgCeremonyStateRepository,
    pub mfa_policy: PgMfaPolicyRepository,
    pub mfa_totp: PgTotpCredentialRepository,
    pub mfa_challenges: PgMfaChallengeRepository,
    pub smtp_config: PgSmtpConfigRepository,
    /// F-14: clave maestra de servidor para cifrar el secreto TOTP de login
    /// en reposo — nunca una clave del usuario. `Arc` (no `Clone` sobre el
    /// `SecretBox` en sí) para que `AppState` siga siendo barato de clonar
    /// por request, igual criterio que `server_public_key_ed25519`.
    pub secrets_key: Arc<ClaveSecreta32>,
    /// QA-11: token de instalación (`ELLKAN_SETUP_TOKEN[_FILE]`); `None` =
    /// el primer registro de una instancia vacía nace admin sin pedirlo.
    pub setup_token: Option<Arc<secrecy::SecretBox<String>>>,
    /// Rate limiting dedicado sobre `POST /auth/mfa/verify`, keyed por
    /// cuenta (ELK-03; antes era por sesión parcial) — más estricto que el
    /// general por usuario, porque un código TOTP de 6 dígitos tiene espacio
    /// de búsqueda acotado (F-14).
    pub limitador_mfa: Arc<DefaultKeyedRateLimiter<Uuid>>,
    /// QA-03: `POST /auth/key-material` por email (normalizado), exista o
    /// no la cuenta, así el 429 no la delata. Frena adivinar la passphrase
    /// online contra el verificador; el costo es que quien inunde un email
    /// demora el desbloqueo de esa cuenta mientras dure el ataque.
    pub limitador_auth_key: Arc<DefaultKeyedRateLimiter<String>>,
    /// Tope por email sumando todas las IP (el de arriba es por email e IP).
    pub limitador_auth_key_total: Arc<DefaultKeyedRateLimiter<String>>,
    /// F-03: instancia única del RP WebAuthn — `rp_id`/origin se leen de
    /// `ELLKAN_RP_ID`/`ELLKAN_RP_ORIGIN` (default de desarrollo
    /// `localhost`/`http://localhost:8080`). **Producción debe fijar
    /// ambas** a su origen HTTPS real: la validación de origin es la
    /// propiedad anti-phishing central de WebAuthn, no un detalle
    /// cosmético — con el default, cualquier origin sería aceptado como
    /// "localhost", lo que no tiene sentido fuera de desarrollo.
    pub webauthn: Arc<webauthn_rs::prelude::Webauthn>,
    /// Rate limiting por `user_id` autenticado — capa adicional sobre el
    /// `GovernorLayer` por IP de `lib.rs`, no un reemplazo.
    /// `governor::RateLimiter::keyed` en vez de otro
    /// `tower_governor::GovernorLayer` porque ese layer corre antes de que
    /// exista `AuthenticatedUser` (no tiene forma de extraer `user_id`).
    pub limitador_por_usuario: Arc<DefaultKeyedRateLimiter<Uuid>>,
    /// Solicitudes SIN sesión válida, por IP de origen.
    pub limitador_por_ip: Arc<DefaultKeyedRateLimiter<std::net::IpAddr>>,
    // F-15
    pub password_policy: PgPasswordPolicyRepository,
    pub self_registration_policy: PgSelfRegistrationPolicyRepository,
    pub sharing_policy: PgSharingPolicyRepository,
    pub update_check: PgUpdateCheckRepository,
    pub legal_links: PgLegalLinksRepository,
    pub datos_personales: PgDatosPersonalesRepository,
    pub reportes: PgReportsRepository,
    // F-16 (account recovery, admin-driven)
    pub account_recovery_policy: PgAccountRecoveryPolicyRepository,
    pub org_recovery_key: PgOrgRecoveryKeyRepository,
    pub account_recovery_escrow: PgEscrowRepository,
    pub account_recovery_requests: PgRecoveryRequestRepository,
    // Recovery kit (self-held, sin escrow de admin — distinto de F-16)
    pub recovery_kits: PgRecoveryKitRepository,
    pub recovery_reset_tokens: PgResetTokenRepository,
    // F-17
    pub sso_config: PgSsoConfigRepository,
    pub sso_identities: PgSsoIdentityRepository,
    pub sso_login_state: PgLoginStateRepository,
    // F-18
    pub scim_tokens: PgScimTokenRepository,
    pub scim_users: PgScimUserRepository,
    // F-19
    pub directory_sync_config: PgDirectorySyncConfigRepository,
    /// spec/15 §3 (#52): verificación contra el directorio en login y sesión.
    pub directorio: crate::directory_sync::verificacion::VerificadorDirectorio,
    // F-36 (emergency access, peer-to-peer)
    pub emergency_access_policy: PgEmergencyAccessPolicyRepository,
    pub emergency_access: PgEmergencyAccessRepository,
    pub emergency_access_requests: PgEmergencyAccessRequestRepository,
    // F-40
    pub retention_policy: PgRetentionPolicyRepository,
    pub purge: PgPurgeRepository,
    pub users_purge: PgUserPurgeRepository,
    // F-30/F-31/F-39
    pub preferencias_usuario: PgPreferenciasRepository,
    // F-26
    pub external_shares: PgExternalShareRepository,
    pub external_share_policy: PgExternalSharePolicyRepository,
    // F-27/F-29
    pub export_policy: PgExportPolicyRepository,
    pub export_datos: PgExportRepository,
    // F-43
    pub system_status: PgSystemStatusRepository,
}

/// Lee `ELLKAN_RP_ID`/`ELLKAN_RP_ORIGIN` con default de desarrollo — ver el
/// comentario de `AppState::webauthn` sobre por qué producción no puede
/// quedarse con ese default.
fn construir_webauthn() -> webauthn_rs::prelude::Webauthn {
    let rp_id = std::env::var("ELLKAN_RP_ID").unwrap_or_else(|_| "localhost".to_string());
    let rp_origin_str = std::env::var("ELLKAN_RP_ORIGIN").unwrap_or_else(|_| "http://localhost:8080".to_string());
    let rp_origin = webauthn_rs::prelude::Url::parse(&rp_origin_str).expect("ELLKAN_RP_ORIGIN debe ser una URL válida");

    webauthn_rs::prelude::WebauthnBuilder::new(&rp_id, &rp_origin)
        .expect("ELLKAN_RP_ID/ELLKAN_RP_ORIGIN deben ser consistentes entre sí")
        .rp_name("Ellkan")
        .build()
        .expect("configuración de Webauthn válida")
}

impl AppState {
    pub fn nuevo(pool: sqlx::PgPool, server_public_key_ed25519: [u8; 32], secrets_key: ClaveSecreta32) -> Self {
        // 2026-10-17: este límite pasó a cubrir TODA ruta con sesión (antes
        // sólo `/resources` y `/external-shares`), y el límite por IP dejó de
        // aplicarse a quien trae sesión válida — ver `rate_limit::
        // limitar_solicitudes`. Ráfaga amplia porque listar el vault hace un
        // pedido por recurso (N+1): con 139 claves eran ~141 pedidos y la
        // ráfaga de 20 cortaba a mitad de la carga. Sigue frenando a una
        // sesión robada que intente descargar todo en un loop.
        let cuota =
            Quota::per_second(NonZeroU32::new(20).expect("20 no es cero")).allow_burst(NonZeroU32::new(300).expect("300 no es cero"));
        // Sin sesión (login, registro, recuperación, enlaces públicos), por
        // IP. Era 2/s con ráfaga 60; un login son ~4 pedidos sin sesión, así
        // que 50 personas detrás de la NAT de una oficina entrando a la vez
        // (~200 pedidos) recibían 429. Ahora 10/s con ráfaga 250. No abre
        // fuerza bruta: el login es por firma Ed25519 (no hay contraseña que
        // adivinar), el código de dispositivo tiene su propio tope de 5
        // intentos por desafío (migración 0052), MFA tiene `limitador_mfa`
        // por cuenta, y recuperación / enlaces públicos sus propios límites
        // más estrictos.
        let cuota_ip =
            Quota::per_second(NonZeroU32::new(10).expect("10 no es cero")).allow_burst(NonZeroU32::new(250).expect("250 no es cero"));
        // F-14: "más estricto que el general" — 5 intentos por minuto por
        // cuenta (ELK-03), muy por debajo del espacio de búsqueda de un
        // código de 6 dígitos incluso sin la ventana de ±1 paso de TOTP.
        let cuota_mfa = Quota::per_minute(NonZeroU32::new(5).expect("5 no es cero"));
        let cuota_auth_key = Quota::per_minute(NonZeroU32::new(10).expect("10 no es cero"));
        let cuota_auth_key_total = Quota::per_minute(NonZeroU32::new(100).expect("100 no es cero"));
        let canal_eventos = eventos::nuevo_canal();
        let secrets_key = Arc::new(secrets_key);
        Self {
            directorio: crate::directory_sync::verificacion::VerificadorDirectorio::nuevo(
                pool.clone(),
                secrets_key.clone(),
                canal_eventos.clone(),
            ),
            usuarios: PgUserRepository { pool: pool.clone() },
            challenges: PgAuthChallengeRepository { pool: pool.clone() },
            sesiones: PgSessionRepository { pool: pool.clone() },
            dispositivos: PgKnownDeviceRepository { pool: pool.clone() },
            desafios_dispositivo: PgDeviceChallengeRepository { pool: pool.clone() },
            emails: PgOutboundEmailRepository { pool: pool.clone() },
            eventos: canal_eventos,
            avisos_sync: crate::sync::avisos::nuevo_canal(),
            conexiones_sse: Default::default(),
            recursos: PgResourceRepository { pool: pool.clone() },
            tipos_recurso: PgResourceTypeRepository { pool: pool.clone() },
            envolturas: PgSecretEnvelopeRepository { pool: pool.clone() },
            permisos: PgPermissionRepository { pool: pool.clone() },
            roles: PgRoleRepository { pool: pool.clone() },
            audit_log: PgAuditLogRepository { pool: pool.clone() },
            carpetas: PgFolderRepository { pool: pool.clone() },
            items_de_carpeta: PgFolderItemRepository { pool: pool.clone() },
            tags: PgTagRepository { pool: pool.clone() },
            claves_metadata: PgMetadataKeyRepository { pool: pool.clone() },
            envelopes_metadata: PgMetadataKeyEnvelopeRepository { pool: pool.clone() },
            grupos: PgGroupRepository { pool: pool.clone() },
            miembros_de_grupo: PgGroupMemberRepository { pool: pool.clone() },
            organizacion: PgOrganizationRepository { pool: pool.clone() },
            passkeys: PgPasskeyRepository { pool: pool.clone() },
            ceremonias_webauthn: PgCeremonyStateRepository { pool: pool.clone() },
            mfa_policy: PgMfaPolicyRepository { pool: pool.clone() },
            mfa_totp: PgTotpCredentialRepository { pool: pool.clone() },
            mfa_challenges: PgMfaChallengeRepository { pool: pool.clone() },
            smtp_config: PgSmtpConfigRepository { pool: pool.clone() },
            secrets_key,
            setup_token: None,
            limitador_mfa: Arc::new(governor::RateLimiter::keyed(cuota_mfa)),
            limitador_auth_key: Arc::new(governor::RateLimiter::keyed(cuota_auth_key)),
            limitador_auth_key_total: Arc::new(governor::RateLimiter::keyed(cuota_auth_key_total)),
            webauthn: Arc::new(construir_webauthn()),
            server_public_key_ed25519: Arc::new(server_public_key_ed25519),
            limitador_por_usuario: Arc::new(governor::RateLimiter::keyed(cuota)),
            limitador_por_ip: Arc::new(governor::RateLimiter::keyed(cuota_ip)),
            password_policy: PgPasswordPolicyRepository { pool: pool.clone() },
            self_registration_policy: PgSelfRegistrationPolicyRepository { pool: pool.clone() },
            sharing_policy: PgSharingPolicyRepository { pool: pool.clone() },
            update_check: PgUpdateCheckRepository { pool: pool.clone() },
            legal_links: PgLegalLinksRepository { pool: pool.clone() },
            datos_personales: PgDatosPersonalesRepository { pool: pool.clone() },
            reportes: PgReportsRepository { pool: pool.clone() },
            account_recovery_policy: PgAccountRecoveryPolicyRepository { pool: pool.clone() },
            org_recovery_key: PgOrgRecoveryKeyRepository { pool: pool.clone() },
            account_recovery_escrow: PgEscrowRepository { pool: pool.clone() },
            account_recovery_requests: PgRecoveryRequestRepository { pool: pool.clone() },
            recovery_kits: PgRecoveryKitRepository { pool: pool.clone() },
            recovery_reset_tokens: PgResetTokenRepository { pool: pool.clone() },
            sso_config: PgSsoConfigRepository { pool: pool.clone() },
            sso_identities: PgSsoIdentityRepository { pool: pool.clone() },
            sso_login_state: PgLoginStateRepository { pool: pool.clone() },
            scim_tokens: PgScimTokenRepository { pool: pool.clone() },
            scim_users: PgScimUserRepository { pool: pool.clone() },
            directory_sync_config: PgDirectorySyncConfigRepository { pool: pool.clone() },
            emergency_access_policy: PgEmergencyAccessPolicyRepository { pool: pool.clone() },
            emergency_access: PgEmergencyAccessRepository { pool: pool.clone() },
            emergency_access_requests: PgEmergencyAccessRequestRepository { pool: pool.clone() },
            retention_policy: PgRetentionPolicyRepository { pool: pool.clone() },
            purge: PgPurgeRepository { pool: pool.clone() },
            users_purge: PgUserPurgeRepository { pool: pool.clone() },
            preferencias_usuario: PgPreferenciasRepository { pool: pool.clone() },
            external_shares: PgExternalShareRepository { pool: pool.clone() },
            external_share_policy: PgExternalSharePolicyRepository { pool: pool.clone() },
            export_policy: PgExportPolicyRepository { pool: pool.clone() },
            export_datos: PgExportRepository { pool: pool.clone() },
            system_status: PgSystemStatusRepository { pool: pool.clone() },
            pool,
        }
    }
}
