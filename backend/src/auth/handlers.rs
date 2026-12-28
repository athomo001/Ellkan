// Autor: Athan Espinoza

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::header;
use axum::response::IntoResponse;
use uuid::Uuid;

use crate::b64;
use crate::error::{ApiError, DomainError};
use crate::me::service::AvatarService;
use crate::state::AppState;
use crate::validacion;

use super::dto::{
    ChallengeRequest, ChallengeResponse, KeyMaterialRequest, KeyMaterialResponse, PreloginRequest, PreloginResponse, PublicKeyResponse,
    RegisterRequest, RegisterResponse, ResendVerificationRequest, ServerKeyResponse, VerifyDeviceRequest, VerifyEmailRequest,
    VerifyRequest, VerifyResponse,
};
use super::extractor::{AdminUser, AuthenticatedUser};
use super::models::{NuevoUsuario, ResultadoRegistro, ResultadoVerify};
use super::repository::UserRepository;
use super::service::AuthService;

#[allow(clippy::type_complexity)]
fn servicio(
    state: &AppState,
) -> AuthService<
    '_,
    super::repository::PgUserRepository,
    super::repository::PgAuthChallengeRepository,
    super::repository::PgSessionRepository,
    super::repository::PgKnownDeviceRepository,
    super::repository::PgDeviceChallengeRepository,
    crate::mfa::repository::PgMfaPolicyRepository,
    crate::mfa::repository::PgTotpCredentialRepository,
    crate::mfa::repository::PgMfaChallengeRepository,
    crate::smtp_config::repository::PgSmtpConfigRepository,
    crate::self_registration::repository::PgSelfRegistrationPolicyRepository,
    super::repository::PgUserRepository,
> {
    AuthService {
        usuarios: &state.usuarios,
        challenges: &state.challenges,
        sesiones: &state.sesiones,
        dispositivos: &state.dispositivos,
        desafios_dispositivo: &state.desafios_dispositivo,
        mfa_policy: &state.mfa_policy,
        mfa_totp: &state.mfa_totp,
        mfa_challenges: &state.mfa_challenges,
        smtp_config: &state.smtp_config,
        self_registration: &state.self_registration_policy,
        email_verification: &state.usuarios,
        eventos: state.eventos.clone(),
        directorio: Some(&state.directorio),
    }
}

/// Mismo shape de respuesta para `verify` y `verify_device` — desde F-14 los
/// dos pueden resolver en cualquiera de los cinco estados.
fn resultado_a_response(resultado: ResultadoVerify) -> VerifyResponse {
    match resultado {
        ResultadoVerify::SesionCompleta(sesion) => VerifyResponse {
            estado: "completo",
            session_id: Some(sesion.id),
            user_id: Some(sesion.user_id),
            device_challenge_id: None,
        },
        ResultadoVerify::PendienteDispositivo { device_challenge_id } => VerifyResponse {
            estado: "pendiente_dispositivo",
            session_id: None,
            user_id: None,
            device_challenge_id: Some(device_challenge_id),
        },
        ResultadoVerify::PendienteMfa { session_id } => VerifyResponse {
            estado: "pendiente_mfa",
            session_id: Some(session_id),
            user_id: None,
            device_challenge_id: None,
        },
        ResultadoVerify::RequiereConfigurarMfa { session_id } => VerifyResponse {
            estado: "requiere_configurar_mfa",
            session_id: Some(session_id),
            user_id: None,
            device_challenge_id: None,
        },
        ResultadoVerify::RequiereCambiarPassphrase { session_id } => VerifyResponse {
            estado: "requiere_cambiar_passphrase",
            session_id: Some(session_id),
            user_id: None,
            device_challenge_id: None,
        },
    }
}

pub async fn register(State(state): State<AppState>, Json(req): Json<RegisterRequest>) -> Result<Json<RegisterResponse>, ApiError> {
    // QA-45: formato de email y nombre antes de tocar nada.
    validacion::email(req.email.trim())?;
    validacion::nombre_visible(&req.display_name)?;
    let publica_x25519 = validacion::b64_exacto(&req.public_key_x25519_b64, "public_key_x25519_b64", validacion::LARGO_CLAVE_PUBLICA)?;
    let publica_ed25519 = validacion::b64_exacto(&req.public_key_ed25519_b64, "public_key_ed25519_b64", validacion::LARGO_CLAVE_PUBLICA)?;
    let blob = validacion::b64_exacto(
        &req.encrypted_private_key_blob_b64,
        "encrypted_private_key_blob_b64",
        validacion::LARGO_BLOB_CLAVE_PRIVADA,
    )?;
    let nonce = validacion::b64_exacto(&req.private_key_nonce_b64, "private_key_nonce_b64", validacion::LARGO_NONCE)?;
    let salt = validacion::b64_exacto(&req.kdf_salt_b64, "kdf_salt_b64", validacion::LARGO_SAL_KDF)?;
    let auth_key = validacion::sello_nuevo(&req.kdf_params, &req.auth_key_b64)?;

    let nuevo = NuevoUsuario {
        email: &req.email,
        display_name: &req.display_name,
        public_key_x25519: &publica_x25519,
        public_key_ed25519: &publica_ed25519,
        encrypted_private_key_blob: &blob,
        private_key_nonce: &nonce,
        kdf_salt: &salt,
        kdf_params: req.kdf_params,
        auth_key: Some(&auth_key),
    };

    let resultado = servicio(&state).registrar(nuevo, req.setup_token.as_deref(), state.setup_token.as_deref()).await?;
    let (user_id, pending_verification) = match resultado {
        ResultadoRegistro::Completo(usuario) => (usuario.id, false),
        ResultadoRegistro::PendienteVerificacion { user_id } => (user_id, true),
    };
    Ok(Json(RegisterResponse { user_id, pending_verification }))
}

/// `POST /admin/users` — ver `AuthService::crear_por_admin`. Mismo body que
/// el registro público (`RegisterRequest`), la ceremonia de claves la sigue
/// corriendo el navegador del admin.
pub async fn crear_admin(
    State(state): State<AppState>,
    _admin: AdminUser,
    Json(req): Json<RegisterRequest>,
) -> Result<Json<RegisterResponse>, ApiError> {
    // QA-45: formato de email y nombre antes de tocar nada.
    validacion::email(req.email.trim())?;
    validacion::nombre_visible(&req.display_name)?;
    let publica_x25519 = validacion::b64_exacto(&req.public_key_x25519_b64, "public_key_x25519_b64", validacion::LARGO_CLAVE_PUBLICA)?;
    let publica_ed25519 = validacion::b64_exacto(&req.public_key_ed25519_b64, "public_key_ed25519_b64", validacion::LARGO_CLAVE_PUBLICA)?;
    let blob = validacion::b64_exacto(
        &req.encrypted_private_key_blob_b64,
        "encrypted_private_key_blob_b64",
        validacion::LARGO_BLOB_CLAVE_PRIVADA,
    )?;
    let nonce = validacion::b64_exacto(&req.private_key_nonce_b64, "private_key_nonce_b64", validacion::LARGO_NONCE)?;
    let salt = validacion::b64_exacto(&req.kdf_salt_b64, "kdf_salt_b64", validacion::LARGO_SAL_KDF)?;
    let auth_key = validacion::sello_nuevo(&req.kdf_params, &req.auth_key_b64)?;

    let nuevo = NuevoUsuario {
        email: &req.email,
        display_name: &req.display_name,
        public_key_x25519: &publica_x25519,
        public_key_ed25519: &publica_ed25519,
        encrypted_private_key_blob: &blob,
        private_key_nonce: &nonce,
        kdf_salt: &salt,
        kdf_params: req.kdf_params,
        auth_key: Some(&auth_key),
    };

    let usuario = servicio(&state).crear_por_admin(nuevo).await?;
    Ok(Json(RegisterResponse { user_id: usuario.id, pending_verification: false }))
}

pub async fn verify_email(State(state): State<AppState>, Json(req): Json<VerifyEmailRequest>) -> Result<(), ApiError> {
    servicio(&state).verificar_email(&req.email, &req.code).await?;
    Ok(())
}

pub async fn resend_verification(State(state): State<AppState>, Json(req): Json<ResendVerificationRequest>) -> Result<(), ApiError> {
    servicio(&state).reenviar_verificacion(&req.email).await?;
    Ok(())
}

pub async fn server_key(State(state): State<AppState>) -> Json<ServerKeyResponse> {
    Json(ServerKeyResponse { public_key_ed25519_b64: b64::encode(state.server_public_key_ed25519.as_slice()) })
}

/// Pendiente #109 (QA-11): la pantalla de registro pregunta si tiene que
/// pedir el token de instalación. Es público a propósito: que la instancia
/// está vacía ya se deduce intentando registrarse, y el token no se revela.
pub async fn setup_status(State(state): State<AppState>) -> Result<Json<super::dto::SetupStatusResponse>, ApiError> {
    let instancia_vacia = !state.usuarios.existe_alguno().await.map_err(DomainError::from)?;
    let sso = crate::sso::repository::SsoConfigRepository::obtener(&state.sso_config)
        .await
        .map_err(DomainError::from)?;
    let legales = crate::legal_links::repository::LegalLinksRepository::obtener(&state.legal_links)
        .await
        .map_err(DomainError::from)?;
    Ok(Json(super::dto::SetupStatusResponse {
        privacy_url: legales.privacy_url,
        terms_url: legales.terms_url,
        setup_token_required: instancia_vacia && state.setup_token.is_some(),
        sso_enabled: sso.issuer_url.is_some_and(|u| !u.is_empty()) && sso.client_id.is_some_and(|c| !c.is_empty()),
    }))
}

pub async fn challenge(State(state): State<AppState>, Json(req): Json<ChallengeRequest>) -> Result<Json<ChallengeResponse>, ApiError> {
    let id = super::identificador::identificar(&state.pool, &state.secrets_key, &req.email).await?;
    let nonce = servicio(&state).challenge(&id.email).await?;
    Ok(Json(ChallengeResponse { nonce_b64: b64::encode(&nonce) }))
}

/// QA-03: primer paso del desbloqueo — sal y parámetros de Argon2id para
/// derivar la `auth_key`. No entrega nada que sirva para crackear.
pub async fn prelogin(State(state): State<AppState>, Json(req): Json<PreloginRequest>) -> Result<Json<PreloginResponse>, ApiError> {
    let id = super::identificador::identificar(&state.pool, &state.secrets_key, &req.email).await?;
    let p = servicio(&state).prelogin(&id.email, &state.secrets_key).await?;
    Ok(Json(PreloginResponse {
        email: id.email_visible(p.email, &req.email),
        user_id: Some(id.user_id),
        kdf_salt_b64: b64::encode(&p.kdf_salt),
        kdf_params: p.kdf_params,
        auth_key_required: p.auth_key_required,
    }))
}

/// QA-03: segundo paso — el blob, sólo contra la `auth_key` correcta (o sin
/// ella para una cuenta todavía sellada con el esquema anterior). Email sin
/// cuenta y `auth_key` equivocada responden el mismo 401.
pub async fn key_material(
    State(state): State<AppState>,
    peer: Option<axum::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<KeyMaterialRequest>,
) -> Result<Json<KeyMaterialResponse>, ApiError> {
    let auth_key = req
        .auth_key_b64
        .as_deref()
        .map(|v| validacion::b64_exacto(v, "auth_key_b64", validacion::LARGO_AUTH_KEY))
        .transpose()?;
    // Por correo e IP: sólo por correo, cualquiera podía impedir que otro
    // desbloquee. El tope por correo, más alto, sigue acotando a quien reparte
    // los intentos entre muchas IP.
    let correo = req.email.trim().to_lowercase();
    let ip = peer.map(|p| p.0.0.ip().to_string()).unwrap_or_default();
    if state.limitador_auth_key.check_key(&format!("{correo}|{ip}")).is_err() || state.limitador_auth_key_total.check_key(&correo).is_err()
    {
        return Err(DomainError::RateLimited.into());
    }
    let id = super::identificador::identificar(&state.pool, &state.secrets_key, &req.email).await?;
    let material = servicio(&state).material_desbloqueo(&id.email, auth_key.as_deref()).await?;
    Ok(Json(KeyMaterialResponse {
        email: id.email_visible(material.email, &req.email),
        user_id: Some(id.user_id),
        encrypted_private_key_blob_b64: b64::encode(&material.encrypted_private_key_blob),
        private_key_nonce_b64: b64::encode(&material.private_key_nonce),
        kdf_salt_b64: b64::encode(&material.kdf_salt),
        kdf_params: material.kdf_params,
    }))
}

pub async fn verify(State(state): State<AppState>, Json(req): Json<VerifyRequest>) -> Result<Json<VerifyResponse>, ApiError> {
    let nonce = validacion::b64_exacto(&req.nonce_b64, "nonce_b64", 32)?;
    let firma = validacion::b64_exacto(&req.signature_b64, "signature_b64", 64)?;
    let device_token_hash = validacion::b64_exacto(&req.device_token_hash_b64, "device_token_hash_b64", 32)?;

    let id = super::identificador::identificar(&state.pool, &state.secrets_key, &req.email).await?;
    let resultado = servicio(&state).verify(&id.email, &nonce, &firma, &device_token_hash, req.force_mfa).await?;
    Ok(Json(resultado_a_response(resultado)))
}

pub async fn verify_device(State(state): State<AppState>, Json(req): Json<VerifyDeviceRequest>) -> Result<Json<VerifyResponse>, ApiError> {
    let resultado = servicio(&state).verify_device(req.device_challenge_id, &req.code).await?;
    Ok(Json(resultado_a_response(resultado)))
}

pub async fn logout(State(state): State<AppState>, auth: AuthenticatedUser) -> Result<(), ApiError> {
    servicio(&state).logout(auth.session_id, auth.user_id).await?;
    Ok(())
}

pub async fn public_key(
    State(state): State<AppState>,
    Path(email): Path<String>,
    auth: AuthenticatedUser,
) -> Result<Json<PublicKeyResponse>, ApiError> {
    let usuario = state
        .usuarios
        .buscar_por_email_visible(auth.user_id, &email)
        .await
        .map_err(DomainError::from)?
        .ok_or(DomainError::NotFound)?;
    let keys = state
        .usuarios
        .buscar_keys(usuario.id)
        .await
        .map_err(DomainError::from)?
        .ok_or(DomainError::NotFound)?;

    Ok(Json(PublicKeyResponse {
        user_id: usuario.id,
        public_key_x25519_b64: b64::encode(&keys.public_key_x25519),
    }))
}

/// `GET /users/{id}/avatar` — hallazgo real de uso 2026-08-11: el buscador
/// de destinatarios del modal de compartir (`GET /users/search`, cualquier
/// miembro autenticado) sólo tenía un ícono genérico porque no había forma
/// de pedir el avatar de OTRO usuario sin ser admin (`GET /admin/users/{id}/avatar`
/// exige `AdminUser`). Mismo servicio (`AvatarService`, ya genérico en
/// `user_id`), mismo nivel de exposición que `GET /users/search`/`GET
/// /users/{email}/public-key` (cualquier miembro autenticado puede ver el
/// directorio básico de la organización, el avatar no es más sensible que
/// el email o el nombre ya expuestos ahí).
pub async fn avatar(State(state): State<AppState>, _auth: AuthenticatedUser, Path(id): Path<Uuid>) -> Result<impl IntoResponse, ApiError> {
    let avatar = AvatarService { avatar: &state.preferencias_usuario }.obtener(id).await?;
    match avatar {
        Some(a) => Ok(([(header::CONTENT_TYPE, a.content_type)], a.bytes).into_response()),
        None => Err(ApiError::from(DomainError::NotFound)),
    }
}

const LIMITE_BUSQUEDA: i64 = 10;

/// `GET /users/search?q=` — buscador en vivo del modal de compartir, misma
/// visibilidad acotada por grupo que ya aplica `public_key` (email exacto,
/// ver `buscar_por_prefijo`/`buscar_por_email_visible`) — sólo agrega
/// coincidencia parcial.
pub async fn buscar(
    State(state): State<AppState>,
    Query(query): Query<super::dto::BuscarUsuariosQuery>,
    auth: AuthenticatedUser,
) -> Result<Json<Vec<super::dto::UsuarioBusquedaResponse>>, ApiError> {
    if query.q.trim().len() < 2 {
        return Ok(Json(Vec::new()));
    }
    let resultados = state
        .usuarios
        .buscar_por_prefijo(auth.user_id, query.q.trim(), LIMITE_BUSQUEDA)
        .await
        .map_err(DomainError::from)?;
    Ok(Json(
        resultados
            .into_iter()
            .map(|u| super::dto::UsuarioBusquedaResponse {
                user_id: u.id,
                email: u.email,
                display_name: u.display_name,
                public_key_x25519_b64: b64::encode(&u.public_key_x25519),
                has_avatar: u.has_avatar,
            })
            .collect(),
    ))
}
