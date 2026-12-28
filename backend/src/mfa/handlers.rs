// Autor: Athan Espinoza

use axum::Json;
use axum::extract::State;
use base32::Alphabet;

use crate::auth::extractor::{AdminUser, SesionValida};
use crate::auth::models::PropositoSesion;
use crate::b64;
use crate::error::{ApiError, DomainError};
use crate::state::AppState;

use super::dto::{
    ActualizarMfaPolicyRequest, ConfirmarTotpRequest, MfaPolicyResponse, SetupTotpRequest, SetupTotpResponse, VerificarMfaRequest,
};
use super::models::MfaPolicy;
use super::repository::{PgMfaChallengeRepository, PgMfaPolicyRepository, PgTotpCredentialRepository};
use super::service::MfaService;
use crate::auth::repository::{PgKnownDeviceRepository, PgSessionRepository};

type Servicio<'a> = MfaService<
    'a,
    PgMfaPolicyRepository,
    PgTotpCredentialRepository,
    PgMfaChallengeRepository,
    PgSessionRepository,
    PgKnownDeviceRepository,
>;

fn servicio(state: &AppState) -> Servicio<'_> {
    MfaService {
        policy: &state.mfa_policy,
        totp: &state.mfa_totp,
        challenges: &state.mfa_challenges,
        sesiones: &state.sesiones,
        dispositivos: &state.dispositivos,
        secrets_key: &state.secrets_key,
        eventos: state.eventos.clone(),
    }
}

fn a_response(p: MfaPolicy) -> MfaPolicyResponse {
    MfaPolicyResponse {
        require_mfa: p.require_mfa,
        allowed_methods: p.allowed_methods,
        grace_period_days: p.grace_period_days,
        require_mfa_since: p.require_mfa_since,
    }
}

pub async fn politica(State(state): State<AppState>, _admin: AdminUser) -> Result<Json<MfaPolicyResponse>, ApiError> {
    let p = servicio(&state).obtener_politica().await?;
    Ok(Json(a_response(p)))
}

pub async fn actualizar_politica(
    State(state): State<AppState>,
    admin: AdminUser,
    Json(req): Json<ActualizarMfaPolicyRequest>,
) -> Result<Json<MfaPolicyResponse>, ApiError> {
    let p = servicio(&state)
        .actualizar_politica(admin.user_id, req.require_mfa, req.allowed_methods, req.grace_period_days)
        .await?;
    Ok(Json(a_response(p)))
}

fn codificar_secreto_base32(secreto: &[u8]) -> String {
    base32::encode(Alphabet::Rfc4648 { padding: false }, secreto)
}

/// `otpauth://` estándar (RFC de facto que siguen todas las apps
/// autenticadoras) — `issuer`/`account` fijos acá porque el endpoint no
/// recibe el email todavía; suficiente para escanear el QR.
fn otpauth_uri(secreto_base32: &str) -> String {
    format!("otpauth://totp/Ellkan?secret={secreto_base32}&issuer=Ellkan&algorithm=SHA1&digits=6&period=30")
}

/// Propósitos que pueden configurar un TOTP: una sesión completa (el
/// usuario lo agrega o rota desde su perfil) o la emitida específicamente
/// para "configurá tu MFA ahora". Nunca la de "verificá tu código": esa
/// sesión todavía no demostró el segundo factor que ya existe.
const PROPOSITOS_SETUP_TOTP: &[PropositoSesion] = &[PropositoSesion::Completa, PropositoSesion::MfaConfigurar];

pub async fn setup_totp(
    State(state): State<AppState>,
    sesion: SesionValida,
    cuerpo: axum::body::Bytes,
) -> Result<Json<SetupTotpResponse>, ApiError> {
    sesion.exigir(PROPOSITOS_SETUP_TOTP)?;
    let req: SetupTotpRequest = if cuerpo.is_empty() {
        SetupTotpRequest::default()
    } else {
        serde_json::from_slice(&cuerpo).map_err(|_| DomainError::ValidacionInvalida("cuerpo inválido".into()))?
    };
    let codigo_actual = req.current_code.as_deref().map(parsear_codigo).transpose()?;
    let secreto = servicio(&state).iniciar_setup_totp(sesion.user_id, sesion.proposito, codigo_actual).await?;
    let secret_base32 = codificar_secreto_base32(&secreto);
    let otpauth_uri = otpauth_uri(&secret_base32);
    Ok(Json(SetupTotpResponse { secret_base32, otpauth_uri }))
}

fn parsear_codigo(code: &str) -> Result<u32, ApiError> {
    code.trim()
        .parse::<u32>()
        .map_err(|_| DomainError::ValidacionInvalida("code debe ser un número de 6 dígitos".into()).into())
}

pub async fn confirm_totp(
    State(state): State<AppState>,
    sesion: SesionValida,
    Json(req): Json<ConfirmarTotpRequest>,
) -> Result<(), ApiError> {
    sesion.exigir(PROPOSITOS_SETUP_TOTP)?;
    let codigo = parsear_codigo(&req.code)?;
    let device_token_hash = decodificar_device_token_opt(req.device_token_hash_b64.as_deref())?;
    servicio(&state)
        .confirmar_setup_totp(sesion.user_id, codigo, sesion.session_id, sesion.proposito, device_token_hash.as_deref())
        .await?;
    Ok(())
}

pub async fn verify(State(state): State<AppState>, sesion: SesionValida, Json(req): Json<VerificarMfaRequest>) -> Result<(), ApiError> {
    sesion.exigir(&[PropositoSesion::MfaPendiente])?;
    let codigo = parsear_codigo(&req.code)?;
    let device_token_hash = decodificar_device_token_opt(req.device_token_hash_b64.as_deref())?;
    servicio(&state)
        .verificar_login(sesion.user_id, sesion.session_id, codigo, device_token_hash.as_deref())
        .await?;
    Ok(())
}

fn decodificar_device_token_opt(b64_opt: Option<&str>) -> Result<Option<Vec<u8>>, ApiError> {
    match b64_opt {
        None => Ok(None),
        Some(s) => Ok(Some(
            b64::decode(s).map_err(|_| DomainError::ValidacionInvalida("device_token_hash_b64 inválido".into()))?,
        )),
    }
}
