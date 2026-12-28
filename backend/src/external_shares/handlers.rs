// Autor: Athan Espinoza

use axum::Json;
use axum::extract::{Path, State};
use uuid::Uuid;

use crate::auth::extractor::{AdminUser, AuthenticatedUser};
use crate::b64;
use crate::error::{ApiError, DomainError};
use crate::state::AppState;

use super::dto::{
    ActualizarExternalSharePolicyRequest, CrearExternalShareRequest, ExternalShareContenidoResponse, ExternalShareCreadoResponse,
    ExternalSharePolicyResponse, ExternalShareResumenResponse,
};
use super::models::FilaExternalShareResumen;
use super::repository::{PgExternalSharePolicyRepository, PgExternalShareRepository};
use super::service::ExternalShareService;

type Servicio<'a> = ExternalShareService<'a, PgExternalShareRepository, PgExternalSharePolicyRepository>;

fn servicio(state: &AppState) -> Servicio<'_> {
    ExternalShareService {
        shares: &state.external_shares,
        policy: &state.external_share_policy,
        eventos: state.eventos.clone(),
    }
}

pub async fn crear(
    State(state): State<AppState>,
    usuario: AuthenticatedUser,
    Json(req): Json<CrearExternalShareRequest>,
) -> Result<Json<ExternalShareCreadoResponse>, ApiError> {
    let ciphertext = b64::decode(&req.ciphertext_b64).map_err(|_| DomainError::ValidacionInvalida("ciphertext_b64 inválido".into()))?;
    let password_salt = req
        .password_salt_b64
        .as_deref()
        .map(b64::decode)
        .transpose()
        .map_err(|_| DomainError::ValidacionInvalida("password_salt_b64 inválido".into()))?;

    let fila = servicio(&state)
        .crear(
            usuario.user_id,
            ciphertext,
            req.password_protected,
            password_salt,
            req.max_views,
            req.expires_in_hours,
        )
        .await?;

    Ok(Json(ExternalShareCreadoResponse {
        id: fila.id,
        max_views: fila.max_views,
        expires_at: fila.expires_at,
    }))
}

pub async fn listar(
    State(state): State<AppState>,
    usuario: AuthenticatedUser,
) -> Result<Json<Vec<ExternalShareResumenResponse>>, ApiError> {
    let filas = servicio(&state).listar(usuario.user_id).await?;
    Ok(Json(filas.into_iter().map(a_resumen).collect()))
}

pub async fn revocar(State(state): State<AppState>, usuario: AuthenticatedUser, Path(id): Path<Uuid>) -> Result<(), ApiError> {
    servicio(&state).revocar(usuario.user_id, id, false).await?;
    Ok(())
}

/// `GET /admin/external-shares` — los enlaces de todos.
pub async fn listar_admin(State(state): State<AppState>, _admin: AdminUser) -> Result<Json<Vec<ExternalShareResumenResponse>>, ApiError> {
    let filas = servicio(&state).listar_todos().await?;
    Ok(Json(filas.into_iter().map(a_resumen).collect()))
}

/// `DELETE /admin/external-shares/{id}`.
pub async fn revocar_admin(State(state): State<AppState>, admin: AdminUser, Path(id): Path<Uuid>) -> Result<(), ApiError> {
    servicio(&state).revocar(admin.user_id, id, true).await?;
    Ok(())
}

fn a_resumen(f: FilaExternalShareResumen) -> ExternalShareResumenResponse {
    ExternalShareResumenResponse {
        id: f.id,
        created_by: f.created_by,
        created_by_email: f.created_by_email,
        password_protected: f.password_protected,
        max_views: f.max_views,
        view_count: f.view_count,
        expires_at: f.expires_at,
        revoked_at: f.revoked_at,
        burned_at: f.burned_at,
        created_at: f.created_at,
    }
}

/// **Sin extractor de sesión, a propósito** — el único endpoint de toda la
/// API que no exige auth (F-26): lo abre el destinatario externo, que no
/// tiene cuenta. La barrera es el `id` de alta entropía + el rate limiting
/// dedicado (`lib.rs`), no una sesión.
pub async fn obtener(State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<Json<ExternalShareContenidoResponse>, ApiError> {
    let contenido = servicio(&state).acceder(id).await?;
    Ok(Json(ExternalShareContenidoResponse {
        ciphertext_b64: b64::encode(&contenido.ciphertext),
        password_protected: contenido.password_protected,
        password_salt_b64: contenido.password_salt.as_deref().map(b64::encode),
    }))
}

/// No-admin — el Vault necesita saber si mostrar el botón de "Compartir
/// externo" y qué método(s) ofrecer, mismo patrón que `export::handlers::politica`
/// (no-admin) vs `politica_admin` (sólo el panel de administración).
pub async fn politica(State(state): State<AppState>, _usuario: AuthenticatedUser) -> Result<Json<ExternalSharePolicyResponse>, ApiError> {
    let p = servicio(&state).politica().await?;
    Ok(Json(ExternalSharePolicyResponse {
        enabled: p.enabled,
        max_expiration_hours: p.max_expiration_hours,
        require_password: p.require_password,
        allow_link: p.allow_link,
        allow_file: p.allow_file,
    }))
}

pub async fn politica_admin(State(state): State<AppState>, _admin: AdminUser) -> Result<Json<ExternalSharePolicyResponse>, ApiError> {
    let p = servicio(&state).politica().await?;
    Ok(Json(ExternalSharePolicyResponse {
        enabled: p.enabled,
        max_expiration_hours: p.max_expiration_hours,
        require_password: p.require_password,
        allow_link: p.allow_link,
        allow_file: p.allow_file,
    }))
}

pub async fn actualizar_politica(
    State(state): State<AppState>,
    admin: AdminUser,
    Json(req): Json<ActualizarExternalSharePolicyRequest>,
) -> Result<Json<ExternalSharePolicyResponse>, ApiError> {
    let p = servicio(&state)
        .actualizar_politica(
            admin.user_id,
            req.enabled,
            req.max_expiration_hours,
            req.require_password,
            req.allow_link,
            req.allow_file,
        )
        .await?;
    Ok(Json(ExternalSharePolicyResponse {
        enabled: p.enabled,
        max_expiration_hours: p.max_expiration_hours,
        require_password: p.require_password,
        allow_link: p.allow_link,
        allow_file: p.allow_file,
    }))
}
