// Autor: Athan Espinoza

use axum::Json;
use axum::extract::{Path, State};
use uuid::Uuid;

use crate::auth::extractor::{AdminUser, AuthenticatedUser};
use crate::error::ApiError;
use crate::state::AppState;
use crate::validacion;

use super::dto::{
    ActualizarShareExemptRequest, AgregarMiembroRequest, CrearGrupoRequest, GrupoResponse, MiembroResponse, MoverGrupoRequest,
    SetManagerRequest,
};
use super::models::{EnvelopeParaMiembroNuevo, Group, Miembro};
use super::service::GroupService;

type Servicio<'a> = GroupService<
    'a,
    super::repository::PgGroupRepository,
    super::repository::PgGroupMemberRepository,
    super::repository::PgOrganizationRepository,
    crate::resources::repository::PgPermissionRepository,
    crate::admin::repository::PgRoleRepository,
>;

fn servicio(state: &AppState) -> Servicio<'_> {
    GroupService {
        grupos: &state.grupos,
        miembros: &state.miembros_de_grupo,
        organizacion: &state.organizacion,
        permisos: &state.permisos,
        roles: &state.roles,
        eventos: state.eventos.clone(),
    }
}

fn a_response(grupo: Group) -> GrupoResponse {
    GrupoResponse {
        id: grupo.id,
        name: grupo.name,
        parent_group_id: grupo.parent_group_id,
        share_exempt: grupo.share_exempt,
        members: vec![],
    }
}

fn miembro_a_response(m: Miembro) -> MiembroResponse {
    MiembroResponse {
        user_id: m.user_id,
        is_admin: m.is_admin,
        email: m.email,
        display_name: m.display_name,
    }
}

/// `GET /groups/{id}/resources` (F-12).
pub async fn recursos_compartidos(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(group_id): Path<Uuid>,
) -> Result<Json<Vec<Uuid>>, ApiError> {
    let ids = servicio(&state).recursos_compartidos(auth.user_id, group_id).await?;
    Ok(Json(ids))
}

pub async fn listar(State(state): State<AppState>, _auth: AuthenticatedUser) -> Result<Json<Vec<GrupoResponse>>, ApiError> {
    let raices = servicio(&state).listar_raices().await?;
    Ok(Json(raices.into_iter().map(a_response).collect()))
}

pub async fn crear(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Json(req): Json<CrearGrupoRequest>,
) -> Result<Json<GrupoResponse>, ApiError> {
    let grupo = servicio(&state).crear(auth.user_id, req.id, &req.name, req.parent_group_id).await?;
    Ok(Json(a_response(grupo)))
}

pub async fn obtener(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(group_id): Path<Uuid>,
) -> Result<Json<GrupoResponse>, ApiError> {
    let servicio = servicio(&state);
    let grupo = servicio.obtener(group_id).await?;
    let mut respuesta = a_response(grupo);
    if servicio.puede_ver_miembros(auth.user_id, group_id).await? {
        let miembros = servicio.miembros(group_id).await?;
        respuesta.members = miembros.into_iter().map(miembro_a_response).collect();
    }
    Ok(Json(respuesta))
}

pub async fn subgrupos(
    State(state): State<AppState>,
    _auth: AuthenticatedUser,
    Path(group_id): Path<Uuid>,
) -> Result<Json<Vec<GrupoResponse>>, ApiError> {
    let hijos = servicio(&state).subgrupos(group_id).await?;
    Ok(Json(hijos.into_iter().map(a_response).collect()))
}

pub async fn mover(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(group_id): Path<Uuid>,
    Json(req): Json<MoverGrupoRequest>,
) -> Result<(), ApiError> {
    servicio(&state).mover(auth.user_id, group_id, req.new_parent_group_id).await?;
    Ok(())
}

pub async fn agregar_miembro(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path((group_id, user_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<AgregarMiembroRequest>,
) -> Result<(), ApiError> {
    let mut envelopes = Vec::with_capacity(req.envelopes.len());
    for e in req.envelopes {
        let sealed_dek = validacion::b64_exacto(&e.sealed_dek_b64, "sealed_dek_b64", validacion::LARGO_CLAVE_SELLADA)?;
        let secret_ciphertext = validacion::b64_acotado(&e.secret_ciphertext_b64, "secret_ciphertext_b64", validacion::MAX_SECRETO)?;
        let secret_nonce = validacion::b64_exacto(&e.secret_nonce_b64, "secret_nonce_b64", validacion::LARGO_NONCE)?;
        envelopes.push(EnvelopeParaMiembroNuevo { resource_id: e.resource_id, sealed_dek, secret_ciphertext, secret_nonce });
    }

    servicio(&state).agregar_miembro(auth.user_id, group_id, user_id, req.is_admin, envelopes).await?;
    Ok(())
}

pub async fn quitar_miembro(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path((group_id, user_id)): Path<(Uuid, Uuid)>,
) -> Result<(), ApiError> {
    servicio(&state).quitar_miembro(auth.user_id, group_id, user_id).await?;
    Ok(())
}

pub async fn set_manager(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path((group_id, user_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<SetManagerRequest>,
) -> Result<(), ApiError> {
    servicio(&state).set_manager(auth.user_id, group_id, user_id, req.is_admin).await?;
    Ok(())
}

pub async fn eliminar(State(state): State<AppState>, auth: AuthenticatedUser, Path(group_id): Path<Uuid>) -> Result<(), ApiError> {
    servicio(&state).eliminar(auth.user_id, group_id).await?;
    Ok(())
}

/// `PUT /groups/{id}/share-exempt` — `AdminUser`, no `AuthenticatedUser`:
/// a propósito exige admin de organización, no admin del grupo puntual
/// (ver comentario de `GroupService::actualizar_share_exempt`).
pub async fn actualizar_share_exempt(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(group_id): Path<Uuid>,
    Json(req): Json<ActualizarShareExemptRequest>,
) -> Result<Json<GrupoResponse>, ApiError> {
    let grupo = servicio(&state).actualizar_share_exempt(admin.user_id, group_id, req.exempt).await?;
    Ok(Json(a_response(grupo)))
}

#[derive(serde::Serialize)]
pub struct MiembroPendienteResponse {
    pub group_id: Uuid,
    pub group_name: String,
    pub user_id: Uuid,
    pub email: String,
    pub public_key_x25519_b64: String,
    pub resource_ids: Vec<Uuid>,
}

/// spec/15 §6.2 (#54): `GET /groups/pending-members`.
pub async fn pendientes(State(state): State<AppState>, auth: AuthenticatedUser) -> Result<Json<Vec<MiembroPendienteResponse>>, ApiError> {
    let filas = servicio(&state).pendientes(auth.user_id).await?;
    Ok(Json(
        filas
            .into_iter()
            .map(|p| MiembroPendienteResponse {
                group_id: p.group_id,
                group_name: p.group_name,
                user_id: p.user_id,
                email: p.email,
                public_key_x25519_b64: crate::b64::encode(&p.public_key_x25519),
                resource_ids: p.resource_ids,
            })
            .collect(),
    ))
}

#[derive(serde::Deserialize)]
pub struct CompletarPendienteRequest {
    pub envelopes: Vec<super::dto::EnvelopeDto>,
}

/// #54: `POST /groups/{id}/members/{user_id}/envelopes`.
pub async fn completar_pendiente(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path((group_id, user_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<CompletarPendienteRequest>,
) -> Result<axum::http::StatusCode, ApiError> {
    let mut envelopes = Vec::with_capacity(req.envelopes.len());
    for e in req.envelopes {
        let sealed_dek = validacion::b64_exacto(&e.sealed_dek_b64, "sealed_dek_b64", validacion::LARGO_CLAVE_SELLADA)?;
        let secret_ciphertext = validacion::b64_acotado(&e.secret_ciphertext_b64, "secret_ciphertext_b64", validacion::MAX_SECRETO)?;
        let secret_nonce = validacion::b64_exacto(&e.secret_nonce_b64, "secret_nonce_b64", validacion::LARGO_NONCE)?;
        envelopes.push(EnvelopeParaMiembroNuevo { resource_id: e.resource_id, sealed_dek, secret_ciphertext, secret_nonce });
    }
    servicio(&state).completar_pendiente(auth.user_id, group_id, user_id, envelopes).await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}
