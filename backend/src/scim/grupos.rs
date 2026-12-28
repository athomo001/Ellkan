// Autor: Athan Espinoza

//! spec/15 §5 (pendiente #55): SCIM 2.0 `/Groups` (RFC 7643/7644). El IdP
//! (Okta, Entra, Keycloak) crea grupos, los renombra y les cambia miembros.
//! Cada grupo queda vinculado a la fuente `scim` en `group_external_links`
//! (id SCIM = el del grupo de Ellkan; `externalId` del IdP como vínculo):
//! nunca se toca un grupo armado a mano. Los miembros son ids de usuario de
//! Ellkan (los que devuelve `/scim/v2/Users`). Quien entra a un grupo que ya
//! comparte recursos queda pendiente hasta que un manager complete sus sobres
//! (#54); las salidas se aplican en el acto (con revocación de lo heredado).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::audit::models::{AuditEventType, EventoAuditoria};
use crate::eventos::DomainEvent;
use crate::groups::repository::{GroupMemberRepository, GroupRepository};
use crate::resources::repository::PermissionRepository;
use crate::state::AppState;

use super::extractor::ScimAuth;

const SCHEMA_GRUPO: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const SCHEMA_LISTA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";

fn error(status: StatusCode, detalle: &str) -> Response {
    (
        status,
        Json(
            json!({ "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"], "status": status.as_u16().to_string(), "detail": detalle }),
        ),
    )
        .into_response()
}

fn auditar(state: &AppState, group_id: Uuid, accion: &str) {
    let _ = state.eventos.send(DomainEvent::Auditoria(
        EventoAuditoria::nuevo(AuditEventType::ScimGroupChanged, None)
            .con_sujeto("group", group_id)
            .con_metadata(json!({ "accion": accion })),
    ));
}

/// El grupo `id` si está vinculado a SCIM (y no borrado).
async fn grupo_scim(state: &AppState, id: Uuid) -> Option<(String, Vec<Uuid>)> {
    let nombre: Option<String> = sqlx::query_scalar(
        "select g.name from groups g join group_external_links l on l.group_id = g.id and l.source = 'scim'
          where g.id = $1 and g.deleted_at is null",
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .ok()
    .flatten();
    let nombre = nombre?;
    let miembros: Vec<Uuid> = sqlx::query_scalar("select user_id from group_members where group_id = $1 order by user_id")
        .bind(id)
        .fetch_all(&state.pool)
        .await
        .unwrap_or_default();
    Some((nombre, miembros))
}

fn a_json(id: Uuid, nombre: &str, miembros: &[Uuid]) -> Value {
    json!({
        "schemas": [SCHEMA_GRUPO],
        "id": id,
        "displayName": nombre,
        "members": miembros.iter().map(|m| json!({ "value": m })).collect::<Vec<_>>(),
        "meta": { "resourceType": "Group" },
    })
}

fn ids_de(miembros: Option<&Value>) -> Vec<Uuid> {
    miembros
        .and_then(Value::as_array)
        .map(|v| {
            v.iter()
                .filter_map(|m| m.get("value").and_then(Value::as_str))
                .filter_map(|s| s.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

async fn agregar(state: &AppState, group_id: Uuid, usuarios: &[Uuid]) {
    for u in usuarios {
        // Sólo cuentas que existen: un id desconocido se ignora (lo dice el log).
        let existe: bool = sqlx::query_scalar("select exists(select 1 from users where id = $1 and deleted_at is null)")
            .bind(u)
            .fetch_one(&state.pool)
            .await
            .unwrap_or(false);
        if !existe {
            tracing::warn!(user_id = %u, "SCIM: miembro desconocido, se ignora");
            continue;
        }
        if let Err(e) = state.grupos.agregar_desde_directorio(group_id, *u).await {
            tracing::warn!(error = %e, "SCIM: no se pudo agregar el miembro");
        }
    }
}

async fn quitar(state: &AppState, group_id: Uuid, usuarios: &[Uuid]) {
    let recursos = state.permisos.recursos_por_grantee("group", group_id).await.unwrap_or_default();
    for u in usuarios {
        if let Err(e) = state.miembros_de_grupo.quitar(group_id, *u, &recursos).await {
            tracing::warn!(error = %e, "SCIM: no se pudo quitar el miembro");
        }
    }
}

async fn reemplazar_miembros(state: &AppState, group_id: Uuid, nuevos: &[Uuid]) {
    let actuales = grupo_scim(state, group_id).await.map(|(_, m)| m).unwrap_or_default();
    let salen: Vec<Uuid> = actuales.iter().filter(|m| !nuevos.contains(m)).copied().collect();
    let entran: Vec<Uuid> = nuevos.iter().filter(|m| !actuales.contains(m)).copied().collect();
    quitar(state, group_id, &salen).await;
    agregar(state, group_id, &entran).await;
}

fn nombre_valido(v: Option<&Value>) -> Option<String> {
    let n: String = v?.as_str()?.chars().filter(|c| !c.is_control()).take(100).collect();
    let n = n.trim().to_string();
    (!n.is_empty()).then_some(n)
}

/// `POST /scim/v2/Groups`.
pub async fn crear(State(state): State<AppState>, _auth: ScimAuth, Json(req): Json<Value>) -> Response {
    let Some(nombre) = nombre_valido(req.get("displayName")) else {
        return error(StatusCode::BAD_REQUEST, "displayName es obligatorio");
    };
    let externo = req
        .get("externalId")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::now_v7().to_string());
    let id = match state.grupos.resolver_vinculado("scim", &externo, &nombre).await {
        Ok(id) => id,
        Err(e) => {
            tracing::error!(error = %e, "SCIM: no se pudo crear el grupo");
            return error(StatusCode::INTERNAL_SERVER_ERROR, "no se pudo crear el grupo");
        }
    };
    agregar(&state, id, &ids_de(req.get("members"))).await;
    auditar(&state, id, "crear");
    let (n, m) = grupo_scim(&state, id).await.unwrap_or((nombre, vec![]));
    (StatusCode::CREATED, Json(a_json(id, &n, &m))).into_response()
}

#[derive(serde::Deserialize)]
pub struct Filtro {
    filter: Option<String>,
}

/// `GET /scim/v2/Groups` (con `filter=displayName eq "…"`).
pub async fn listar(State(state): State<AppState>, _auth: ScimAuth, Query(q): Query<Filtro>) -> Response {
    let nombre = q.filter.as_deref().and_then(|f| {
        let (campo, resto) = f.split_once(" eq ")?;
        (campo.trim().eq_ignore_ascii_case("displayName")).then(|| resto.trim().trim_matches('"').to_string())
    });
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "select g.id from groups g join group_external_links l on l.group_id = g.id and l.source = 'scim'
          where g.deleted_at is null and ($1::text is null or g.name = $1) order by g.name",
    )
    .bind(nombre)
    .fetch_all(&state.pool)
    .await
    .unwrap_or_default();
    let mut recursos = Vec::new();
    for id in &ids {
        if let Some((n, m)) = grupo_scim(&state, *id).await {
            recursos.push(a_json(*id, &n, &m));
        }
    }
    Json(json!({ "schemas": [SCHEMA_LISTA], "totalResults": recursos.len(), "startIndex": 1, "itemsPerPage": recursos.len(), "Resources": recursos }))
        .into_response()
}

/// `GET /scim/v2/Groups/{id}`.
pub async fn obtener(State(state): State<AppState>, _auth: ScimAuth, Path(id): Path<Uuid>) -> Response {
    match grupo_scim(&state, id).await {
        Some((n, m)) => Json(a_json(id, &n, &m)).into_response(),
        None => error(StatusCode::NOT_FOUND, "grupo inexistente"),
    }
}

/// `PUT /scim/v2/Groups/{id}`: reemplaza nombre y miembros.
pub async fn reemplazar(State(state): State<AppState>, _auth: ScimAuth, Path(id): Path<Uuid>, Json(req): Json<Value>) -> Response {
    if grupo_scim(&state, id).await.is_none() {
        return error(StatusCode::NOT_FOUND, "grupo inexistente");
    }
    if let Some(n) = nombre_valido(req.get("displayName")) {
        let _ = sqlx::query("update groups set name = $2 where id = $1")
            .bind(id)
            .bind(&n)
            .execute(&state.pool)
            .await;
    }
    reemplazar_miembros(&state, id, &ids_de(req.get("members"))).await;
    auditar(&state, id, "reemplazar");
    obtener(State(state), _auth, Path(id)).await
}

/// `PATCH /scim/v2/Groups/{id}`: `Operations` con `add`/`remove`/`replace`
/// sobre `members` (también `members[value eq "id"]`) y `displayName`.
pub async fn patch(State(state): State<AppState>, auth: ScimAuth, Path(id): Path<Uuid>, Json(req): Json<Value>) -> Response {
    if grupo_scim(&state, id).await.is_none() {
        return error(StatusCode::NOT_FOUND, "grupo inexistente");
    }
    for op in req.get("Operations").and_then(Value::as_array).cloned().unwrap_or_default() {
        let tipo = op.get("op").and_then(Value::as_str).unwrap_or("").to_lowercase();
        let ruta = op.get("path").and_then(Value::as_str).unwrap_or("");
        let valor = op.get("value");
        if ruta.eq_ignore_ascii_case("displayName") || (ruta.is_empty() && valor.and_then(|v| v.get("displayName")).is_some()) {
            let n = if ruta.is_empty() {
                valor.and_then(|v| v.get("displayName"))
            } else {
                valor
            };
            if let Some(n) = nombre_valido(n) {
                let _ = sqlx::query("update groups set name = $2 where id = $1")
                    .bind(id)
                    .bind(&n)
                    .execute(&state.pool)
                    .await;
            }
            continue;
        }
        if !ruta.to_lowercase().starts_with("members") {
            continue;
        }
        // `members[value eq "uuid"]` (forma de Entra para quitar uno).
        let en_ruta: Vec<Uuid> = ruta.split('"').nth(1).and_then(|s| s.parse().ok()).into_iter().collect();
        let en_valor = ids_de(valor);
        match tipo.as_str() {
            "add" => agregar(&state, id, &en_valor).await,
            "remove" => quitar(&state, id, if en_ruta.is_empty() { &en_valor } else { &en_ruta }).await,
            "replace" => reemplazar_miembros(&state, id, &en_valor).await,
            _ => return error(StatusCode::BAD_REQUEST, "op desconocida"),
        }
    }
    auditar(&state, id, "patch");
    obtener(State(state), auth, Path(id)).await
}

/// `DELETE /scim/v2/Groups/{id}`: borrado lógico (como el resto de Ellkan).
pub async fn eliminar(State(state): State<AppState>, _auth: ScimAuth, Path(id): Path<Uuid>) -> Response {
    let Some((_, miembros)) = grupo_scim(&state, id).await else {
        return error(StatusCode::NOT_FOUND, "grupo inexistente");
    };
    quitar(&state, id, &miembros).await;
    if let Err(e) = state.grupos.eliminar(id).await {
        tracing::error!(error = %e, "SCIM: no se pudo borrar el grupo");
        return error(StatusCode::INTERNAL_SERVER_ERROR, "no se pudo borrar el grupo");
    }
    auditar(&state, id, "eliminar");
    StatusCode::NO_CONTENT.into_response()
}
