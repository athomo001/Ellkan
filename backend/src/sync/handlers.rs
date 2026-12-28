// Autor: Athan Espinoza

//! `GET /sync?since=<cursor>` (F-47) — un solo endpoint de agregación,
//! sin capa de Service propia: no hay ninguna regla de negocio nueva acá,
//! sólo consultas de "qué cambió" contra repos que ya existen (mismo
//! criterio que `system_status::handlers`, que tampoco tiene Service).
//!
//! **Gap conocido, aceptado en esta primera versión**: no cubre
//! `resource_tags` (aplicar/quitar un tag de un recurso no toca ningún
//! timestamp hoy — ni `resources.updated_at` ni nada en `resource_tags`
//! en sí). Un cliente que sólo aplicó/quitó tags desde el último sync no
//! se entera hasta el próximo cambio real de ese recurso, o un sync
//! completo (`since` ausente). No es pérdida de datos — la asociación
//! sigue viva en el servidor — sólo un retraso de propagación. Iterar acá
//! si aparece necesidad real, mismo criterio que spec/13 §7 ya documenta
//! para el merge de conflictos ("primera versión: sólo este caso").

use std::collections::HashSet;

use axum::Json;
use axum::extract::{Query, State};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::auth::extractor::AuthenticatedUser;
use crate::b64;
use crate::error::{ApiError, DomainError};
use crate::folders::repository::{FolderItemRepository, FolderRepository};
use crate::resources::repository::ResourceRepository;
use crate::state::AppState;
use crate::tags::repository::TagRepository;

use super::dto::{SyncFolderItem, SyncQuery, SyncResourceItem, SyncResponse, SyncSecretItem, SyncTagItem};
use super::repository::{RecursoCambiado, ids_revocados, recursos_cambiados};

const LIMITE_MAXIMO: i64 = 1000;

fn recurso_a_item(r: RecursoCambiado) -> SyncResourceItem {
    let secret = match (r.sealed_dek, r.secret_ciphertext, r.secret_nonce) {
        (Some(dek), Some(ciphertext), Some(nonce)) => Some(SyncSecretItem {
            sealed_dek_b64: b64::encode(&dek),
            secret_ciphertext_b64: b64::encode(&ciphertext),
            secret_nonce_b64: b64::encode(&nonce),
        }),
        _ => None,
    };
    SyncResourceItem {
        id: r.id,
        deleted: false,
        resource_type_slug: r.slug,
        metadata_ciphertext_b64: Some(b64::encode(&r.metadata_ciphertext)),
        metadata_nonce_b64: Some(b64::encode(&r.metadata_nonce)),
        created_by: r.created_by,
        created_at: Some(r.created_at),
        updated_at: Some(r.updated_at),
        metadata_key_type: Some(r.metadata_key_type),
        metadata_key_id: r.metadata_key_id,
        folder_id: r.folder_id,
        secret,
    }
}

/// `deleted: true` — borrado o acceso revocado: el cliente elimina su copia.
fn tombstone(id: Uuid) -> SyncResourceItem {
    SyncResourceItem {
        id,
        deleted: true,
        resource_type_slug: None,
        metadata_ciphertext_b64: None,
        metadata_nonce_b64: None,
        created_by: None,
        created_at: None,
        updated_at: None,
        metadata_key_type: None,
        metadata_key_id: None,
        folder_id: None,
        secret: None,
    }
}

pub async fn sync(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Query(q): Query<SyncQuery>,
) -> Result<Json<SyncResponse>, ApiError> {
    let user_id = auth.user_id;
    let desde = q.since.unwrap_or(OffsetDateTime::UNIX_EPOCH);
    // Fijado ANTES de consultar (no el máximo `updated_at` que se termine
    // viendo): un cambio que llegue a mitad de esta función nunca se
    // pierde — en el peor caso vuelve a aparecer en el próximo pull.
    let cursor = OffsetDateTime::now_utc();

    // --- resources: se pide una fila de más para saber si queda otra página ---
    let limite = q.limit.map(|l| l.clamp(1, LIMITE_MAXIMO));
    let mut cambiados = recursos_cambiados(&state.pool, user_id, desde, q.after, limite.map(|l| l + 1))
        .await
        .map_err(DomainError::from)?;
    let mut next_after = None;
    if let Some(l) = limite
        && cambiados.len() as i64 > l
    {
        cambiados.truncate(l as usize);
        next_after = cambiados.last().map(|r| r.id);
    }
    let mut resources: Vec<SyncResourceItem> = cambiados.into_iter().map(recurso_a_item).collect();

    // Borrados, revocaciones, carpetas y tags van sólo en la primera página.
    if q.after.is_some() {
        return Ok(Json(SyncResponse { cursor, resources, folders: Vec::new(), tags: Vec::new(), next_after }));
    }

    let mut eliminados: HashSet<Uuid> = state
        .recursos
        .ids_eliminados_desde(user_id, desde)
        .await
        .map_err(DomainError::from)?
        .into_iter()
        .collect();
    eliminados.extend(ids_revocados(&state.pool, user_id, desde).await.map_err(DomainError::from)?);
    resources.extend(eliminados.into_iter().map(tombstone));

    // --- folders ---
    let mut folders = Vec::new();
    for n in state.items_de_carpeta.cambios_desde(user_id, desde).await.map_err(DomainError::from)? {
        folders.push(SyncFolderItem {
            folder_id: n.folder_id,
            deleted: false,
            parent_folder_id: n.parent_folder_id,
            name_ciphertext_b64: Some(b64::encode(&n.name_ciphertext)),
            name_nonce_b64: Some(b64::encode(&n.name_nonce)),
        });
    }
    for id in state.carpetas.ids_eliminadas_desde(desde).await.map_err(DomainError::from)? {
        folders.push(SyncFolderItem {
            folder_id: id,
            deleted: true,
            parent_folder_id: None,
            name_ciphertext_b64: None,
            name_nonce_b64: None,
        });
    }

    // --- tags ---
    let mut tags = Vec::new();
    for t in state.tags.cambios_desde(user_id, desde).await.map_err(DomainError::from)? {
        tags.push(SyncTagItem {
            id: t.id,
            deleted: false,
            name: Some(t.name),
            is_shared: Some(t.is_shared),
            created_by: t.created_by,
        });
    }
    for id in state.tags.ids_eliminados_desde(user_id, desde).await.map_err(DomainError::from)? {
        tags.push(SyncTagItem { id, deleted: true, name: None, is_shared: None, created_by: None });
    }

    Ok(Json(SyncResponse { cursor, resources, folders, tags, next_after }))
}
