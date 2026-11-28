// Autor: Athan Espinoza

//! spec/15 §7 (pendiente #56): TTL sin conexión de las apps de escritorio
//! vinculadas. El servidor sólo guarda y entrega el número; quien lo aplica
//! es la app (`frontend/src/lib/sync/sinConexion.ts`): pasado ese tiempo sin
//! poder comprobar la cuenta contra el servidor, no deja usar la bóveda
//! local hasta volver a conectarse.

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};

use crate::audit::models::{AuditEventType, EventoAuditoria};
use crate::auth::extractor::{AdminUser, AuthenticatedUser};
use crate::error::{ApiError, DomainError, RepoError};
use crate::eventos::DomainEvent;
use crate::state::AppState;

#[derive(Debug, Serialize, Deserialize)]
pub struct PoliticaSinConexion {
    /// Horas (1–8760); `null` = sin límite.
    pub offline_max_hours: Option<i32>,
}

async fn leer(state: &AppState) -> Result<PoliticaSinConexion, ApiError> {
    let horas = sqlx::query_scalar!(r#"select offline_max_hours from organizations where id = 1"#)
        .fetch_one(&state.pool)
        .await
        .map_err(|e| DomainError::Interno(RepoError::Database(e)))?;
    Ok(PoliticaSinConexion { offline_max_hours: horas })
}

/// `GET /offline-policy` — cualquier sesión: la app la pide al conectarse.
pub async fn obtener(State(state): State<AppState>, _user: AuthenticatedUser) -> Result<Json<PoliticaSinConexion>, ApiError> {
    Ok(Json(leer(&state).await?))
}

/// `GET /admin/offline-policy`.
pub async fn obtener_admin(State(state): State<AppState>, _admin: AdminUser) -> Result<Json<PoliticaSinConexion>, ApiError> {
    Ok(Json(leer(&state).await?))
}

/// `PUT /admin/offline-policy`.
pub async fn actualizar(
    State(state): State<AppState>,
    admin: AdminUser,
    Json(req): Json<PoliticaSinConexion>,
) -> Result<Json<PoliticaSinConexion>, ApiError> {
    if req.offline_max_hours.is_some_and(|h| !(1..=8760).contains(&h)) {
        return Err(DomainError::ValidacionInvalida("offline_max_hours debe estar entre 1 y 8760 (o vacío: sin límite)".into()).into());
    }
    sqlx::query!(r#"update organizations set offline_max_hours = $1 where id = 1"#, req.offline_max_hours)
        .execute(&state.pool)
        .await
        .map_err(|e| DomainError::Interno(RepoError::Database(e)))?;
    let _ = state.eventos.send(DomainEvent::Auditoria(
        EventoAuditoria::nuevo(AuditEventType::OfflinePolicyUpdated, Some(admin.user_id))
            .con_metadata(serde_json::json!({ "offline_max_hours": req.offline_max_hours })),
    ));
    Ok(Json(req))
}
