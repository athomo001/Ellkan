// Autor: Athan Espinoza

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue};
use uuid::Uuid;

use crate::auth::extractor::AuthenticatedUser;
use crate::b64;
use crate::error::{ApiError, DomainError};
use crate::folders::repository::{FolderItemRepository, FolderRepository};
use crate::folders::service::FolderService;
use crate::state::AppState;
use crate::tags::service::TagService;
use crate::validacion;

use super::dto::{
    ActualizarRecursoRequest, CambiarNivelRequest, CambiarTipoRecursoRequest, CompartirLoteItemResultado, CompartirLoteRequest,
    CompartirLoteResponse, CompartirRequest, CrearRecursoRequest, DestinatarioResponse, ListarQuery, MAX_PAGINA_RECURSOS,
    MoverRecursoRequest, PermisoGranteeResponse, RecursoResponse, RekeyMetadataRequest, SecretoResponse, TotpResponse,
};
use super::models::{EnvelopeInput, NivelPermiso};
use super::repository::ResourceTypeRepository;
use super::service::ResourceService;

type Servicio<'a> = ResourceService<
    'a,
    super::repository::PgResourceRepository,
    super::repository::PgSecretEnvelopeRepository,
    super::repository::PgPermissionRepository,
    super::repository::PgResourceTypeRepository,
    crate::folders::repository::PgFolderItemRepository,
    crate::groups::repository::PgGroupMemberRepository,
    crate::admin::repository::PgRoleRepository,
>;

fn servicio(state: &AppState) -> Servicio<'_> {
    ResourceService {
        recursos: &state.recursos,
        envolturas: &state.envolturas,
        permisos: &state.permisos,
        tipos_recurso: &state.tipos_recurso,
        items: &state.items_de_carpeta,
        grupos: &state.miembros_de_grupo,
        roles: &state.roles,
        eventos: state.eventos.clone(),
    }
}

fn a_response(recurso: super::models::Resource, resource_type_slug: String, puede_borrar: bool) -> RecursoResponse {
    RecursoResponse {
        id: recurso.id,
        resource_type_id: recurso.resource_type_id,
        resource_type_slug,
        metadata_ciphertext_b64: b64::encode(&recurso.metadata_ciphertext),
        metadata_nonce_b64: b64::encode(&recurso.metadata_nonce),
        created_by: recurso.created_by,
        created_at: recurso.created_at,
        updated_at: recurso.updated_at,
        metadata_key_type: recurso.metadata_key_type,
        metadata_key_id: recurso.metadata_key_id,
        folder_id: None,
        puede_borrar,
        own_sealed_dek_b64: None,
    }
}

pub async fn crear(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Json(req): Json<CrearRecursoRequest>,
) -> Result<Json<RecursoResponse>, ApiError> {
    let resource_type_id = state
        .tipos_recurso
        .id_por_slug(&req.resource_type_slug)
        .await
        .map_err(DomainError::from)?
        .ok_or_else(|| DomainError::ValidacionInvalida("resource_type_slug desconocido".into()))?;

    let metadata_ciphertext = validacion::b64_acotado(&req.metadata_ciphertext_b64, "metadata_ciphertext_b64", validacion::MAX_METADATA)?;
    let metadata_nonce = validacion::b64_exacto(&req.metadata_nonce_b64, "metadata_nonce_b64", validacion::LARGO_NONCE)?;
    let sealed_dek = validacion::b64_exacto(&req.sealed_dek_b64, "sealed_dek_b64", validacion::LARGO_CLAVE_SELLADA)?;
    let secret_ciphertext = validacion::b64_acotado(&req.secret_ciphertext_b64, "secret_ciphertext_b64", validacion::MAX_SECRETO)?;
    let secret_nonce = validacion::b64_exacto(&req.secret_nonce_b64, "secret_nonce_b64", validacion::LARGO_NONCE)?;

    // El servidor rechaza un blob de metadata cuya envoltura no corresponda
    // a una clave declarada activa (F-06, criterio de aceptación literal) —
    // se valida acá, antes de tocar la fila de `resources`.
    if let Some(metadata_key_id) = req.metadata_key_id {
        use crate::metadata::repository::MetadataKeyRepository;
        let clave = state
            .claves_metadata
            .buscar(metadata_key_id)
            .await
            .map_err(DomainError::from)?
            .ok_or_else(|| DomainError::ValidacionInvalida("metadata_key_id no existe".into()))?;
        if clave.expired_at.is_some() {
            return Err(DomainError::ValidacionInvalida("metadata_key_id no está activa".into()).into());
        }
    }

    let recurso = servicio(&state)
        .crear(
            req.id,
            resource_type_id,
            &metadata_ciphertext,
            &metadata_nonce,
            auth.user_id,
            &sealed_dek,
            &secret_ciphertext,
            &secret_nonce,
            req.metadata_key_id,
        )
        .await?;

    Ok(Json(a_response(recurso, req.resource_type_slug, true)))
}

pub async fn listar(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Query(q): Query<ListarQuery>,
) -> Result<(HeaderMap, Json<Vec<RecursoResponse>>), ApiError> {
    // QA-12: paginación opcional por keyset sobre `id`. Sin filtros, la
    // página sale de la base (`limit + 1` filas: la de más sólo dice que hay
    // otra página). Con `tag_id`/`folder_id` se pagina la lista ya filtrada.
    // El cliente se guía por la cabecera, nunca por el largo de la página.
    let limite = match q.limit {
        None => None,
        Some(n) if (1..=MAX_PAGINA_RECURSOS).contains(&n) => Some(n as usize),
        Some(_) => {
            return Err(DomainError::ValidacionInvalida(format!("limit debe estar entre 1 y {MAX_PAGINA_RECURSOS}")).into());
        }
    };
    let pagina_en_la_base = limite.is_some() && q.tag_id.is_none() && q.folder_id.is_none();
    let recursos = match limite {
        Some(n) if pagina_en_la_base => servicio(&state).listar_visibles_pagina(auth.user_id, q.after, n as i64 + 1).await?,
        _ => servicio(&state).listar_visibles(auth.user_id).await?,
    };

    let recursos = match q.tag_id {
        None => recursos,
        Some(tag_id) => {
            let ids_con_tag = TagService { tags: &state.tags, permisos: &state.permisos }
                .recursos_por_tag(auth.user_id, tag_id)
                .await?;
            let ids_con_tag: std::collections::HashSet<Uuid> = ids_con_tag.into_iter().collect();
            recursos.into_iter().filter(|r| ids_con_tag.contains(&r.id)).collect()
        }
    };

    // F-11: siempre se calcula (no sólo cuando `folder_id` filtra) — la UI
    // necesita saber en qué carpeta está cada recurso para mostrarlo/mover
    // sin una consulta aparte por fila.
    let posiciones = state.items_de_carpeta.posiciones_de_recursos(auth.user_id).await.map_err(DomainError::from)?;
    let slugs = state.tipos_recurso.mapa_id_a_slug().await.map_err(DomainError::from)?;
    // Una consulta para todas las DEK propias (ver `sealed_deks_de`). Sólo
    // se adjunta a recursos que ya pasaron el filtro de visibilidad.
    let deks_propias = state.envolturas.sealed_deks_de(auth.user_id).await.map_err(DomainError::from)?;

    // QA-12: `puede_borrar` de todo el listado en una cantidad fija de
    // queries (antes eran 3–5 por recurso).
    let ids: Vec<Uuid> = recursos.iter().map(|r| r.id).collect();
    let borrables = servicio(&state).puede_borrar_lote(auth.user_id, &ids).await?;
    let mut respuesta = Vec::with_capacity(recursos.len());
    for r in recursos {
        let slug = slugs.get(&r.resource_type_id).cloned().unwrap_or_default();
        let puede_borrar = borrables.contains(&r.id);
        let mut resp = a_response(r, slug, puede_borrar);
        resp.folder_id = posiciones.get(&resp.id).copied();
        resp.own_sealed_dek_b64 = deks_propias.get(&resp.id).map(|d| b64::encode(d));
        respuesta.push(resp);
    }
    let recursos = respuesta;

    let recursos = match q.folder_id {
        None => recursos,
        Some(folder_id) => {
            let carpetas_validas: std::collections::HashSet<Uuid> = if q.incluir_subcarpetas {
                let mut set: std::collections::HashSet<Uuid> = state
                    .carpetas
                    .descendientes_de(auth.user_id, folder_id)
                    .await
                    .map_err(DomainError::from)?
                    .into_iter()
                    .collect();
                set.insert(folder_id);
                set
            } else {
                std::iter::once(folder_id).collect()
            };
            recursos
                .into_iter()
                .filter(|r| r.folder_id.is_some_and(|f| carpetas_validas.contains(&f)))
                .collect()
        }
    };

    let mut cabeceras = HeaderMap::new();
    let Some(limite) = limite else {
        return Ok((cabeceras, Json(recursos)));
    };
    let mut recursos = recursos;
    if !pagina_en_la_base {
        recursos.sort_by_key(|r| r.id);
        recursos.retain(|r| q.after.is_none_or(|despues| r.id > despues));
    }
    if recursos.len() > limite {
        recursos.truncate(limite);
        if let Some(ultimo) = recursos.last() {
            let valor = HeaderValue::from_str(&ultimo.id.to_string()).expect("un UUID es un valor de cabecera válido");
            cabeceras.insert(CABECERA_CURSOR, valor);
        }
    }
    Ok((cabeceras, Json(recursos)))
}

/// QA-12: cursor de la página siguiente de `GET /resources?limit=`; si no
/// viene, no hay más.
const CABECERA_CURSOR: &str = "x-ellkan-next-cursor";

pub async fn obtener(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(resource_id): Path<Uuid>,
) -> Result<Json<RecursoResponse>, ApiError> {
    let servicio_recursos = servicio(&state);
    let recurso = servicio_recursos.obtener(resource_id, auth.user_id).await?;
    let slug = state
        .tipos_recurso
        .mapa_id_a_slug()
        .await
        .map_err(DomainError::from)?
        .get(&recurso.resource_type_id)
        .cloned()
        .unwrap_or_default();
    let puede_borrar = servicio_recursos.puede_borrar(recurso.id, auth.user_id).await?;
    Ok(Json(a_response(recurso, slug, puede_borrar)))
}

pub async fn obtener_secreto(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(resource_id): Path<Uuid>,
) -> Result<Json<SecretoResponse>, ApiError> {
    let envelope = servicio(&state).obtener_secreto(resource_id, auth.user_id).await?;
    Ok(Json(SecretoResponse {
        sealed_dek_b64: b64::encode(&envelope.sealed_dek),
        secret_ciphertext_b64: b64::encode(&envelope.secret_ciphertext),
        secret_nonce_b64: b64::encode(&envelope.secret_nonce),
    }))
}

fn nivel_de(level: Option<&str>) -> Result<NivelPermiso, DomainError> {
    match level {
        None | Some("read") => Ok(NivelPermiso::Read),
        Some("update") => Ok(NivelPermiso::Update),
        Some("owner") => Ok(NivelPermiso::Owner),
        Some(_) => Err(DomainError::ValidacionInvalida("level inválido".into())),
    }
}

pub async fn compartir(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(resource_id): Path<Uuid>,
    Json(req): Json<CompartirRequest>,
) -> Result<(), ApiError> {
    let sealed_dek = validacion::b64_exacto(&req.sealed_dek_b64, "sealed_dek_b64", validacion::LARGO_CLAVE_SELLADA)?;
    let secret_ciphertext = validacion::b64_acotado(&req.secret_ciphertext_b64, "secret_ciphertext_b64", validacion::MAX_SECRETO)?;
    let secret_nonce = validacion::b64_exacto(&req.secret_nonce_b64, "secret_nonce_b64", validacion::LARGO_NONCE)?;
    let nivel = nivel_de(req.level.as_deref())?;

    servicio(&state)
        .compartir(
            resource_id,
            auth.user_id,
            req.recipient_user_id,
            &sealed_dek,
            &secret_ciphertext,
            &secret_nonce,
            nivel,
        )
        .await?;

    Ok(())
}

/// `POST /resources/share-bulk` (módulo 3) — el cliente ya resolvió N×M
/// sellados client-side (uno por par recurso×destinatario); acá sólo se
/// aplican en loop. Un ítem con `level`/base64 inválido, o que el caller no
/// pueda compartir, queda registrado en `resultados` con su propio error
/// — nunca aborta el resto del lote.
pub async fn compartir_lote(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Json(req): Json<CompartirLoteRequest>,
) -> Result<Json<CompartirLoteResponse>, ApiError> {
    let mut validos = Vec::with_capacity(req.items.len());
    let mut resultados = Vec::new();

    for item in req.items {
        let decodificado = (|| -> Result<_, DomainError> {
            let sealed_dek = validacion::b64_exacto(&item.sealed_dek_b64, "sealed_dek_b64", validacion::LARGO_CLAVE_SELLADA)?;
            let secret_ciphertext = validacion::b64_acotado(&item.secret_ciphertext_b64, "secret_ciphertext_b64", validacion::MAX_SECRETO)?;
            let secret_nonce = validacion::b64_exacto(&item.secret_nonce_b64, "secret_nonce_b64", validacion::LARGO_NONCE)?;
            let nivel = nivel_de(item.level.as_deref())?;
            Ok((sealed_dek, secret_ciphertext, secret_nonce, nivel))
        })();

        match decodificado {
            Ok((sealed_dek, secret_ciphertext, secret_nonce, nivel)) => {
                validos.push(super::service::ItemCompartirLote {
                    resource_id: item.resource_id,
                    recipient_id: item.recipient_user_id,
                    sealed_dek,
                    secret_ciphertext,
                    secret_nonce,
                    nivel,
                });
            }
            Err(e) => resultados.push(CompartirLoteItemResultado {
                resource_id: item.resource_id,
                recipient_user_id: item.recipient_user_id,
                error: Some(e.to_string()),
            }),
        }
    }

    let aplicados = servicio(&state).compartir_lote(auth.user_id, validos).await;
    resultados.extend(aplicados.into_iter().map(|(resource_id, recipient_user_id, error)| CompartirLoteItemResultado {
        resource_id,
        recipient_user_id,
        error,
    }));

    Ok(Json(CompartirLoteResponse { resultados }))
}

/// `GET /resources/{id}/permissions` — quién tiene acceso y en qué nivel.
pub async fn listar_permisos(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(resource_id): Path<Uuid>,
) -> Result<Json<Vec<PermisoGranteeResponse>>, ApiError> {
    let grantees = servicio(&state).listar_permisos(resource_id, auth.user_id).await?;
    Ok(Json(
        grantees
            .into_iter()
            .map(|g| PermisoGranteeResponse {
                grantee_type: g.grantee_type,
                grantee_id: g.grantee_id,
                level: g.level,
                label: g.label,
            })
            .collect(),
    ))
}

/// `PUT /resources/{id}/permissions/{grantee_type}/{grantee_id}` — sólo
/// cambia el nivel, no toca ninguna crypto.
pub async fn cambiar_nivel_permiso(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path((resource_id, grantee_type, grantee_id)): Path<(Uuid, String, Uuid)>,
    Json(req): Json<CambiarNivelRequest>,
) -> Result<(), ApiError> {
    let nivel = match req.level.as_str() {
        "read" => NivelPermiso::Read,
        "update" => NivelPermiso::Update,
        "owner" => NivelPermiso::Owner,
        _ => return Err(DomainError::ValidacionInvalida("level inválido".into()).into()),
    };
    servicio(&state).cambiar_nivel(resource_id, auth.user_id, &grantee_type, grantee_id, nivel).await?;
    Ok(())
}

/// `DELETE /resources/{id}/permissions/{grantee_type}/{grantee_id}` — revoca acceso.
pub async fn revocar_permiso(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path((resource_id, grantee_type, grantee_id)): Path<(Uuid, String, Uuid)>,
) -> Result<(), ApiError> {
    servicio(&state).revocar_permiso(resource_id, auth.user_id, &grantee_type, grantee_id).await?;
    Ok(())
}

pub async fn totp(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(resource_id): Path<Uuid>,
) -> Result<Json<TotpResponse>, ApiError> {
    let tiene_totp = servicio(&state).tiene_totp(resource_id, auth.user_id).await?;
    Ok(Json(TotpResponse { tiene_totp }))
}

pub async fn rekey_metadata(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(resource_id): Path<Uuid>,
    Json(req): Json<RekeyMetadataRequest>,
) -> Result<(), ApiError> {
    let metadata_ciphertext = validacion::b64_acotado(&req.metadata_ciphertext_b64, "metadata_ciphertext_b64", validacion::MAX_METADATA)?;
    let metadata_nonce = validacion::b64_exacto(&req.metadata_nonce_b64, "metadata_nonce_b64", validacion::LARGO_NONCE)?;

    servicio(&state)
        .rekey_metadata(
            resource_id,
            auth.user_id,
            req.expected_current_metadata_key_id,
            req.new_metadata_key_id,
            &metadata_ciphertext,
            &metadata_nonce,
        )
        .await?;

    Ok(())
}

/// `GET /resources/{id}/recipients` (F-07).
pub async fn recipients(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(resource_id): Path<Uuid>,
) -> Result<Json<Vec<DestinatarioResponse>>, ApiError> {
    let destinatarios = servicio(&state).listar_destinatarios(resource_id, auth.user_id).await?;
    Ok(Json(
        destinatarios
            .into_iter()
            .map(|d| DestinatarioResponse { user_id: d.user_id, public_key_x25519_b64: b64::encode(&d.public_key_x25519) })
            .collect(),
    ))
}

/// `PUT /resources/{id}` (F-07) — concurrencia optimista real vía
/// `If-Match`, no un detalle cosmético: sin header, o con un valor que no
/// coincide con el `updated_at` actual, se rechaza antes de tocar nada.
pub async fn actualizar(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(resource_id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<ActualizarRecursoRequest>,
) -> Result<Json<RecursoResponse>, ApiError> {
    let if_match = headers
        .get("if-match")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| DomainError::ValidacionInvalida("falta el header If-Match".into()))?;
    let expected_updated_at = time::OffsetDateTime::parse(if_match, &time::format_description::well_known::Rfc3339)
        .map_err(|_| DomainError::ValidacionInvalida("If-Match debe ser una fecha RFC3339 válida".into()))?;

    let metadata_ciphertext = validacion::b64_acotado(&req.metadata_ciphertext_b64, "metadata_ciphertext_b64", validacion::MAX_METADATA)?;
    let metadata_nonce = validacion::b64_exacto(&req.metadata_nonce_b64, "metadata_nonce_b64", validacion::LARGO_NONCE)?;

    let mut envelopes = Vec::with_capacity(req.envelopes.len());
    for e in req.envelopes {
        envelopes.push(EnvelopeInput {
            user_id: e.recipient_user_id,
            sealed_dek: validacion::b64_exacto(&e.sealed_dek_b64, "sealed_dek_b64", validacion::LARGO_CLAVE_SELLADA)?,
            secret_ciphertext: validacion::b64_acotado(&e.secret_ciphertext_b64, "secret_ciphertext_b64", validacion::MAX_SECRETO)?,
            secret_nonce: validacion::b64_exacto(&e.secret_nonce_b64, "secret_nonce_b64", validacion::LARGO_NONCE)?,
        });
    }

    let servicio_recursos = servicio(&state);
    let recurso = servicio_recursos
        .editar(resource_id, auth.user_id, expected_updated_at, &metadata_ciphertext, &metadata_nonce, envelopes)
        .await?;
    let slug = state
        .tipos_recurso
        .mapa_id_a_slug()
        .await
        .map_err(DomainError::from)?
        .get(&recurso.resource_type_id)
        .cloned()
        .unwrap_or_default();
    let puede_borrar = servicio_recursos.puede_borrar(recurso.id, auth.user_id).await?;

    Ok(Json(a_response(recurso, slug, puede_borrar)))
}

/// `PUT /resources/{id}/type` (2026-09-17) — ver `ResourceService::cambiar_tipo`.
pub async fn cambiar_tipo(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(resource_id): Path<Uuid>,
    Json(req): Json<CambiarTipoRecursoRequest>,
) -> Result<Json<RecursoResponse>, ApiError> {
    let servicio_recursos = servicio(&state);
    let recurso = servicio_recursos.cambiar_tipo(resource_id, auth.user_id, &req.resource_type_slug).await?;
    let puede_borrar = servicio_recursos.puede_borrar(recurso.id, auth.user_id).await?;
    Ok(Json(a_response(recurso, req.resource_type_slug, puede_borrar)))
}

/// `PUT /resources/{id}/move` (F-11) — la lógica vive en `FolderService`
/// (misma que mueve carpetas y comparte, ver `folders/service.rs`), este
/// handler sólo la construye con los repos de `AppState`.
pub async fn mover(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Path(resource_id): Path<Uuid>,
    Json(req): Json<MoverRecursoRequest>,
) -> Result<(), ApiError> {
    FolderService {
        carpetas: &state.carpetas,
        items: &state.items_de_carpeta,
        permisos: &state.permisos,
        grupos: &state.miembros_de_grupo,
        roles: &state.roles,
        eventos: state.eventos.clone(),
    }
    .mover_recurso(auth.user_id, resource_id, req.folder_id)
    .await?;
    Ok(())
}

/// `DELETE /resources/{id}` (2026-08-11, endpoint nuevo — antes no existía
/// ninguna forma de borrar un recurso real). Ver
/// `ResourceService::eliminar` para la regla de autorización (admin del
/// grupo dueño de la carpeta, u `owner` fuera de una carpeta de grupo).
pub async fn eliminar(State(state): State<AppState>, auth: AuthenticatedUser, Path(resource_id): Path<Uuid>) -> Result<(), ApiError> {
    servicio(&state).eliminar(resource_id, auth.user_id).await?;
    Ok(())
}

/// `POST /resources/{id}/leave` — ver `ResourceService::salir`.
pub async fn salir(State(state): State<AppState>, auth: AuthenticatedUser, Path(resource_id): Path<Uuid>) -> Result<(), ApiError> {
    servicio(&state).salir(resource_id, auth.user_id).await?;
    Ok(())
}
