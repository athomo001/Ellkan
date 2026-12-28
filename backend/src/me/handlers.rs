// Autor: Athan Espinoza

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;

use crate::admin::repository::RoleRepository;
use crate::auth::extractor::{AuthenticatedUser, SesionValida};
use crate::auth::models::PropositoSesion;
use crate::b64;
use crate::error::{ApiError, DomainError};
use crate::state::AppState;
use crate::validacion;

use super::dto::{
    ActualizarAvatarRequest, ActualizarPreferenciasRequest, CambiarPassphraseRequest, EnrolarClavesRequest, PerfilResponse,
    PreferenciasResponse,
};
use super::models::{Avatar, NuevaClavePrivada, Preferencias};
use super::repository::PgPreferenciasRepository;
use super::service::{AvatarService, CambiarPassphraseService, PerfilService, PreferenciasService, PruebaDePosesion, verificar_posesion};
use crate::password_policy::repository::PgPasswordPolicyRepository;

type Servicio<'a> = PreferenciasService<'a, PgPreferenciasRepository, PgPasswordPolicyRepository>;

fn servicio(state: &AppState) -> Servicio<'_> {
    PreferenciasService {
        preferencias: &state.preferencias_usuario,
        password_policy: &state.password_policy,
    }
}

fn a_response(p: Preferencias) -> PreferenciasResponse {
    PreferenciasResponse {
        locale: p.locale,
        theme: p.theme,
        clipboard_clear_minutes: p.clipboard_clear_minutes,
        auto_lock_minutes: p.auto_lock_minutes,
    }
}

pub async fn obtener(State(state): State<AppState>, user: AuthenticatedUser) -> Result<Json<PreferenciasResponse>, ApiError> {
    let p = servicio(&state).obtener(user.user_id).await?;
    Ok(Json(a_response(p)))
}

pub async fn actualizar(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<ActualizarPreferenciasRequest>,
) -> Result<Json<PreferenciasResponse>, ApiError> {
    let nueva = Preferencias {
        locale: req.locale,
        theme: req.theme,
        clipboard_clear_minutes: req.clipboard_clear_minutes,
        auto_lock_minutes: req.auto_lock_minutes,
    };
    let p = servicio(&state).actualizar(user.user_id, nueva).await?;
    Ok(Json(a_response(p)))
}

/// `GET /me` — perfil de sólo lectura (F-01, no estaba expuesto).
pub async fn perfil(State(state): State<AppState>, user: AuthenticatedUser) -> Result<Json<PerfilResponse>, ApiError> {
    let p = PerfilService { perfil: &state.preferencias_usuario }.obtener(user.user_id).await?;
    Ok(Json(PerfilResponse {
        id: user.user_id,
        email: p.email,
        display_name: p.display_name,
        role: p.role,
        created_at: p.created_at,
        updated_at: p.updated_at,
        keys_created_at: p.keys_created_at,
        needs_key_enrollment: p.necesita_enrolar_claves,
    }))
}

/// `POST /me/keys/enroll` (pendiente #133): primer acceso de una cuenta
/// creada por SSO. El navegador generó el par y selló la privada con la
/// contraseña que eligió el usuario; el servidor sólo lo guarda, una vez.
pub async fn enrolar_claves(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<EnrolarClavesRequest>,
) -> Result<StatusCode, ApiError> {
    let claves = super::models::ClavesIniciales {
        public_key_x25519: validacion::b64_exacto(&req.public_key_x25519_b64, "public_key_x25519_b64", validacion::LARGO_CLAVE_PUBLICA)?,
        public_key_ed25519: validacion::b64_exacto(&req.public_key_ed25519_b64, "public_key_ed25519_b64", validacion::LARGO_CLAVE_PUBLICA)?,
        encrypted_private_key_blob: validacion::b64_exacto(
            &req.encrypted_private_key_blob_b64,
            "encrypted_private_key_blob_b64",
            validacion::LARGO_BLOB_CLAVE_PRIVADA,
        )?,
        private_key_nonce: validacion::b64_exacto(&req.private_key_nonce_b64, "private_key_nonce_b64", validacion::LARGO_NONCE)?,
        kdf_salt: validacion::b64_exacto(&req.kdf_salt_b64, "kdf_salt_b64", validacion::LARGO_SAL_KDF)?,
        auth_key: validacion::sello_nuevo(&req.kdf_params, &req.auth_key_b64)?,
        kdf_params: req.kdf_params,
    };
    PerfilService { perfil: &state.preferencias_usuario }
        .enrolar_claves(user.user_id, user.session_id, &claves, &state.eventos)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /me/permissions` (módulo 1, matriz RBAC) — conjunto resuelto de
/// permisos del usuario actual, usado por el frontend para ocultar/mostrar
/// UI (`esAdmin` deja de resolverse con el hack de probar `/admin/roles` y
/// mirar si da 403).
pub async fn permisos(State(state): State<AppState>, user: AuthenticatedUser) -> Result<Json<Vec<String>>, ApiError> {
    Ok(Json(state.roles.permisos_de_usuario(user.user_id).await.map_err(DomainError::from)?))
}

/// `GET /me/groups` — hallazgo real de uso 2026-08-11: no había forma de
/// que un usuario viera en su propio perfil a qué grupos pertenece ni si
/// es admin de alguno.
pub async fn grupos(
    State(state): State<AppState>,
    user: AuthenticatedUser,
) -> Result<Json<Vec<super::dto::GrupoDeUsuarioResponse>>, ApiError> {
    use crate::groups::repository::GroupMemberRepository;
    let grupos = state.miembros_de_grupo.grupos_de(user.user_id).await.map_err(DomainError::from)?;
    Ok(Json(
        grupos
            .into_iter()
            .map(|g| super::dto::GrupoDeUsuarioResponse { group_id: g.group_id, name: g.name, is_admin: g.is_admin })
            .collect(),
    ))
}

/// `GET /me/avatar` — `404` si no tiene avatar cargado, nunca un `200` con
/// body vacío (evita que el cliente tenga que distinguir "vacío" de "no
/// existe" a partir del content-length). Lleva `ETag` (SHA-256 de los bytes)
/// y responde `304` a un `If-None-Match` igual: la app de escritorio vinculada
/// lo consulta en cada sync y así no baja la imagen si no cambió.
pub async fn avatar_obtener(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    use sha2::{Digest, Sha256};
    let avatar = AvatarService { avatar: &state.preferencias_usuario }.obtener(user.user_id).await?;
    match avatar {
        Some(a) => {
            let etag = format!("\"{}\"", hex::encode(Sha256::digest(&a.bytes)));
            let coincide = headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) == Some(etag.as_str());
            if coincide {
                return Ok((StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response());
            }
            Ok(([(header::CONTENT_TYPE, a.content_type), (header::ETAG, etag)], a.bytes).into_response())
        }
        None => Err(ApiError::from(DomainError::NotFound)),
    }
}

pub async fn avatar_actualizar(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<ActualizarAvatarRequest>,
) -> Result<(), ApiError> {
    let bytes = b64::decode(&req.avatar_b64).map_err(|_| DomainError::ValidacionInvalida("avatar_b64 inválido".into()))?;
    AvatarService { avatar: &state.preferencias_usuario }
        .actualizar(user.user_id, Avatar { bytes, content_type: req.content_type })
        .await?;
    // Aviso en vivo a la app de escritorio vinculada (F-47) para que traiga
    // la foto nueva sin esperar al sync de respaldo. Sin nadie escuchando,
    // `send` da error: no es un problema.
    let _ = state.avisos_sync.send(crate::sync::avisos::AvisoSync::Cambio(user.user_id));
    Ok(())
}

pub async fn avatar_eliminar(State(state): State<AppState>, user: AuthenticatedUser) -> Result<(), ApiError> {
    AvatarService { avatar: &state.preferencias_usuario }.eliminar(user.user_id).await?;
    let _ = state.avisos_sync.send(crate::sync::avisos::AvisoSync::Cambio(user.user_id));
    Ok(())
}

/// `POST /me/change-passphrase` (F-01) — el cliente ya abrió el blob viejo
/// con la passphrase actual y lo re-selló con la nueva antes de llamar acá
/// (`$lib/crypto/identity.ts::cambiarPassphrase`); el servidor nunca ve
/// ninguna de las dos passphrases, sólo el blob ya re-sellado.
///
/// `SesionValida` (no `AuthenticatedUser`) para admitir la sesión parcial de
/// `RequiereCambiarPassphrase` (passphrase provisoria creada por un admin),
/// pero sólo esa: una sesión que todavía debe verificar o configurar MFA no
/// puede reemplazar la clave privada sellada, porque no demostró el segundo
/// factor.
pub async fn cambiar_passphrase(
    State(state): State<AppState>,
    sesion: SesionValida,
    Json(req): Json<CambiarPassphraseRequest>,
) -> Result<(), ApiError> {
    sesion.exigir(&[PropositoSesion::Completa, PropositoSesion::CambiarPassphrase])?;
    let (nueva, prueba) = reemplazo_desde(&req)?;

    // QA-06: una sesión (aunque sea completa) no alcanza para reemplazar la
    // clave privada sellada; hace falta probar que se tiene la identidad.
    let verificado = verificar_posesion(&state.usuarios, &state.challenges, sesion.user_id, nueva, &prueba).await?;
    CambiarPassphraseService { claves: &state.preferencias_usuario, eventos: state.eventos.clone() }
        .actualizar(verificado)
        .await?;
    Ok(())
}

/// `POST /me/kdf-upgrade` (QA-03): el cliente acaba de abrir una cuenta
/// sellada antes de QA-03 y la re-sella con la misma passphrase, una sal
/// nueva y los parámetros actuales, registrando la `auth_key`. Mismo body y
/// misma prueba de posesión que `change-passphrase`, pero no rota
/// `security_stamp` (la passphrase no cambió) y sólo se acepta una vez: si
/// la cuenta ya tiene verificador responde 409.
pub async fn mejorar_kdf(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<CambiarPassphraseRequest>,
) -> Result<StatusCode, ApiError> {
    let (nueva, prueba) = reemplazo_desde(&req)?;
    let verificado = verificar_posesion(&state.usuarios, &state.challenges, user.user_id, nueva, &prueba).await?;
    CambiarPassphraseService { claves: &state.preferencias_usuario, eventos: state.eventos.clone() }
        .mejorar_kdf(verificado)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Reautenticación para acciones que dejan un acceso permanente a la cuenta:
/// una sesión robada sola no alcanza. 403 (no 401) para no cerrar la sesión
/// del cliente.
pub async fn exigir_passphrase(state: &AppState, user_id: uuid::Uuid, auth_key_b64: &str) -> Result<(), DomainError> {
    use crate::auth::repository::UserRepository;
    let auth_key = validacion::b64_exacto(auth_key_b64, "auth_key_b64", validacion::LARGO_AUTH_KEY)?;
    if state.limitador_auth_key.check_key(&format!("reauth:{user_id}")).is_err() {
        return Err(DomainError::RateLimited);
    }
    let (email, _) = state.usuarios.email_y_nombre(user_id).await?.ok_or(DomainError::PermissionDenied)?;
    let verificador = state.usuarios.material_desbloqueo_por_email(&email).await?.and_then(|m| m.auth_verifier);
    if !verificador.is_some_and(|v| ellkan_crypto::derivacion::auth_key_coincide(&auth_key, &v)) {
        return Err(DomainError::PermissionDenied);
    }
    Ok(())
}

pub fn reemplazo_desde(req: &CambiarPassphraseRequest) -> Result<(NuevaClavePrivada, PruebaDePosesion), DomainError> {
    let nueva = NuevaClavePrivada {
        encrypted_private_key_blob: validacion::b64_exacto(
            &req.encrypted_private_key_blob_b64,
            "encrypted_private_key_blob_b64",
            validacion::LARGO_BLOB_CLAVE_PRIVADA,
        )?,
        private_key_nonce: validacion::b64_exacto(&req.private_key_nonce_b64, "private_key_nonce_b64", validacion::LARGO_NONCE)?,
        kdf_salt: validacion::b64_exacto(&req.kdf_salt_b64, "kdf_salt_b64", validacion::LARGO_SAL_KDF)?,
        auth_key: validacion::sello_nuevo(&req.kdf_params, &req.auth_key_b64)?,
        kdf_params: req.kdf_params,
    };
    let prueba = PruebaDePosesion {
        challenge: b64::decode(&req.challenge_nonce_b64)
            .map_err(|_| DomainError::ValidacionInvalida("challenge_nonce_b64 inválido".into()))?,
        firma: b64::decode(&req.signature_b64).map_err(|_| DomainError::ValidacionInvalida("signature_b64 inválido".into()))?,
    };
    Ok((nueva, prueba))
}

/// #49: `POST /me/key-rewrap` — mismo cuerpo y prueba de posesión que
/// `change-passphrase`, pero con la MISMA passphrase (misma sal y
/// parámetros → mismo verificador, que se compara): sólo cambia el AAD del
/// blob (correo → `user_id`), así la cuenta puede entrar por nombre de
/// usuario. No cierra sesiones. 409 si la sal, los parámetros o el
/// verificador no coinciden (eso sería cambiar la passphrase).
pub async fn reenvolver_clave(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<CambiarPassphraseRequest>,
) -> Result<StatusCode, ApiError> {
    let (nueva, prueba) = reemplazo_desde(&req)?;
    let verificado = verificar_posesion(&state.usuarios, &state.challenges, user.user_id, nueva, &prueba).await?;
    let (user_id, nueva) = verificado.en_partes();
    if !state
        .preferencias_usuario
        .reenvolver_misma_passphrase(user_id, &nueva)
        .await
        .map_err(DomainError::from)?
    {
        return Err(DomainError::Conflict.into());
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct NombreDeUsuario {
    pub username: Option<String>,
}

/// #49: `GET /me/username`.
pub async fn nombre_de_usuario(State(state): State<AppState>, user: AuthenticatedUser) -> Result<Json<NombreDeUsuario>, ApiError> {
    let username = state.preferencias_usuario.nombre_de_usuario(user.user_id).await.map_err(DomainError::from)?;
    Ok(Json(NombreDeUsuario { username }))
}

/// #49: `PUT /me/username` — `null` o vacío lo quita. 3–32 caracteres,
/// letras/números/`.`/`_`/`-`, sin `@`; se guarda en minúsculas. 409 si ya lo
/// usa otra cuenta.
pub async fn fijar_nombre_de_usuario(
    State(state): State<AppState>,
    user: AuthenticatedUser,
    Json(req): Json<NombreDeUsuario>,
) -> Result<Json<NombreDeUsuario>, ApiError> {
    let username = req.username.map(|u| u.trim().to_lowercase()).filter(|u| !u.is_empty());
    if let Some(u) = &username
        && !nombre_de_usuario_valido(u)
    {
        return Err(DomainError::ValidacionInvalida(
            "el nombre de usuario lleva de 3 a 32 letras, números, «.», «_» o «-», y empieza con letra o número".into(),
        )
        .into());
    }
    state
        .preferencias_usuario
        .fijar_nombre_de_usuario(user.user_id, username.as_deref())
        .await
        .map_err(|e| match e {
            crate::error::RepoError::Conflict => DomainError::ValidacionInvalida("ese nombre de usuario ya está en uso".into()),
            otro => DomainError::from(otro),
        })?;
    Ok(Json(NombreDeUsuario { username }))
}

/// Misma regla que el CHECK de la migración 0072.
fn nombre_de_usuario_valido(u: &str) -> bool {
    let b = u.as_bytes();
    (3..=32).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests_nombre_de_usuario {
    #[test]
    fn valida_como_el_check_de_la_base() {
        for ok in ["ana", "ana.perez", "a_b-c", "007"] {
            assert!(super::nombre_de_usuario_valido(ok), "{ok}");
        }
        for mal in ["an", "ana@x.com", ".ana", "Ana", "ana perez", &"a".repeat(33)] {
            assert!(!super::nombre_de_usuario_valido(mal), "{mal}");
        }
    }
}
