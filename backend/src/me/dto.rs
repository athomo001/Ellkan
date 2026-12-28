// Autor: Athan Espinoza

use ellkan_crypto::derivacion::ParametrosKdf;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub struct PreferenciasResponse {
    pub locale: String,
    pub theme: String,
    pub clipboard_clear_minutes: i32,
    pub auto_lock_minutes: Option<i32>,
}

#[derive(Debug, Serialize)]
pub struct GrupoDeUsuarioResponse {
    pub group_id: Uuid,
    pub name: String,
    pub is_admin: bool,
}

#[derive(Debug, Deserialize)]
pub struct ActualizarPreferenciasRequest {
    pub locale: String,
    pub theme: String,
    pub clipboard_clear_minutes: i32,
    pub auto_lock_minutes: Option<i32>,
}

#[derive(Debug, Serialize)]
pub struct PerfilResponse {
    /// 2026-08-15: antes no se exponía (el extractor ya lo conoce por
    /// sesión) — la extensión lo necesita del lado cliente para el AAD
    /// `resource_id||created_by` al crear un recurso tras un login que pasó
    /// por MFA (`POST /auth/mfa/verify` no devuelve `user_id`, a propósito,
    /// mismo criterio de "un solo par de campos relevante" que `/auth/verify`).
    pub id: Uuid,
    pub email: String,
    pub display_name: String,
    pub role: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub keys_created_at: OffsetDateTime,
    /// Pendiente #133: cuenta creada por SSO sin claves todavía.
    pub needs_key_enrollment: bool,
}

/// Pendiente #133: `POST /me/keys/enroll`, mismo armado que el registro.
#[derive(Debug, Deserialize)]
pub struct EnrolarClavesRequest {
    pub public_key_x25519_b64: String,
    pub public_key_ed25519_b64: String,
    pub encrypted_private_key_blob_b64: String,
    pub private_key_nonce_b64: String,
    pub kdf_salt_b64: String,
    /// QA-03: parámetros de Argon2id del blob y `auth_key` del mismo Argon2id.
    pub kdf_params: ParametrosKdf,
    pub auth_key_b64: String,
}

#[derive(Debug, Deserialize)]
pub struct ActualizarAvatarRequest {
    pub avatar_b64: String,
    pub content_type: String,
}

#[derive(Debug, Deserialize)]
pub struct CambiarPassphraseRequest {
    pub encrypted_private_key_blob_b64: String,
    pub private_key_nonce_b64: String,
    pub kdf_salt_b64: String,
    /// QA-03: parámetros de Argon2id del blob y `auth_key` del mismo Argon2id
    /// (los dos entran en la firma).
    pub kdf_params: ParametrosKdf,
    pub auth_key_b64: String,
    /// QA-06: nonce de `POST /auth/challenge` (un solo uso) y firma Ed25519
    /// de `ellkan_crypto::clave_privada::mensaje_reemplazo_clave_privada`
    /// sobre ese nonce y el blob nuevo — prueba de que quien lo sube tiene
    /// la identidad de la cuenta.
    pub challenge_nonce_b64: String,
    pub signature_b64: String,
}

/// Prueba de que quien tiene la sesión conoce la passphrase: la misma
/// `auth_key` que pide `/auth/key-material`.
#[derive(Debug, Deserialize)]
pub struct ReautenticacionRequest {
    pub auth_key_b64: String,
}
