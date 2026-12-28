// Autor: Athan Espinoza

//! Consultas propias de `GET /sync`. Sólo Postgres: el escritorio nunca sirve
//! este endpoint, lo consume.

use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::RepoError;

pub struct RecursoCambiado {
    pub id: Uuid,
    pub slug: Option<String>,
    pub metadata_ciphertext: Vec<u8>,
    pub metadata_nonce: Vec<u8>,
    pub created_by: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub metadata_key_type: String,
    pub metadata_key_id: Option<Uuid>,
    pub folder_id: Option<Uuid>,
    pub sealed_dek: Option<Vec<u8>>,
    pub secret_ciphertext: Option<Vec<u8>>,
    pub secret_nonce: Option<Vec<u8>>,
}

/// Recursos que `user_id` puede ver HOY y cuyo contenido o posición cambió
/// desde `desde`, con su sobre y su carpeta, en una sola consulta. Ordenados
/// por id a partir de `despues_de`; `limite` `None` = todos.
pub async fn recursos_cambiados(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    desde: OffsetDateTime,
    despues_de: Option<Uuid>,
    limite: Option<i64>,
) -> Result<Vec<RecursoCambiado>, RepoError> {
    Ok(sqlx::query_as!(
        RecursoCambiado,
        r#"
        select r.id, rt.slug as "slug?", r.metadata_ciphertext, r.metadata_nonce, r.created_by, r.created_at,
               r.updated_at, r.metadata_key_type, r.metadata_key_id, fi.folder_id as "folder_id?",
               se.sealed_dek as "sealed_dek?", se.secret_ciphertext as "secret_ciphertext?",
               se.secret_nonce as "secret_nonce?"
        from resources r
        left join resource_types rt on rt.id = r.resource_type_id and rt.deleted_at is null
        left join folder_items fi on fi.resource_id = r.id and fi.user_id = $1
        left join secret_envelopes se on se.resource_id = r.id and se.user_id = $1
        where r.deleted_at is null
          and (r.updated_at > $2 or (fi.folder_id is not null and fi.updated_at > $2))
          and ($3::uuid is null or r.id > $3)
          and exists (
              select 1 from permissions p
              where p.subject_type = 'resource' and p.subject_id = r.id
                and ((p.grantee_type = 'user' and p.grantee_id = $1)
                  or (p.grantee_type = 'group' and p.grantee_id in (
                      select gm.group_id from group_members gm where gm.user_id = $1
                  )))
          )
        order by r.id
        limit $4
        "#,
        user_id,
        desde,
        despues_de,
        limite,
    )
    .fetch_all(pool)
    .await?)
}

/// Recursos cuyo acceso perdió `user_id` desde `desde` (y no recuperó).
pub async fn ids_revocados(pool: &sqlx::PgPool, user_id: Uuid, desde: OffsetDateTime) -> Result<Vec<Uuid>, RepoError> {
    Ok(sqlx::query_scalar!(
        r#"
        select v.resource_id from resource_revocations v
        where v.user_id = $1 and v.revoked_at > $2
          and not exists (
              select 1 from permissions p
              join resources r on r.id = p.subject_id and r.deleted_at is null
              where p.subject_type = 'resource' and p.subject_id = v.resource_id
                and ((p.grantee_type = 'user' and p.grantee_id = $1)
                  or (p.grantee_type = 'group' and p.grantee_id in (
                      select gm.group_id from group_members gm where gm.user_id = $1
                  )))
          )
        "#,
        user_id,
        desde,
    )
    .fetch_all(pool)
    .await?)
}
