// Autor: Athan Espinoza

#![allow(async_fn_in_trait)]

use uuid::Uuid;

use crate::error::RepoError;

use super::models::{AvisoEmergencia, EmergencyAccess, EmergencyAccessRequest, PersonaEmergencia, RecursoDelTitular};

pub trait EmergencyAccessPolicyRepository {
    async fn habilitado(&self) -> Result<bool, RepoError>;
    async fn actualizar(&self, habilitado: bool) -> Result<(), RepoError>;
}

pub trait EmergencyAccessRepository {
    #[allow(clippy::too_many_arguments)]
    async fn crear(
        &self,
        granter_id: Uuid,
        grantee_id: Uuid,
        access_level: &str,
        sealed_material: &[u8],
        wait_time_days: i32,
    ) -> Result<EmergencyAccess, RepoError>;

    async fn buscar(&self, id: Uuid) -> Result<Option<EmergencyAccess>, RepoError>;

    async fn listar_por_titular_o_contacto(&self, user_id: Uuid) -> Result<Vec<EmergencyAccess>, RepoError>;

    /// Pendiente #131: email y nombre de las personas con las que `user_id`
    /// tiene una relación de emergencia (titulares y contactos), para que la
    /// pantalla muestre personas y no UUIDs. Una sola consulta.
    async fn personas_relacionadas(&self, user_id: Uuid) -> Result<Vec<PersonaEmergencia>, RepoError>;

    async fn marcar_status(&self, id: Uuid, status: &str) -> Result<(), RepoError>;

    async fn eliminar(&self, id: Uuid) -> Result<(), RepoError>;

    /// F-36 (#134): los recursos de los que `granter_id` es dueño (directo o
    /// por un grupo) con su propio sobre. Lo compartido con el titular por
    /// otros no entra: el titular no puede ceder lo que no es suyo.
    async fn boveda_del_titular(&self, granter_id: Uuid) -> Result<Vec<RecursoDelTitular>, RepoError>;
}

pub trait EmergencyAccessRequestRepository {
    async fn crear(&self, emergency_access_id: Uuid) -> Result<EmergencyAccessRequest, RepoError>;

    async fn pendiente_de(&self, emergency_access_id: Uuid) -> Result<Option<EmergencyAccessRequest>, RepoError>;

    /// `true` si había una pendiente y se resolvió — usado tanto por
    /// aprobar/rechazar (titular) como por el job de timeout.
    async fn resolver(&self, id: Uuid, status: &str) -> Result<bool, RepoError>;

    /// Fila más reciente (cualquier estado) — para saber si el `grantee` ya
    /// tiene acceso vigente al listar (`GET /me/emergency-access`).
    async fn ultima_de(&self, emergency_access_id: Uuid) -> Result<Option<EmergencyAccessRequest>, RepoError>;

    /// Solicitudes pendientes cuyo plazo (`requested_at + wait_time_days`)
    /// ya venció — consumido por el job programado (F-36).
    async fn listar_vencidas(&self) -> Result<Vec<(EmergencyAccessRequest, Uuid)>, RepoError>;

    /// QA-22: datos para el email al titular de la solicitud pendiente.
    async fn aviso_de(&self, emergency_access_id: Uuid) -> Result<Option<AvisoEmergencia>, RepoError>;

    /// QA-22: marca y devuelve, en un solo paso, las pendientes que pasaron la
    /// mitad del plazo sin recordatorio — dos vueltas del job (o dos réplicas)
    /// nunca mandan el mismo dos veces.
    async fn tomar_para_recordatorio(&self) -> Result<Vec<AvisoEmergencia>, RepoError>;
}

#[derive(Clone)]
pub struct PgEmergencyAccessPolicyRepository {
    pub pool: sqlx::PgPool,
}

impl EmergencyAccessPolicyRepository for PgEmergencyAccessPolicyRepository {
    async fn habilitado(&self) -> Result<bool, RepoError> {
        let fila = sqlx::query!(r#"select emergency_access_enabled from organizations where id = 1"#)
            .fetch_one(&self.pool)
            .await?;
        Ok(fila.emergency_access_enabled)
    }

    async fn actualizar(&self, habilitado: bool) -> Result<(), RepoError> {
        sqlx::query!(r#"update organizations set emergency_access_enabled = $1 where id = 1"#, habilitado)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct PgEmergencyAccessRepository {
    pub pool: sqlx::PgPool,
}

#[allow(clippy::too_many_arguments)]
fn fila_a_ea(
    id: Uuid,
    granter_id: Uuid,
    grantee_id: Uuid,
    access_level: String,
    sealed_material: Vec<u8>,
    wait_time_days: i32,
    status: String,
    created_at: time::OffsetDateTime,
) -> EmergencyAccess {
    EmergencyAccess {
        id,
        granter_id,
        grantee_id,
        access_level,
        sealed_material,
        wait_time_days,
        status,
        created_at,
    }
}

impl EmergencyAccessRepository for PgEmergencyAccessRepository {
    async fn boveda_del_titular(&self, granter_id: Uuid) -> Result<Vec<RecursoDelTitular>, RepoError> {
        let filas = sqlx::query!(
            r#"
            select r.id, r.created_by, rt.slug as resource_type_slug, r.metadata_ciphertext, r.metadata_nonce,
                   r.metadata_key_type, r.metadata_key_id, mke.sealed_private_key as "metadata_sealed_key?",
                   se.sealed_dek, se.secret_ciphertext, se.secret_nonce, r.updated_at
            from resources r
            join resource_types rt on rt.id = r.resource_type_id
            join secret_envelopes se on se.resource_id = r.id and se.user_id = $1
            left join metadata_key_envelopes mke
              on r.metadata_key_type = 'shared_key' and mke.metadata_key_id = r.metadata_key_id and mke.user_id = $1
            where r.deleted_at is null
              and exists (
                select 1 from permissions p
                where p.subject_type = 'resource' and p.subject_id = r.id and p.level = 'owner'
                  and (
                    (p.grantee_type = 'user' and p.grantee_id = $1)
                    or (p.grantee_type = 'group' and p.grantee_id in (select group_id from group_members where user_id = $1))
                  )
              )
            order by r.created_at desc
            "#,
            granter_id,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(filas
            .into_iter()
            .map(|f| RecursoDelTitular {
                id: f.id,
                created_by: f.created_by,
                resource_type_slug: f.resource_type_slug,
                metadata_ciphertext: f.metadata_ciphertext,
                metadata_nonce: f.metadata_nonce,
                metadata_key_type: f.metadata_key_type,
                metadata_key_id: f.metadata_key_id,
                metadata_sealed_key: f.metadata_sealed_key,
                sealed_dek: f.sealed_dek,
                secret_ciphertext: f.secret_ciphertext,
                secret_nonce: f.secret_nonce,
                updated_at: f.updated_at,
            })
            .collect())
    }

    async fn crear(
        &self,
        granter_id: Uuid,
        grantee_id: Uuid,
        access_level: &str,
        sealed_material: &[u8],
        wait_time_days: i32,
    ) -> Result<EmergencyAccess, RepoError> {
        let fila = sqlx::query!(
            r#"
            insert into emergency_access (granter_id, grantee_id, access_level, sealed_material, wait_time_days)
            values ($1, $2, $3, $4, $5)
            returning id, granter_id, grantee_id, access_level, sealed_material, wait_time_days, status, created_at
            "#,
            granter_id,
            grantee_id,
            access_level,
            sealed_material,
            wait_time_days,
        )
        .fetch_one(&self.pool)
        .await?;

        Ok(fila_a_ea(
            fila.id,
            fila.granter_id,
            fila.grantee_id,
            fila.access_level,
            fila.sealed_material,
            fila.wait_time_days,
            fila.status,
            fila.created_at,
        ))
    }

    async fn buscar(&self, id: Uuid) -> Result<Option<EmergencyAccess>, RepoError> {
        let fila = sqlx::query!(
            r#"select id, granter_id, grantee_id, access_level, sealed_material, wait_time_days, status, created_at
               from emergency_access where id = $1"#,
            id,
        )
        .fetch_optional(&self.pool)
        .await?;

        Ok(fila.map(|f| {
            fila_a_ea(
                f.id,
                f.granter_id,
                f.grantee_id,
                f.access_level,
                f.sealed_material,
                f.wait_time_days,
                f.status,
                f.created_at,
            )
        }))
    }

    async fn listar_por_titular_o_contacto(&self, user_id: Uuid) -> Result<Vec<EmergencyAccess>, RepoError> {
        let filas = sqlx::query!(
            r#"select id, granter_id, grantee_id, access_level, sealed_material, wait_time_days, status, created_at
               from emergency_access where granter_id = $1 or grantee_id = $1 order by created_at"#,
            user_id,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(filas
            .into_iter()
            .map(|f| {
                fila_a_ea(
                    f.id,
                    f.granter_id,
                    f.grantee_id,
                    f.access_level,
                    f.sealed_material,
                    f.wait_time_days,
                    f.status,
                    f.created_at,
                )
            })
            .collect())
    }

    async fn personas_relacionadas(&self, user_id: Uuid) -> Result<Vec<PersonaEmergencia>, RepoError> {
        let filas = sqlx::query_as!(
            PersonaEmergencia,
            r#"select distinct u.id, u.email, u.display_name
               from emergency_access ea
               join users u on u.id in (ea.granter_id, ea.grantee_id)
               where (ea.granter_id = $1 or ea.grantee_id = $1) and u.id <> $1"#,
            user_id,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(filas)
    }

    async fn marcar_status(&self, id: Uuid, status: &str) -> Result<(), RepoError> {
        sqlx::query!(r#"update emergency_access set status = $2 where id = $1"#, id, status)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn eliminar(&self, id: Uuid) -> Result<(), RepoError> {
        sqlx::query!(r#"delete from emergency_access_requests where emergency_access_id = $1"#, id)
            .execute(&self.pool)
            .await?;
        sqlx::query!(r#"delete from emergency_access where id = $1"#, id).execute(&self.pool).await?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct PgEmergencyAccessRequestRepository {
    pub pool: sqlx::PgPool,
}

impl EmergencyAccessRequestRepository for PgEmergencyAccessRequestRepository {
    async fn crear(&self, emergency_access_id: Uuid) -> Result<EmergencyAccessRequest, RepoError> {
        let fila = sqlx::query!(
            r#"
            insert into emergency_access_requests (emergency_access_id)
            values ($1)
            returning id, emergency_access_id, requested_at, status, resolved_at
            "#,
            emergency_access_id,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db) if db.is_unique_violation() => RepoError::Conflict,
            _ => RepoError::Database(e),
        })?;

        Ok(EmergencyAccessRequest {
            id: fila.id,
            emergency_access_id: fila.emergency_access_id,
            requested_at: fila.requested_at,
            status: fila.status,
            resolved_at: fila.resolved_at,
        })
    }

    async fn pendiente_de(&self, emergency_access_id: Uuid) -> Result<Option<EmergencyAccessRequest>, RepoError> {
        let fila = sqlx::query!(
            r#"select id, emergency_access_id, requested_at, status, resolved_at
               from emergency_access_requests where emergency_access_id = $1 and status = 'pending'"#,
            emergency_access_id,
        )
        .fetch_optional(&self.pool)
        .await?;

        Ok(fila.map(|f| EmergencyAccessRequest {
            id: f.id,
            emergency_access_id: f.emergency_access_id,
            requested_at: f.requested_at,
            status: f.status,
            resolved_at: f.resolved_at,
        }))
    }

    async fn resolver(&self, id: Uuid, status: &str) -> Result<bool, RepoError> {
        let resultado = sqlx::query!(
            r#"update emergency_access_requests set status = $2, resolved_at = now()
               where id = $1 and status = 'pending'"#,
            id,
            status,
        )
        .execute(&self.pool)
        .await?;
        Ok(resultado.rows_affected() == 1)
    }

    async fn ultima_de(&self, emergency_access_id: Uuid) -> Result<Option<EmergencyAccessRequest>, RepoError> {
        let fila = sqlx::query!(
            r#"select id, emergency_access_id, requested_at, status, resolved_at
               from emergency_access_requests where emergency_access_id = $1
               order by requested_at desc limit 1"#,
            emergency_access_id,
        )
        .fetch_optional(&self.pool)
        .await?;

        Ok(fila.map(|f| EmergencyAccessRequest {
            id: f.id,
            emergency_access_id: f.emergency_access_id,
            requested_at: f.requested_at,
            status: f.status,
            resolved_at: f.resolved_at,
        }))
    }

    async fn listar_vencidas(&self) -> Result<Vec<(EmergencyAccessRequest, Uuid)>, RepoError> {
        let filas = sqlx::query!(
            r#"
            select r.id, r.emergency_access_id, r.requested_at, r.status, r.resolved_at, e.granter_id
            from emergency_access_requests r
            join emergency_access e on e.id = r.emergency_access_id
            join organizations o on o.id = 1 and o.emergency_access_enabled
            where r.status = 'pending'
              and r.requested_at + (e.wait_time_days || ' days')::interval <= now()
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(filas
            .into_iter()
            .map(|f| {
                (
                    EmergencyAccessRequest {
                        id: f.id,
                        emergency_access_id: f.emergency_access_id,
                        requested_at: f.requested_at,
                        status: f.status,
                        resolved_at: f.resolved_at,
                    },
                    f.granter_id,
                )
            })
            .collect())
    }

    async fn aviso_de(&self, emergency_access_id: Uuid) -> Result<Option<AvisoEmergencia>, RepoError> {
        Ok(sqlx::query_as::<_, AvisoEmergencia>(
            r#"
            select g.email as granter_email, c.email as grantee_email, c.display_name as grantee_nombre,
                   r.requested_at, e.wait_time_days
            from emergency_access_requests r
            join emergency_access e on e.id = r.emergency_access_id
            join users g on g.id = e.granter_id
            join users c on c.id = e.grantee_id
            where r.emergency_access_id = $1 and r.status = 'pending'
            "#,
        )
        .bind(emergency_access_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    async fn tomar_para_recordatorio(&self) -> Result<Vec<AvisoEmergencia>, RepoError> {
        Ok(sqlx::query_as::<_, AvisoEmergencia>(
            r#"
            with marcadas as (
                update emergency_access_requests r set reminder_sent_at = now()
                from emergency_access e, organizations o
                where e.id = r.emergency_access_id
                  and o.id = 1 and o.emergency_access_enabled
                  and r.status = 'pending'
                  and r.reminder_sent_at is null
                  and r.requested_at + e.wait_time_days * interval '12 hours' <= now()
                  and r.requested_at + e.wait_time_days * interval '1 day' > now()
                returning r.requested_at, e.wait_time_days, e.granter_id, e.grantee_id
            )
            select g.email as granter_email, c.email as grantee_email, c.display_name as grantee_nombre,
                   m.requested_at, m.wait_time_days
            from marcadas m
            join users g on g.id = m.granter_id
            join users c on c.id = m.grantee_id
            "#,
        )
        .fetch_all(&self.pool)
        .await?)
    }
}
