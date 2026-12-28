// Autor: Athan Espinoza

#![allow(async_fn_in_trait)]

use uuid::Uuid;

use crate::error::RepoError;

use super::models::{EnvelopeParaMiembroNuevo, Group, GrupoDeUsuario, Miembro};

pub trait GroupRepository {
    async fn crear(&self, id: Uuid, name: &str, parent_group_id: Option<Uuid>) -> Result<Group, RepoError>;

    async fn buscar(&self, id: Uuid) -> Result<Option<Group>, RepoError>;

    async fn hijos_directos(&self, group_id: Uuid) -> Result<Vec<Group>, RepoError>;

    async fn raices(&self) -> Result<Vec<Group>, RepoError>;

    async fn tiene_hijos(&self, group_id: Uuid) -> Result<bool, RepoError>;

    /// `group_id` y todos sus ancestros hasta la raíz, inclusive — usado
    /// tanto para resolver autoridad delegada recursiva como para detectar
    /// ciclos en un re-parenting.
    async fn ancestros_inclusive(&self, group_id: Uuid) -> Result<Vec<Uuid>, RepoError>;

    /// Profundidad de `group_id` en su árbol — raíz = 1.
    async fn profundidad(&self, group_id: Uuid) -> Result<i32, RepoError>;

    async fn mover(&self, group_id: Uuid, new_parent_group_id: Option<Uuid>) -> Result<(), RepoError>;

    async fn eliminar(&self, group_id: Uuid) -> Result<(), RepoError>;

    /// 2026-08-13: sólo tocable por un admin de organización — el handler
    /// gatea con `AdminUser`, no hay chequeo de autoridad acá adentro.
    async fn actualizar_share_exempt(&self, group_id: Uuid, exempt: bool) -> Result<(), RepoError>;

    /// F-19: find-or-create por nombre a nivel raíz, usado por Directory
    /// Sync para auto-crear grupos que vienen del directorio (`memberOf`).
    /// Sólo reusa grupos gestionados (`managed_by_directory_sync`). Un grupo
    /// armado a mano con el mismo nombre nunca se adopta (sus miembros reciben
    /// secretos): se crea otro con el sufijo «(directorio)».
    async fn buscar_o_crear_raiz_gestionado(&self, name: &str) -> Result<Uuid, RepoError>;

    /// spec/15 §6 (#54): el grupo vinculado a `(fuente, external_id)`; si no
    /// existe el vínculo, lo crea (o reusa el grupo raíz con ese nombre). Si el
    /// nombre cambió en el directorio, renombra el mismo grupo (si el nombre
    /// nuevo ya lo usa otro grupo raíz, deja el anterior).
    async fn resolver_vinculado(&self, fuente: &str, external_id: &str, nombre: &str) -> Result<Uuid, RepoError>;

    /// #54: alta desde el directorio. Si el grupo ya comparte recursos, el
    /// miembro queda `pending_envelopes` (el servidor no puede cifrarle las
    /// claves). Idempotente.
    async fn agregar_desde_directorio(&self, group_id: Uuid, user_id: Uuid) -> Result<(), RepoError>;

    /// #54: miembros pendientes de los grupos que `actor_id` administra (o
    /// todos, si es admin de la organización), con lo que hace falta para
    /// completarlos.
    async fn pendientes_para(&self, actor_id: Uuid, admin_org: bool) -> Result<Vec<super::models::MiembroPendiente>, RepoError>;

    /// #54: guarda los sobres del miembro y lo pasa a `active`. `false` si no
    /// estaba pendiente.
    async fn completar_pendiente(&self, group_id: Uuid, user_id: Uuid, envelopes: &[EnvelopeParaMiembroNuevo]) -> Result<bool, RepoError>;

    /// #55: grupos de `user_id` vinculados a `fuente` (ej. `oidc`).
    async fn vinculados_de(&self, user_id: Uuid, fuente: &str) -> Result<Vec<Uuid>, RepoError>;
}

pub trait GroupMemberRepository {
    /// `added_by`: quién hizo el alta (`None` = sistema, p. ej. Directory
    /// Sync). Account Recovery lo usa para que un manager no pueda aprobar la
    /// recuperación de alguien que él mismo acaba de meter en su grupo.
    async fn agregar_simple(&self, group_id: Uuid, user_id: Uuid, is_admin: bool, added_by: Option<Uuid>) -> Result<(), RepoError>;

    /// F-12: agregar a alguien a un grupo que ya comparte recursos exige
    /// sellarle la DEK de cada uno — todo en una transacción: si algo falla,
    /// no queda a medias (ni el miembro sin sus envelopes, ni envelopes
    /// huérfanos sin el miembro).
    async fn agregar_con_envelopes(
        &self,
        group_id: Uuid,
        user_id: Uuid,
        is_admin: bool,
        added_by: Option<Uuid>,
        envelopes: &[EnvelopeParaMiembroNuevo],
    ) -> Result<(), RepoError>;

    /// Quita al miembro y revoca sus `secret_envelopes` para exactamente los
    /// recursos que el grupo comparte — sin re-cifrar nada de nadie más.
    ///
    /// H-28 (auditoría 2026-08-12): toma un lock de fila sobre
    /// `group_members` del grupo antes de decidir si la baja dejaría al
    /// grupo sin ningún manager — el `Service` antes hacía `contar_managers`/
    /// `contar_miembros` como queries sueltas antes de llamar acá, con una
    /// ventana de carrera real (dos bajas concurrentes de los dos únicos
    /// managers podían pasar el chequeo cada una viendo al otro todavía
    /// activo). `false` = se habría quedado sin manager, no se tocó nada.
    async fn quitar(&self, group_id: Uuid, user_id: Uuid, resource_ids_a_revocar: &[Uuid]) -> Result<bool, RepoError>;

    async fn es_miembro(&self, group_id: Uuid, user_id: Uuid) -> Result<bool, RepoError>;

    async fn miembro(&self, group_id: Uuid, user_id: Uuid) -> Result<Option<Miembro>, RepoError>;

    async fn es_manager_de_alguno(&self, user_id: Uuid, group_ids: &[Uuid]) -> Result<bool, RepoError>;

    /// H-28: mismo criterio atómico que `quitar` — `false` si degradar a
    /// este manager (el único) dejaría al grupo sin ninguno.
    async fn set_admin(&self, group_id: Uuid, user_id: Uuid, is_admin: bool) -> Result<bool, RepoError>;

    async fn miembros_de(&self, group_id: Uuid) -> Result<Vec<Miembro>, RepoError>;

    /// `GET /me/groups` — todos los grupos a los que pertenece `user_id`,
    /// con `is_admin` por grupo.
    async fn grupos_de(&self, user_id: Uuid) -> Result<Vec<GrupoDeUsuario>, RepoError>;

    /// 2026-08-11: `true` si `user_id` es admin (`is_admin`) de al menos un
    /// grupo — usado para elegibilidad de anidar/compartir carpetas y
    /// visibilidad ampliada de usuarios (F-11).
    async fn es_admin_de_algun_grupo(&self, user_id: Uuid) -> Result<bool, RepoError>;

    /// `group_id` de cada grupo donde `user_id` es admin — usado para el
    /// selector "compartir con mi grupo" y para autorizar `DELETE
    /// /resources/{id}` de un recurso que vive en una carpeta de grupo.
    async fn grupos_administrados_por(&self, user_id: Uuid) -> Result<Vec<Uuid>, RepoError>;

    /// Account Recovery (QA-02): un grupo vigente donde `actor_id` es admin y
    /// `target_id` es miembro desde antes de `antes_de`, sin que el alta la
    /// haya hecho el propio `actor_id`. `None` si no hay ninguno.
    async fn grupo_administrado_con_membresia_previa(
        &self,
        actor_id: Uuid,
        target_id: Uuid,
        antes_de: time::OffsetDateTime,
    ) -> Result<Option<Uuid>, RepoError>;

    /// F-19: grupos raíz **gestionados por Directory Sync**
    /// (`managed_by_directory_sync`) a los que pertenece `user_id` — usado
    /// sólo para la reconciliación de salida (alguien ya no aparece en el
    /// `memberOf` actual). Nunca incluye un grupo armado a mano, aunque el
    /// usuario también sea miembro de uno con el mismo nombre.
    async fn grupos_gestionados_de(&self, user_id: Uuid) -> Result<Vec<GrupoDeUsuario>, RepoError>;
}

pub trait OrganizationRepository {
    async fn max_group_depth(&self) -> Result<i32, RepoError>;
}

#[derive(Clone)]
pub struct PgGroupRepository {
    pub pool: sqlx::PgPool,
}

impl GroupRepository for PgGroupRepository {
    async fn crear(&self, id: Uuid, name: &str, parent_group_id: Option<Uuid>) -> Result<Group, RepoError> {
        let fila = sqlx::query!(
            r#"
            insert into groups (id, name, parent_group_id)
            values ($1, $2, $3)
            returning id, name, parent_group_id, share_exempt
            "#,
            id,
            name,
            parent_group_id,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db) if db.is_unique_violation() => RepoError::Conflict,
            _ => RepoError::Database(e),
        })?;

        Ok(Group {
            id: fila.id,
            name: fila.name,
            parent_group_id: fila.parent_group_id,
            share_exempt: fila.share_exempt,
        })
    }

    async fn buscar(&self, id: Uuid) -> Result<Option<Group>, RepoError> {
        let fila = sqlx::query!(
            r#"select id, name, parent_group_id, share_exempt from groups where id = $1 and deleted_at is null"#,
            id,
        )
        .fetch_optional(&self.pool)
        .await?;

        Ok(fila.map(|f| Group {
            id: f.id,
            name: f.name,
            parent_group_id: f.parent_group_id,
            share_exempt: f.share_exempt,
        }))
    }

    async fn hijos_directos(&self, group_id: Uuid) -> Result<Vec<Group>, RepoError> {
        let filas = sqlx::query!(
            r#"
            select id, name, parent_group_id, share_exempt from groups
            where parent_group_id = $1 and deleted_at is null
            order by name
            "#,
            group_id,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(filas
            .into_iter()
            .map(|f| Group {
                id: f.id,
                name: f.name,
                parent_group_id: f.parent_group_id,
                share_exempt: f.share_exempt,
            })
            .collect())
    }

    async fn raices(&self) -> Result<Vec<Group>, RepoError> {
        let filas = sqlx::query!(
            r#"
            select id, name, parent_group_id, share_exempt from groups
            where parent_group_id is null and deleted_at is null
            order by name
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(filas
            .into_iter()
            .map(|f| Group {
                id: f.id,
                name: f.name,
                parent_group_id: f.parent_group_id,
                share_exempt: f.share_exempt,
            })
            .collect())
    }

    async fn tiene_hijos(&self, group_id: Uuid) -> Result<bool, RepoError> {
        let fila = sqlx::query!(
            r#"select 1 as "existe!" from groups where parent_group_id = $1 and deleted_at is null limit 1"#,
            group_id,
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(fila.is_some())
    }

    async fn ancestros_inclusive(&self, group_id: Uuid) -> Result<Vec<Uuid>, RepoError> {
        let filas = sqlx::query!(
            r#"
            with recursive ancestros as (
                select id, parent_group_id from groups where id = $1
                union all
                select g.id, g.parent_group_id
                from groups g
                join ancestros a on g.id = a.parent_group_id
            )
            select id as "id!" from ancestros
            "#,
            group_id,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(filas.into_iter().map(|f| f.id).collect())
    }

    async fn profundidad(&self, group_id: Uuid) -> Result<i32, RepoError> {
        Ok(self.ancestros_inclusive(group_id).await?.len() as i32)
    }

    async fn mover(&self, group_id: Uuid, new_parent_group_id: Option<Uuid>) -> Result<(), RepoError> {
        sqlx::query!(r#"update groups set parent_group_id = $2 where id = $1"#, group_id, new_parent_group_id,)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn eliminar(&self, group_id: Uuid) -> Result<(), RepoError> {
        sqlx::query!(r#"update groups set deleted_at = now() where id = $1"#, group_id)
            .execute(&self.pool)
            .await?;
        // Un grupo borrado no deja a nadie como manager.
        sqlx::query!(r#"update group_members set is_admin = false where group_id = $1"#, group_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn actualizar_share_exempt(&self, group_id: Uuid, exempt: bool) -> Result<(), RepoError> {
        sqlx::query!(r#"update groups set share_exempt = $2 where id = $1"#, group_id, exempt)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn resolver_vinculado(&self, fuente: &str, external_id: &str, nombre: &str) -> Result<Uuid, RepoError> {
        let vinculado = sqlx::query_scalar!(
            r#"update group_external_links set last_seen_at = now()
                where source = $1 and external_id = $2
                  and exists (select 1 from groups g where g.id = group_id and g.deleted_at is null)
            returning group_id"#,
            fuente,
            external_id,
        )
        .fetch_optional(&self.pool)
        .await?;
        if let Some(id) = vinculado {
            // Renombrado en el directorio: el mismo grupo, con su nombre nuevo.
            let renombre = sqlx::query!(r#"update groups set name = $2 where id = $1 and name <> $2"#, id, nombre)
                .execute(&self.pool)
                .await;
            if let Err(e) = renombre {
                tracing::warn!(group_id = %id, error = %e, "directory sync: no se pudo renombrar el grupo (¿nombre en uso?)");
            }
            return Ok(id);
        }
        let id = self.buscar_o_crear_raiz_gestionado(nombre).await?;
        sqlx::query!(
            r#"insert into group_external_links (source, external_id, group_id) values ($1, $2, $3)
               on conflict (source, external_id) do update set group_id = excluded.group_id, last_seen_at = now()"#,
            fuente,
            external_id,
            id,
        )
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    async fn agregar_desde_directorio(&self, group_id: Uuid, user_id: Uuid) -> Result<(), RepoError> {
        sqlx::query!(
            r#"insert into group_members (group_id, user_id, is_admin, status)
               values ($1, $2, false,
                 case when exists (select 1 from permissions
                                    where grantee_type = 'group' and grantee_id = $1 and subject_type = 'resource')
                      then 'pending_envelopes' else 'active' end)
               on conflict do nothing"#,
            group_id,
            user_id,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn pendientes_para(&self, actor_id: Uuid, admin_org: bool) -> Result<Vec<super::models::MiembroPendiente>, RepoError> {
        let filas = sqlx::query!(
            r#"
            select gm.group_id, g.name as group_name, gm.user_id, u.email, uk.public_key_x25519,
                   coalesce(array(
                       select p.subject_id from permissions p
                        where p.grantee_type = 'group' and p.grantee_id = gm.group_id and p.subject_type = 'resource'
                          and not exists (select 1 from secret_envelopes se where se.resource_id = p.subject_id and se.user_id = gm.user_id)
                   ), '{}') as "resource_ids!"
            from group_members gm
            join groups g on g.id = gm.group_id and g.deleted_at is null
            join users u on u.id = gm.user_id and u.active and u.deleted_at is null
            join user_keys uk on uk.user_id = gm.user_id
            where gm.status = 'pending_envelopes'
              and ($2 or exists (select 1 from group_members yo where yo.group_id = gm.group_id and yo.user_id = $1 and yo.is_admin))
            order by g.name, u.email
            "#,
            actor_id,
            admin_org,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(filas
            .into_iter()
            .map(|f| super::models::MiembroPendiente {
                group_id: f.group_id,
                group_name: f.group_name,
                user_id: f.user_id,
                email: f.email,
                public_key_x25519: f.public_key_x25519,
                resource_ids: f.resource_ids,
            })
            .collect())
    }

    async fn vinculados_de(&self, user_id: Uuid, fuente: &str) -> Result<Vec<Uuid>, RepoError> {
        Ok(sqlx::query_scalar!(
            r#"select distinct gm.group_id from group_members gm
               join group_external_links l on l.group_id = gm.group_id and l.source = $2
               where gm.user_id = $1"#,
            user_id,
            fuente,
        )
        .fetch_all(&self.pool)
        .await?)
    }

    async fn completar_pendiente(&self, group_id: Uuid, user_id: Uuid, envelopes: &[EnvelopeParaMiembroNuevo]) -> Result<bool, RepoError> {
        let mut tx = self.pool.begin().await?;
        let cambiado = sqlx::query!(
            r#"update group_members set status = 'active' where group_id = $1 and user_id = $2 and status = 'pending_envelopes'"#,
            group_id,
            user_id,
        )
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        if !cambiado {
            return Ok(false);
        }
        for envelope in envelopes {
            sqlx::query!(
                r#"insert into secret_envelopes (resource_id, user_id, sealed_dek, secret_ciphertext, secret_nonce)
                   values ($1, $2, $3, $4, $5) on conflict (resource_id, user_id) do nothing"#,
                envelope.resource_id,
                user_id,
                envelope.sealed_dek,
                envelope.secret_ciphertext,
                envelope.secret_nonce,
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn buscar_o_crear_raiz_gestionado(&self, name: &str) -> Result<Uuid, RepoError> {
        for intento in 0..10 {
            let candidato = match intento {
                0 => name.to_string(),
                1 => format!("{name} (directorio)"),
                n => format!("{name} (directorio {n})"),
            };
            let fila = sqlx::query!(
                r#"
                insert into groups (name, managed_by_directory_sync)
                values ($1, true)
                on conflict (name) where parent_group_id is null and deleted_at is null
                    do update set name = excluded.name where groups.managed_by_directory_sync
                returning id
                "#,
                candidato,
            )
            .fetch_optional(&self.pool)
            .await?;
            if let Some(f) = fila {
                return Ok(f.id);
            }
        }
        Err(RepoError::Conflict)
    }
}

#[derive(Clone)]
pub struct PgGroupMemberRepository {
    pub pool: sqlx::PgPool,
}

impl GroupMemberRepository for PgGroupMemberRepository {
    async fn agregar_simple(&self, group_id: Uuid, user_id: Uuid, is_admin: bool, added_by: Option<Uuid>) -> Result<(), RepoError> {
        sqlx::query!(
            r#"insert into group_members (group_id, user_id, is_admin, added_by) values ($1, $2, $3, $4)"#,
            group_id,
            user_id,
            is_admin,
            added_by,
        )
        .execute(&self.pool)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db) if db.is_unique_violation() => RepoError::Conflict,
            _ => RepoError::Database(e),
        })?;
        Ok(())
    }

    async fn agregar_con_envelopes(
        &self,
        group_id: Uuid,
        user_id: Uuid,
        is_admin: bool,
        added_by: Option<Uuid>,
        envelopes: &[EnvelopeParaMiembroNuevo],
    ) -> Result<(), RepoError> {
        let mut tx = self.pool.begin().await?;

        sqlx::query!(
            r#"insert into group_members (group_id, user_id, is_admin, added_by) values ($1, $2, $3, $4)"#,
            group_id,
            user_id,
            is_admin,
            added_by,
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db) if db.is_unique_violation() => RepoError::Conflict,
            _ => RepoError::Database(e),
        })?;

        for envelope in envelopes {
            sqlx::query!(
                r#"
                insert into secret_envelopes (resource_id, user_id, sealed_dek, secret_ciphertext, secret_nonce)
                values ($1, $2, $3, $4, $5)
                on conflict (resource_id, user_id) do nothing
                "#,
                envelope.resource_id,
                user_id,
                envelope.sealed_dek,
                envelope.secret_ciphertext,
                envelope.secret_nonce,
            )
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    async fn quitar(&self, group_id: Uuid, user_id: Uuid, resource_ids_a_revocar: &[Uuid]) -> Result<bool, RepoError> {
        let mut tx = self.pool.begin().await?;

        // Lock de fila sobre todos los miembros de este grupo — serializa
        // cualquier otra baja/degradación de manager concurrente sobre el
        // mismo grupo hasta que este commit/rollback termine.
        sqlx::query!(r#"select 1 as "x!" from group_members where group_id = $1 for update"#, group_id)
            .fetch_all(&mut *tx)
            .await?;

        let miembro = sqlx::query!(r#"select is_admin from group_members where group_id = $1 and user_id = $2"#, group_id, user_id,)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(miembro) = miembro else {
            tx.rollback().await?;
            return Ok(false);
        };

        if miembro.is_admin {
            let managers: i64 = sqlx::query!(r#"select count(*) as "n!" from group_members where group_id = $1 and is_admin"#, group_id)
                .fetch_one(&mut *tx)
                .await?
                .n;
            let total: i64 = sqlx::query!(r#"select count(*) as "n!" from group_members where group_id = $1"#, group_id)
                .fetch_one(&mut *tx)
                .await?
                .n;
            if managers == 1 && total > 1 {
                tx.rollback().await?;
                return Ok(false);
            }
        }

        sqlx::query!(r#"delete from group_members where group_id = $1 and user_id = $2"#, group_id, user_id,)
            .execute(&mut *tx)
            .await?;

        if !resource_ids_a_revocar.is_empty() {
            // Sólo se revoca lo que este grupo era su única vía de acceso: si
            // además tiene un permiso directo (por ejemplo, quedó como Owner
            // al transferirse la propiedad) o lo ve por otro grupo, conserva
            // su envelope. Borrarlo lo dejaría con un permiso que ya no
            // puede descifrar. La membresía ya se borró arriba, así que este
            // grupo no cuenta como "otro grupo".
            sqlx::query!(
                r#"
                delete from secret_envelopes se
                where se.user_id = $1 and se.resource_id = any($2)
                  and not exists (
                      select 1 from permissions p
                      where p.subject_type = 'resource' and p.subject_id = se.resource_id
                        and p.grantee_type = 'user' and p.grantee_id = $1
                  )
                  and not exists (
                      select 1 from permissions p
                      join group_members gm on gm.group_id = p.grantee_id and gm.user_id = $1
                      where p.subject_type = 'resource' and p.subject_id = se.resource_id and p.grantee_type = 'group'
                  )
                "#,
                user_id,
                resource_ids_a_revocar,
            )
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(true)
    }

    async fn es_miembro(&self, group_id: Uuid, user_id: Uuid) -> Result<bool, RepoError> {
        let fila = sqlx::query!(
            r#"select 1 as "existe!" from group_members where group_id = $1 and user_id = $2"#,
            group_id,
            user_id,
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(fila.is_some())
    }

    async fn miembro(&self, group_id: Uuid, user_id: Uuid) -> Result<Option<Miembro>, RepoError> {
        let fila = sqlx::query!(
            r#"select gm.user_id, gm.is_admin, u.email, u.display_name
               from group_members gm join users u on u.id = gm.user_id
               where gm.group_id = $1 and gm.user_id = $2"#,
            group_id,
            user_id,
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(fila.map(|f| Miembro {
            user_id: f.user_id,
            is_admin: f.is_admin,
            email: f.email,
            display_name: f.display_name,
        }))
    }

    async fn es_manager_de_alguno(&self, user_id: Uuid, group_ids: &[Uuid]) -> Result<bool, RepoError> {
        let fila = sqlx::query!(
            r#"
            select 1 as "existe!" from group_members
            where user_id = $1 and is_admin and group_id = any($2)
            limit 1
            "#,
            user_id,
            group_ids,
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(fila.is_some())
    }

    async fn set_admin(&self, group_id: Uuid, user_id: Uuid, is_admin: bool) -> Result<bool, RepoError> {
        let mut tx = self.pool.begin().await?;

        sqlx::query!(r#"select 1 as "x!" from group_members where group_id = $1 for update"#, group_id)
            .fetch_all(&mut *tx)
            .await?;

        if !is_admin {
            let miembro = sqlx::query!(r#"select is_admin from group_members where group_id = $1 and user_id = $2"#, group_id, user_id,)
                .fetch_optional(&mut *tx)
                .await?;
            let Some(miembro) = miembro else {
                tx.rollback().await?;
                return Ok(false);
            };
            if miembro.is_admin {
                let managers: i64 =
                    sqlx::query!(r#"select count(*) as "n!" from group_members where group_id = $1 and is_admin"#, group_id,)
                        .fetch_one(&mut *tx)
                        .await?
                        .n;
                if managers == 1 {
                    tx.rollback().await?;
                    return Ok(false);
                }
            }
        }

        sqlx::query!(
            r#"update group_members set is_admin = $3 where group_id = $1 and user_id = $2"#,
            group_id,
            user_id,
            is_admin,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn miembros_de(&self, group_id: Uuid) -> Result<Vec<Miembro>, RepoError> {
        let filas = sqlx::query!(
            r#"select gm.user_id, gm.is_admin, u.email, u.display_name
               from group_members gm join users u on u.id = gm.user_id
               where gm.group_id = $1 order by gm.created_at"#,
            group_id,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(filas
            .into_iter()
            .map(|f| Miembro {
                user_id: f.user_id,
                is_admin: f.is_admin,
                email: f.email,
                display_name: f.display_name,
            })
            .collect())
    }

    async fn grupos_de(&self, user_id: Uuid) -> Result<Vec<GrupoDeUsuario>, RepoError> {
        let filas = sqlx::query!(
            r#"select g.id as group_id, g.name, gm.is_admin
               from group_members gm join groups g on g.id = gm.group_id and g.deleted_at is null
               where gm.user_id = $1 order by g.name"#,
            user_id,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(filas
            .into_iter()
            .map(|f| GrupoDeUsuario { group_id: f.group_id, name: f.name, is_admin: f.is_admin })
            .collect())
    }

    async fn es_admin_de_algun_grupo(&self, user_id: Uuid) -> Result<bool, RepoError> {
        let fila = sqlx::query!(r#"select 1 as "existe!" from group_members where user_id = $1 and is_admin limit 1"#, user_id,)
            .fetch_optional(&self.pool)
            .await?;
        Ok(fila.is_some())
    }

    async fn grupos_administrados_por(&self, user_id: Uuid) -> Result<Vec<Uuid>, RepoError> {
        let filas = sqlx::query!(r#"select group_id from group_members where user_id = $1 and is_admin"#, user_id,)
            .fetch_all(&self.pool)
            .await?;
        Ok(filas.into_iter().map(|f| f.group_id).collect())
    }

    async fn grupo_administrado_con_membresia_previa(
        &self,
        actor_id: Uuid,
        target_id: Uuid,
        antes_de: time::OffsetDateTime,
    ) -> Result<Option<Uuid>, RepoError> {
        let fila = sqlx::query!(
            r#"
            select gm_t.group_id
            from group_members gm_t
            join group_members gm_a
              on gm_a.group_id = gm_t.group_id and gm_a.user_id = $1 and gm_a.is_admin
            join groups g on g.id = gm_t.group_id and g.deleted_at is null
            where gm_t.user_id = $2
              and gm_t.created_at < $3
              and gm_t.added_by is distinct from $1
            order by gm_t.group_id
            limit 1
            "#,
            actor_id,
            target_id,
            antes_de,
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(fila.map(|f| f.group_id))
    }

    async fn grupos_gestionados_de(&self, user_id: Uuid) -> Result<Vec<GrupoDeUsuario>, RepoError> {
        let filas = sqlx::query!(
            r#"
            select g.id as group_id, g.name, gm.is_admin
            from group_members gm
            join groups g on g.id = gm.group_id and g.deleted_at is null
            where gm.user_id = $1 and g.parent_group_id is null and g.managed_by_directory_sync
            order by g.name
            "#,
            user_id,
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(filas
            .into_iter()
            .map(|f| GrupoDeUsuario { group_id: f.group_id, name: f.name, is_admin: f.is_admin })
            .collect())
    }
}

#[derive(Clone)]
pub struct PgOrganizationRepository {
    pub pool: sqlx::PgPool,
}

impl OrganizationRepository for PgOrganizationRepository {
    async fn max_group_depth(&self) -> Result<i32, RepoError> {
        let fila = sqlx::query!(r#"select max_group_depth from organizations where id = 1"#)
            .fetch_one(&self.pool)
            .await?;
        Ok(fila.max_group_depth)
    }
}
