// Autor: Athan Espinoza

#![allow(async_fn_in_trait)]

use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::RepoError;

use super::models::{LoginState, SsoConfig};

pub trait SsoConfigRepository {
    async fn obtener(&self) -> Result<SsoConfig, RepoError>;
    async fn actualizar(&self, config: &SsoConfig) -> Result<(), RepoError>;
}

pub trait SsoIdentityRepository {
    async fn buscar_user_id_por_identidad(&self, provider: &str, provider_user_id: &str) -> Result<Option<Uuid>, RepoError>;

    async fn vincular(&self, user_id: Uuid, provider: &str, provider_user_id: &str, metadata: serde_json::Value) -> Result<(), RepoError>;

    /// `false` si la cuenta no tenía identidad de ese proveedor.
    async fn desvincular(&self, user_id: Uuid, provider: &str) -> Result<bool, RepoError>;

    /// #56: si la cuenta tiene una identidad de ese proveedor.
    async fn tiene_identidad(&self, user_id: Uuid, provider: &str) -> Result<bool, RepoError>;
}

pub trait LoginStateRepository {
    async fn crear(
        &self,
        state: &str,
        nonce: &str,
        pkce_verifier: &str,
        expires_at: OffsetDateTime,
        link_user_id: Option<Uuid>,
    ) -> Result<(), RepoError>;

    /// Consume (marca usado) un `state` pendiente — devuelve `None` si no
    /// existía, ya estaba consumido, o venció (un `state` reutilizado o
    /// falsificado no debe validar nunca, sea cual sea el motivo).
    async fn consumir(&self, state: &str) -> Result<Option<LoginState>, RepoError>;
}

#[derive(Clone)]
pub struct PgSsoConfigRepository {
    pub pool: sqlx::PgPool,
}

impl SsoConfigRepository for PgSsoConfigRepository {
    async fn obtener(&self) -> Result<SsoConfig, RepoError> {
        let fila = sqlx::query!(
            r#"select issuer_url, client_id, jit_provisioning_enabled, groups_claim from sso_config where organization_id = 1"#,
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(SsoConfig {
            issuer_url: fila.issuer_url,
            client_id: fila.client_id,
            jit_provisioning_enabled: fila.jit_provisioning_enabled,
            groups_claim: fila.groups_claim,
        })
    }

    async fn actualizar(&self, config: &SsoConfig) -> Result<(), RepoError> {
        sqlx::query!(
            r#"
            update sso_config set issuer_url = $1, client_id = $2, jit_provisioning_enabled = $3, groups_claim = $4
            where organization_id = 1
            "#,
            config.issuer_url,
            config.client_id,
            config.jit_provisioning_enabled,
            config.groups_claim,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct PgSsoIdentityRepository {
    pub pool: sqlx::PgPool,
}

impl SsoIdentityRepository for PgSsoIdentityRepository {
    async fn desvincular(&self, user_id: Uuid, provider: &str) -> Result<bool, RepoError> {
        let resultado = sqlx::query!(r#"delete from sso_identities where user_id = $1 and provider = $2"#, user_id, provider)
            .execute(&self.pool)
            .await?;
        Ok(resultado.rows_affected() > 0)
    }

    async fn tiene_identidad(&self, user_id: Uuid, provider: &str) -> Result<bool, RepoError> {
        let existe = sqlx::query_scalar!(
            r#"select exists(select 1 from sso_identities where user_id = $1 and provider = $2) as "existe!""#,
            user_id,
            provider,
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(existe)
    }

    async fn buscar_user_id_por_identidad(&self, provider: &str, provider_user_id: &str) -> Result<Option<Uuid>, RepoError> {
        let fila = sqlx::query!(
            r#"select user_id from sso_identities where provider = $1 and provider_user_id = $2"#,
            provider,
            provider_user_id,
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(fila.map(|f| f.user_id))
    }

    async fn vincular(&self, user_id: Uuid, provider: &str, provider_user_id: &str, metadata: serde_json::Value) -> Result<(), RepoError> {
        sqlx::query!(
            r#"
            insert into sso_identities (user_id, provider, provider_user_id, provider_metadata)
            values ($1, $2, $3, $4)
            on conflict (provider, provider_user_id) do nothing
            "#,
            user_id,
            provider,
            provider_user_id,
            metadata,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct PgLoginStateRepository {
    pub pool: sqlx::PgPool,
}

impl LoginStateRepository for PgLoginStateRepository {
    async fn crear(
        &self,
        state: &str,
        nonce: &str,
        pkce_verifier: &str,
        expires_at: OffsetDateTime,
        link_user_id: Option<Uuid>,
    ) -> Result<(), RepoError> {
        sqlx::query("insert into sso_login_state (state, nonce, pkce_verifier, expires_at, link_user_id) values ($1, $2, $3, $4, $5)")
            .bind(state)
            .bind(nonce)
            .bind(pkce_verifier)
            .bind(expires_at)
            .bind(link_user_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn consumir(&self, state: &str) -> Result<Option<LoginState>, RepoError> {
        let fila: Option<(String, String, String, OffsetDateTime, Option<Uuid>)> = sqlx::query_as(
            r#"
            update sso_login_state set consumed_at = now()
            where state = $1 and consumed_at is null and expires_at > now()
            returning state, nonce, pkce_verifier, expires_at, link_user_id
            "#,
        )
        .bind(state)
        .fetch_optional(&self.pool)
        .await?;
        Ok(fila.map(|(state, nonce, pkce_verifier, expires_at, link_user_id)| LoginState {
            state,
            nonce,
            pkce_verifier,
            expires_at,
            link_user_id,
        }))
    }
}
