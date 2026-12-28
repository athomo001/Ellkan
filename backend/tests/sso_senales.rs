// Autor: Athan Espinoza

//! #55/#56: señales que el IdP empuja a Ellkan, contra un IdP falso local
//! (discovery + JWKS con una clave ES256 de `ring`):
//! - back-channel logout (OIDC Back-Channel Logout 1.0): cierra las sesiones
//!   y rechaza el mismo `logout_token` repetido;
//! - SSF/CAEP/RISC (RFC 8935): `account-disabled` desactiva la cuenta,
//!   `session-revoked` sólo cierra sesiones, un SET firmado con otra clave o
//!   sobre una cuenta sin identidad SSO no hace nada.

mod common;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use uuid::Uuid;

const CLIENT_ID: &str = "ellkan-test";

struct IdpFalso {
    issuer: String,
    clave: EcdsaKeyPair,
}

fn clave_nueva() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap()
}

impl IdpFalso {
    async fn levantar() -> Self {
        let clave = clave_nueva();
        let publica = clave.public_key().as_ref().to_vec();
        let escucha = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", escucha.local_addr().unwrap());
        let jwks = json!({ "keys": [{
            "kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig",
            "x": B64.encode(&publica[1..33]), "y": B64.encode(&publica[33..65]),
        }] });
        let discovery = json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/auth"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["ES256"],
        });
        let app = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                axum::routing::get(move || async move { axum::Json(discovery) }),
            )
            .route("/jwks", axum::routing::get(move || async move { axum::Json(jwks) }));
        tokio::spawn(async move { axum::serve(escucha, app).await.unwrap() });
        Self { issuer, clave }
    }

    fn firmar_con(clave: &EcdsaKeyPair, claims: &Value) -> String {
        let cabecera = B64.encode(json!({ "alg": "ES256", "kid": "k1", "typ": "JWT" }).to_string());
        let cuerpo = B64.encode(claims.to_string());
        let entrada = format!("{cabecera}.{cuerpo}");
        let firma = clave.sign(&SystemRandom::new(), entrada.as_bytes()).unwrap();
        format!("{entrada}.{}", B64.encode(firma.as_ref()))
    }

    fn firmar(&self, claims: &Value) -> String {
        Self::firmar_con(&self.clave, claims)
    }
}

fn ahora() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// Admin + SSO apuntando al IdP falso + una cuenta con identidad `sub`.
async fn preparar(idp: &IdpFalso, sub: &str) -> (common::Entorno, common::Usuario, Uuid) {
    let entorno = common::levantar().await;
    let admin = common::registrar(&entorno, "admin@test.ellkan").await;
    common::promover_admin(&entorno.pool, admin.user_id).await;
    let sesion_admin = common::login(&entorno, &admin).await;
    let resp = entorno
        .cliente
        .put(format!("{}/admin/sso-config", entorno.base))
        .bearer_auth(sesion_admin)
        .json(&json!({ "issuer_url": idp.issuer, "client_id": CLIENT_ID, "jit_provisioning_enabled": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);

    let ana = common::registrar(&entorno, "ana@test.ellkan").await;
    sqlx::query("insert into sso_identities (user_id, provider, provider_user_id) values ($1, 'oidc', $2)")
        .bind(ana.user_id)
        .bind(sub)
        .execute(&entorno.pool)
        .await
        .unwrap();
    let sesion = common::login(&entorno, &ana).await;
    (entorno, ana, sesion)
}

async fn estado_sesion(entorno: &common::Entorno, sesion: Uuid) -> u16 {
    entorno
        .cliente
        .get(format!("{}/resources", entorno.base))
        .bearer_auth(sesion)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

async fn enviar_set(entorno: &common::Entorno, set: String) -> reqwest::Response {
    entorno
        .cliente
        .post(format!("{}/auth/sso/oidc/ssf", entorno.base))
        .header("content-type", "application/secevent+jwt")
        .body(set)
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn backchannel_logout_cierra_sesiones_y_rechaza_repetidos() {
    let idp = IdpFalso::levantar().await;
    let (entorno, _ana, sesion) = preparar(&idp, "sub-ana").await;
    assert_eq!(estado_sesion(&entorno, sesion).await, 200);

    let token = idp.firmar(&json!({
        "iss": idp.issuer, "aud": CLIENT_ID, "iat": ahora(), "exp": ahora() + 120, "jti": "lo-1", "sub": "sub-ana",
        "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
    }));
    let url = format!("{}/auth/sso/oidc/backchannel-logout", entorno.base);
    let resp = entorno.cliente.post(&url).form(&[("logout_token", &token)]).send().await.unwrap();
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);
    assert_eq!(estado_sesion(&entorno, sesion).await, 401, "la sesión muere en el acto");

    let resp = entorno.cliente.post(&url).form(&[("logout_token", &token)]).send().await.unwrap();
    assert_eq!(resp.status(), 400, "el mismo jti no se acepta dos veces");

    // Con nonce (es un id_token, no un logout_token) → rechazado.
    let con_nonce = idp.firmar(&json!({
        "iss": idp.issuer, "aud": CLIENT_ID, "iat": ahora(), "jti": "lo-2", "sub": "sub-ana", "nonce": "x",
        "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
    }));
    let resp = entorno.cliente.post(&url).form(&[("logout_token", &con_nonce)]).send().await.unwrap();
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn ssf_session_revoked_cierra_y_account_disabled_desactiva() {
    let idp = IdpFalso::levantar().await;
    let (entorno, ana, sesion) = preparar(&idp, "sub-ana").await;
    let sujeto = json!({ "format": "iss_sub", "iss": idp.issuer, "sub": "sub-ana" });

    // Firmado con otra clave → rechazado, sin efecto.
    let falso = IdpFalso::firmar_con(
        &clave_nueva(),
        &json!({
            "iss": idp.issuer, "aud": CLIENT_ID, "iat": ahora(), "jti": "s-0", "sub_id": sujeto,
            "events": { "https://schemas.openid.net/secevent/risc/event-type/account-disabled": {} },
        }),
    );
    assert_eq!(enviar_set(&entorno, falso).await.status(), 400);
    assert_eq!(estado_sesion(&entorno, sesion).await, 200);

    // session-revoked (forma CAEP previa: sujeto dentro del evento).
    let set = idp.firmar(&json!({
        "iss": idp.issuer, "aud": [CLIENT_ID], "iat": ahora(), "jti": "s-1",
        "events": { "https://schemas.openid.net/secevent/caep/event-type/session-revoked": { "subject": sujeto } },
    }));
    let resp = enviar_set(&entorno, set.clone()).await;
    assert_eq!(resp.status(), 202, "{:?}", resp.text().await);
    assert_eq!(estado_sesion(&entorno, sesion).await, 401);
    assert_eq!(enviar_set(&entorno, set).await.status(), 400, "SET repetido");
    let (activa,): (bool,) = sqlx::query_as("select active from users where id = $1")
        .bind(ana.user_id)
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert!(activa, "session-revoked no desactiva la cuenta");

    // Por email, a una cuenta SIN identidad SSO → aceptado pero sin efecto.
    let beto = common::registrar(&entorno, "beto@test.ellkan").await;
    let set = idp.firmar(&json!({
        "iss": idp.issuer, "aud": CLIENT_ID, "iat": ahora(), "jti": "s-2",
        "sub_id": { "format": "email", "email": "beto@test.ellkan" },
        "events": { "https://schemas.openid.net/secevent/risc/event-type/account-disabled": {} },
    }));
    assert_eq!(enviar_set(&entorno, set).await.status(), 202);
    let (activa,): (bool,) = sqlx::query_as("select active from users where id = $1")
        .bind(beto.user_id)
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert!(activa, "un IdP no apaga cuentas que no maneja");

    // account-disabled (SSF 1.0: `sub_id`) → desactivada.
    let set = idp.firmar(&json!({
        "iss": idp.issuer, "aud": CLIENT_ID, "iat": ahora(), "jti": "s-3", "sub_id": sujeto,
        "events": { "https://schemas.openid.net/secevent/risc/event-type/account-disabled": {} },
    }));
    assert_eq!(enviar_set(&entorno, set).await.status(), 202);
    let (activa,): (bool,) = sqlx::query_as("select active from users where id = $1")
        .bind(ana.user_id)
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert!(!activa);

    // Se anuncia como baja (es lo que escucha la revocación remota).
    let mut bajas = 0i64;
    for _ in 0..50 {
        bajas = sqlx::query_scalar("select count(*) from audit_log_entries where event_type = 'user.deactivated'")
            .fetch_one(&entorno.pool)
            .await
            .unwrap();
        if bajas > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(bajas, 1);
}
