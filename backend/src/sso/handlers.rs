// Autor: Athan Espinoza

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::auth::extractor::{AdminUser, AuthenticatedUser};
use crate::auth::models::ResultadoVerify;
use crate::error::ApiError;
use crate::me::dto::ReautenticacionRequest;
use crate::me::handlers::exigir_passphrase;
use crate::state::AppState;

use super::dto::{ActualizarSsoConfigRequest, CallbackQuery, LoginCompletoResponse, SsoConfigResponse, VincularResponse};
use super::models::SsoConfig;
use super::repository::{PgLoginStateRepository, PgSsoConfigRepository, PgSsoIdentityRepository};
use super::service::{ResultadoCallback, SsoService};
use crate::auth::repository::PgUserRepository;

type Servicio<'a> = SsoService<'a, PgSsoConfigRepository, PgSsoIdentityRepository, PgLoginStateRepository, PgUserRepository>;

/// Adónde vuelve el IdP. Pendiente #133: por defecto, la página
/// `/sso/callback` de la web en la dirección pública (`ELLKAN_RP_ORIGIN`),
/// que le pasa `code`/`state` a `GET /auth/sso/oidc/callback` con `fetch`:
/// la sesión llega en el cuerpo y nunca pasa por una URL.
/// `ELLKAN_SSO_REDIRECT_URL` la reemplaza (debe coincidir con la registrada
/// en el IdP).
fn redirect_url(_state: &AppState) -> String {
    std::env::var("ELLKAN_SSO_REDIRECT_URL").unwrap_or_else(|_| {
        let origen = std::env::var("ELLKAN_RP_ORIGIN").unwrap_or_else(|_| "http://localhost:8080".to_string());
        format!("{}/sso/callback", origen.trim_end_matches('/'))
    })
}

/// QA-31 (login CSRF / fijación de sesión): el `state` se ata al navegador
/// que empezó el flujo con una cookie que guarda su hash. Un callback que
/// llega a otro navegador (alguien le hace abrir a la víctima un link con el
/// `code` y el `state` del atacante) no trae la cookie y se rechaza.
const COOKIE_STATE: &str = "ellkan_sso";

fn hash_state(state: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(state.as_bytes()))
}

fn cookie_state(valor: &str, max_age: i64) -> HeaderValue {
    let segura = std::env::var("ELLKAN_RP_ORIGIN").is_ok_and(|o| o.trim().starts_with("https://"));
    let cookie = format!(
        "{COOKIE_STATE}={valor}; Path=/auth/sso; Max-Age={max_age}; HttpOnly; SameSite=Lax{}",
        if segura { "; Secure" } else { "" }
    );
    HeaderValue::from_str(&cookie).expect("cookie ASCII")
}

fn cookie_coincide(headers: &HeaderMap, state: &str) -> bool {
    let esperado = hash_state(state);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|par| par.trim().split_once('='))
        .any(|(nombre, valor)| {
            nombre == COOKIE_STATE
                && valor.len() == esperado.len()
                && valor.bytes().zip(esperado.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
        })
}

fn servicio(state: &AppState) -> Servicio<'_> {
    SsoService {
        config: &state.sso_config,
        identities: &state.sso_identities,
        login_state: &state.sso_login_state,
        usuarios: &state.usuarios,
        redirect_url: redirect_url(state),
        eventos: state.eventos.clone(),
    }
}

#[allow(clippy::type_complexity)]
fn auth_service(
    state: &AppState,
) -> crate::auth::service::AuthService<
    '_,
    PgUserRepository,
    crate::auth::repository::PgAuthChallengeRepository,
    crate::auth::repository::PgSessionRepository,
    crate::auth::repository::PgKnownDeviceRepository,
    crate::auth::repository::PgDeviceChallengeRepository,
    crate::mfa::repository::PgMfaPolicyRepository,
    crate::mfa::repository::PgTotpCredentialRepository,
    crate::mfa::repository::PgMfaChallengeRepository,
    crate::smtp_config::repository::PgSmtpConfigRepository,
    crate::self_registration::repository::PgSelfRegistrationPolicyRepository,
    PgUserRepository,
> {
    crate::auth::service::AuthService {
        usuarios: &state.usuarios,
        challenges: &state.challenges,
        sesiones: &state.sesiones,
        dispositivos: &state.dispositivos,
        desafios_dispositivo: &state.desafios_dispositivo,
        mfa_policy: &state.mfa_policy,
        mfa_totp: &state.mfa_totp,
        mfa_challenges: &state.mfa_challenges,
        smtp_config: &state.smtp_config,
        self_registration: &state.self_registration_policy,
        email_verification: &state.usuarios,
        eventos: state.eventos.clone(),
        directorio: Some(&state.directorio),
    }
}

pub async fn config(State(state): State<AppState>, _admin: AdminUser) -> Result<Json<SsoConfigResponse>, ApiError> {
    let c = servicio(&state).config().await?;
    Ok(Json(SsoConfigResponse {
        issuer_url: c.issuer_url,
        client_id: c.client_id,
        jit_provisioning_enabled: c.jit_provisioning_enabled,
        groups_claim: c.groups_claim,
    }))
}

pub async fn actualizar_config(
    State(state): State<AppState>,
    admin: AdminUser,
    Json(req): Json<ActualizarSsoConfigRequest>,
) -> Result<Json<SsoConfigResponse>, ApiError> {
    let nueva = SsoConfig {
        issuer_url: req.issuer_url,
        client_id: req.client_id,
        jit_provisioning_enabled: req.jit_provisioning_enabled,
        groups_claim: req
            .groups_claim
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty())
            .unwrap_or_else(|| "groups".into()),
    };
    let c = servicio(&state).actualizar_config(admin.user_id, nueva).await?;
    Ok(Json(SsoConfigResponse {
        issuer_url: c.issuer_url,
        client_id: c.client_id,
        jit_provisioning_enabled: c.jit_provisioning_enabled,
        groups_claim: c.groups_claim,
    }))
}

/// `GET /auth/sso/{provider}/redirect` — sólo `oidc` implementado (SAML
/// pospuesto, F-17). Redirect real (302) para un browser; nuestros tests de
/// integración lo siguen manualmente para poder inspeccionar la URL.
pub async fn redirect(State(state): State<AppState>, Path(provider): Path<String>) -> Result<Response, ApiError> {
    if provider != "oidc" {
        return Ok((StatusCode::NOT_FOUND, "proveedor no soportado").into_response());
    }
    let (url, sso_state) = servicio(&state).iniciar(None).await?;
    let mut respuesta = Redirect::to(&url).into_response();
    respuesta.headers_mut().append(header::SET_COOKIE, cookie_state(&hash_state(&sso_state), 600));
    Ok(respuesta)
}

/// `POST /me/sso/link` (QA-31): la única forma de vincular el inicio de
/// sesión de la organización a una cuenta que ya existe. Devuelve la URL del
/// IdP y deja la cookie del `state`; al volver, el callback vincula la
/// identidad a esta cuenta en vez de iniciar sesión.
pub async fn vincular(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Json(req): Json<ReautenticacionRequest>,
) -> Result<Response, ApiError> {
    exigir_passphrase(&state, auth.user_id, &req.auth_key_b64).await?;
    let (url, sso_state) = servicio(&state).iniciar(Some(auth.user_id)).await?;
    let mut respuesta = Json(VincularResponse { authorization_url: url }).into_response();
    respuesta.headers_mut().append(header::SET_COOKIE, cookie_state(&hash_state(&sso_state), 600));
    Ok(respuesta)
}

/// `POST /me/sso/unlink`: quita el vínculo, con la misma reautenticación.
pub async fn desvincular(
    State(state): State<AppState>,
    auth: AuthenticatedUser,
    Json(req): Json<ReautenticacionRequest>,
) -> Result<StatusCode, ApiError> {
    exigir_passphrase(&state, auth.user_id, &req.auth_key_b64).await?;
    servicio(&state).desvincular(auth.user_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn callback(
    State(state): State<AppState>,
    Path(provider): Path<String>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, ApiError> {
    if provider != "oidc" {
        return Err(crate::error::DomainError::NotFound.into());
    }
    // QA-31: antes de consumir el `state`, que no se pueda quemar desde otro navegador.
    if !cookie_coincide(&headers, &query.state) {
        return Err(crate::error::DomainError::InvalidCredentials.into());
    }
    let borrar_cookie = cookie_state("", 0);
    let user = match servicio(&state).resolver_callback(query.code, &query.state).await? {
        ResultadoCallback::Login(user, grupos) => {
            if let Some(grupos) = grupos {
                aplicar_grupos_sso(&state, user.id, &grupos).await;
            }
            user
        }
        ResultadoCallback::Vinculado(_) => {
            let mut respuesta = Json(LoginCompletoResponse { estado: "vinculado".into(), session_id: None }).into_response();
            respuesta.headers_mut().append(header::SET_COOKIE, borrar_cookie);
            return Ok(respuesta);
        }
    };

    // SSO no tiene un `device_token_hash` real (es un redirect 302 del IdP,
    // no un fetch con el token de `localStorage` adjunto) — un slice vacío
    // nunca matchea ningún hash real de `known_devices`, así que esto
    // equivale a "MFA nunca recordado por SSO", el mismo comportamiento que
    // ya tenía antes de este cambio.
    let resultado = auth_service(&state).resolver_tras_f02(user, &[], false).await?;

    // ELK-01 (#147, a2): la sesión que sale del IdP queda marcada; es la única
    // con la que se pueden enrolar las claves de una cuenta nueva.
    let id_emitido = match &resultado {
        ResultadoVerify::SesionCompleta(s) => Some(s.id),
        ResultadoVerify::PendienteMfa { session_id }
        | ResultadoVerify::RequiereConfigurarMfa { session_id }
        | ResultadoVerify::RequiereCambiarPassphrase { session_id } => Some(*session_id),
        ResultadoVerify::PendienteDispositivo { .. } => None,
    };
    if let Some(id) = id_emitido {
        state.sesiones.marcar_emitida_por_sso(id).await.map_err(crate::error::DomainError::from)?;
    }

    let mut respuesta = Json(match resultado {
        ResultadoVerify::SesionCompleta(s) => LoginCompletoResponse { estado: "completo".into(), session_id: Some(s.id) },
        ResultadoVerify::PendienteMfa { session_id } => {
            LoginCompletoResponse { estado: "pendiente_mfa".into(), session_id: Some(session_id) }
        }
        ResultadoVerify::RequiereConfigurarMfa { session_id } => {
            LoginCompletoResponse { estado: "requiere_configurar_mfa".into(), session_id: Some(session_id) }
        }
        // SSO JIT/linking nunca marca `must_change_passphrase` (sólo
        // `AuthService::crear_por_admin` lo hace) — inalcanzable en la
        // práctica, pero el match tiene que ser exhaustivo igual.
        ResultadoVerify::RequiereCambiarPassphrase { session_id } => {
            LoginCompletoResponse { estado: "requiere_cambiar_passphrase".into(), session_id: Some(session_id) }
        }
        ResultadoVerify::PendienteDispositivo { .. } => unreachable!("SSO nunca pasa por F-02"),
    })
    .into_response();
    respuesta.headers_mut().append(header::SET_COOKIE, borrar_cookie);
    Ok(respuesta)
}

/// spec/15 §4.1 (#55): ajusta los grupos de `user_id` a los del claim del
/// IdP. Sólo toca grupos vinculados a la fuente `oidc`; nunca uno armado a
/// mano. Altas en grupos que ya comparten recursos quedan pendientes (#54).
/// Un error acá no frena el login (queda en el log).
async fn aplicar_grupos_sso(state: &AppState, user_id: uuid::Uuid, grupos: &[String]) {
    use crate::groups::repository::{GroupMemberRepository, GroupRepository};
    use crate::resources::repository::PermissionRepository;
    let mut deseados = std::collections::HashSet::new();
    for g in grupos {
        let nombre: String = g.chars().filter(|c| !c.is_control()).take(100).collect();
        match state.grupos.resolver_vinculado("oidc", &g.to_lowercase(), &nombre).await {
            Ok(id) => {
                deseados.insert(id);
                if let Err(e) = state.grupos.agregar_desde_directorio(id, user_id).await {
                    tracing::warn!(error = %e, "SSO: no se pudo agregar al grupo {nombre}");
                }
            }
            Err(e) => tracing::warn!(error = %e, "SSO: no se pudo resolver el grupo {nombre}"),
        }
    }
    let actuales = match state.grupos.vinculados_de(user_id, "oidc").await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "SSO: no se pudieron leer los grupos actuales");
            return;
        }
    };
    for group_id in actuales.into_iter().filter(|g| !deseados.contains(g)) {
        let recursos = state.permisos.recursos_por_grantee("group", group_id).await.unwrap_or_default();
        if let Err(e) = state.miembros_de_grupo.quitar(group_id, user_id, &recursos).await {
            tracing::warn!(error = %e, "SSO: no se pudo quitar del grupo {group_id}");
        }
    }
}

/// spec/15 §4.2 (#55): `POST /auth/sso/oidc/backchannel-logout` (OIDC
/// Back-Channel Logout 1.0). El IdP avisa que la sesión de alguien terminó
/// (baja, logout en otra app): se cierran TODAS sus sesiones de Ellkan
/// (rota `security_stamp`). Token repetido (`jti`) → 400. Sin sesión: tiene
/// el límite de solicitudes por IP de las rutas públicas.
pub async fn backchannel_logout(
    State(state): State<AppState>,
    Path(provider): Path<String>,
    axum::Form(form): axum::Form<std::collections::HashMap<String, String>>,
) -> Response {
    let rechazo = |m: &str| {
        let mut r = (
            axum::http::StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid_request", "error_description": m })),
        )
            .into_response();
        r.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
        r
    };
    if provider != "oidc" {
        return rechazo("proveedor desconocido");
    }
    let Some(token) = form.get("logout_token") else {
        return rechazo("falta logout_token");
    };
    let (user_id, jti) = match servicio(&state).verificar_logout_token(token).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = ?e, "back-channel logout rechazado");
            return rechazo("logout_token inválido");
        }
    };
    match sqlx::query("insert into sso_logout_tokens (jti) values ($1)").bind(&jti).execute(&state.pool).await {
        Ok(_) => {}
        Err(sqlx::Error::Database(db)) if db.is_unique_violation() => return rechazo("logout_token repetido"),
        Err(e) => {
            tracing::error!(error = %e, "back-channel logout: no se pudo anotar el jti");
            return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "").into_response();
        }
    }
    if let Some(user_id) = user_id {
        if let Err(e) = sqlx::query("update users set security_stamp = gen_random_uuid() where id = $1")
            .bind(user_id)
            .execute(&state.pool)
            .await
        {
            tracing::error!(error = %e, "back-channel logout: no se pudieron cerrar las sesiones");
            return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "").into_response();
        }
        let _ = state.eventos.send(crate::eventos::DomainEvent::Auditoria(
            crate::audit::models::EventoAuditoria::nuevo(crate::audit::models::AuditEventType::SsoBackchannelLogout, None)
                .con_sujeto("user", user_id),
        ));
    }
    let mut r = axum::http::StatusCode::OK.into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    r
}

/// #56: receptor push de Shared Signals (SSF, RFC 8935) para eventos CAEP/
/// RISC del IdP. El cuerpo es un SET firmado (`application/secevent+jwt`):
/// - `risc/account-disabled`, `risc/account-purged` → desactivar la cuenta
///   (rota `security_stamp`: las sesiones abiertas mueren en el acto);
/// - `caep/session-revoked`, `caep/credential-change`,
///   `risc/sessions-revoked`, `risc/account-credential-change-required` →
///   cerrar todas sus sesiones;
/// - `ssf/verification` y el resto → se aceptan sin efecto (y se auditan).
///
/// Nunca reactiva cuentas (`account-enabled` sólo se audita): eso lo decide
/// un admin o el sync. Un `jti` repetido se rechaza (anti-replay compartido
/// con el back-channel logout).
pub async fn ssf_eventos(State(state): State<AppState>, Path(provider): Path<String>, cuerpo: String) -> Response {
    let rechazo = |err: &str, m: &str| {
        (axum::http::StatusCode::BAD_REQUEST, Json(serde_json::json!({ "err": err, "description": m }))).into_response()
    };
    if provider != "oidc" {
        return rechazo("invalid_request", "proveedor desconocido");
    }
    let servicio = servicio(&state);
    let claims = match servicio.verificar_set(cuerpo.trim()).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = ?e, "SSF: SET rechazado");
            return rechazo("authentication_failed", "SET inválido");
        }
    };
    let jti = claims.get("jti").and_then(|v| v.as_str()).unwrap_or_default().to_string();
    match sqlx::query("insert into sso_logout_tokens (jti) values ($1)")
        .bind(format!("ssf:{jti}"))
        .execute(&state.pool)
        .await
    {
        Ok(_) => {}
        Err(sqlx::Error::Database(db)) if db.is_unique_violation() => return rechazo("invalid_request", "SET repetido"),
        Err(e) => {
            tracing::error!(error = %e, "SSF: no se pudo anotar el jti");
            return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "").into_response();
        }
    }

    let eventos = claims.get("events").and_then(|e| e.as_object()).cloned().unwrap_or_default();
    for (tipo, evento) in &eventos {
        // SSF 1.0 pone el sujeto en `sub_id`; CAEP previo, dentro del evento.
        let sujeto = claims.get("sub_id").or_else(|| evento.get("subject")).cloned().unwrap_or_default();
        let user_id = match servicio.usuario_de_sujeto(&sujeto).await {
            Ok(u) => u,
            Err(e) => {
                tracing::error!(error = ?e, "SSF: no se pudo resolver el sujeto");
                return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "").into_response();
            }
        };
        let corto = tipo.rsplit('/').next().unwrap_or(tipo).to_string();
        let accion = match corto.as_str() {
            "account-disabled" | "account-purged" => "desactivar",
            "session-revoked" | "sessions-revoked" | "credential-change" | "account-credential-change-required" => "cerrar_sesiones",
            _ => "ninguna",
        };
        if let Some(uid) = user_id {
            let sql = match accion {
                "desactivar" => {
                    Some("update users set active = false, security_stamp = gen_random_uuid() where id = $1 and deleted_at is null")
                }
                "cerrar_sesiones" => Some("update users set security_stamp = gen_random_uuid() where id = $1"),
                _ => None,
            };
            if let Some(sql) = sql {
                match sqlx::query(sql).bind(uid).execute(&state.pool).await {
                    // La baja se anuncia como cualquier otra: el consumidor de
                    // revocación avisa al escritorio que borre la bóveda.
                    Ok(r) if accion == "desactivar" && r.rows_affected() == 1 => {
                        let _ = state.eventos.send(crate::eventos::DomainEvent::Auditoria(
                            crate::audit::models::EventoAuditoria::nuevo(crate::audit::models::AuditEventType::UserDeactivated, None)
                                .con_sujeto("user", uid),
                        ));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::error!(error = %e, "SSF: no se pudo aplicar el evento");
                        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "").into_response();
                    }
                }
            }
        }
        let mut entrada = crate::audit::models::EventoAuditoria::nuevo(crate::audit::models::AuditEventType::SsfEventReceived, None)
            .con_metadata(serde_json::json!({ "evento": corto, "accion": accion, "jti": jti, "sujeto_resuelto": user_id.is_some() }));
        if let Some(uid) = user_id {
            entrada = entrada.con_sujeto("user", uid);
        }
        let _ = state.eventos.send(crate::eventos::DomainEvent::Auditoria(entrada));
    }
    axum::http::StatusCode::ACCEPTED.into_response()
}
