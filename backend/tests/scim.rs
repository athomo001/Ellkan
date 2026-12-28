// Autor: Athan Espinoza

//! F-18: alta idempotente por `externalId`, conflicto de email con cuenta
//! no-SCIM, y desactivación que invalida una sesión ya abierta de
//! inmediato.

mod common;

use serde_json::{Value, json};

async fn crear_token_scim(entorno: &common::Entorno, sesion_admin: uuid::Uuid) -> String {
    let resp = entorno
        .cliente
        .post(format!("{}/admin/scim-tokens", entorno.base))
        .bearer_auth(sesion_admin)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);
    let cuerpo: Value = resp.json().await.unwrap();
    cuerpo["token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn sin_token_scim_valido_falla() {
    let entorno = common::levantar().await;
    let resp = entorno
        .cliente
        .post(format!("{}/scim/v2/Users", entorno.base))
        .json(&json!({ "externalId": "x1", "userName": "x@test.ellkan" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn reintentar_el_mismo_external_id_no_crea_duplicado() {
    let entorno = common::levantar().await;
    let admin = common::registrar(&entorno, "admin@test.ellkan").await;
    common::promover_admin(&entorno.pool, admin.user_id).await;
    let sesion_admin = common::login(&entorno, &admin).await;
    let token = crear_token_scim(&entorno, sesion_admin).await;

    let payload = json!({
        "externalId": "okta-001",
        "userName": "dave@test.ellkan",
        "emails": [{ "value": "dave@test.ellkan" }],
    });

    let resp = entorno
        .cliente
        .post(format!("{}/scim/v2/Users", entorno.base))
        .bearer_auth(&token)
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{:?}", resp.text().await);

    let resp = entorno
        .cliente
        .post(format!("{}/scim/v2/Users", entorno.base))
        .bearer_auth(&token)
        .json(&payload)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409, "reintentar el mismo externalId no debe crear un duplicado");

    let count: (i64,) = sqlx::query_as("select count(*) from users where external_id = 'okta-001'")
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert_eq!(count.0, 1);
}

#[tokio::test]
async fn conflicto_de_email_con_cuenta_no_scim_falla_sin_modificarla() {
    let entorno = common::levantar().await;
    let admin = common::registrar(&entorno, "admin@test.ellkan").await;
    common::promover_admin(&entorno.pool, admin.user_id).await;
    let sesion_admin = common::login(&entorno, &admin).await;
    let token = crear_token_scim(&entorno, sesion_admin).await;

    let manual = common::registrar(&entorno, "manual@test.ellkan").await;

    let resp = entorno
        .cliente
        .post(format!("{}/scim/v2/Users", entorno.base))
        .bearer_auth(&token)
        .json(&json!({
            "externalId": "okta-002",
            "userName": "manual@test.ellkan",
            "emails": [{ "value": "manual@test.ellkan" }],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409, "un email ya usado por una cuenta no-SCIM no debe fusionarse ni pisarse");

    let fila: (Option<String>,) = sqlx::query_as("select external_id from users where id = $1")
        .bind(manual.user_id)
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert_eq!(fila.0, None, "la cuenta manual no debe haberse tocado");
}

#[tokio::test]
async fn desactivar_via_scim_invalida_sesion_abierta_de_inmediato() {
    let entorno = common::levantar().await;
    let admin = common::registrar(&entorno, "admin@test.ellkan").await;
    common::promover_admin(&entorno.pool, admin.user_id).await;
    let sesion_admin = common::login(&entorno, &admin).await;
    let token = crear_token_scim(&entorno, sesion_admin).await;

    let resp = entorno
        .cliente
        .post(format!("{}/scim/v2/Users", entorno.base))
        .bearer_auth(&token)
        .json(&json!({
            "externalId": "okta-003",
            "userName": "erin@test.ellkan",
            "emails": [{ "value": "erin@test.ellkan" }],
        }))
        .send()
        .await
        .unwrap();
    let creado: Value = resp.json().await.unwrap();
    let user_id: uuid::Uuid = creado["id"].as_str().unwrap().parse().unwrap();

    // La cuenta SCIM-provisioned todavía no completó su propio enrolamiento
    // criptográfico — para simular "sesión ya abierta" se inserta una
    // sesión directo por SQL con el `security_stamp` vigente del usuario
    // (mismo invariante que produciría un login real).
    let stamp: (uuid::Uuid,) = sqlx::query_as("select security_stamp from users where id = $1")
        .bind(user_id)
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    let session_id: (uuid::Uuid,) = sqlx::query_as(
        "insert into sessions (user_id, security_stamp, mfa_verified_at, expires_at) values ($1, $2, now(), now() + interval '1 hour') returning id",
    )
    .bind(user_id)
    .bind(stamp.0)
    .fetch_one(&entorno.pool)
    .await
    .unwrap();

    let resp = entorno
        .cliente
        .get(format!("{}/resources", entorno.base))
        .bearer_auth(session_id.0)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "la sesión insertada debe funcionar antes de desactivar");

    let resp = entorno
        .cliente
        .patch(format!("{}/scim/v2/Users/{user_id}", entorno.base))
        .bearer_auth(&token)
        .json(&json!({ "Operations": [{ "op": "replace", "value": { "active": false } }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);

    let resp = entorno
        .cliente
        .get(format!("{}/resources", entorno.base))
        .bearer_auth(session_id.0)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401, "la sesión debe invalidarse de inmediato, no sólo al expirar");
}

/// Regresión de seguridad (auditoría 2026-08-12, H-08): antes no existía
/// ningún camino para revocar un token SCIM comprometido — este test cubre
/// los tres endpoints nuevos (`GET`/`DELETE /admin/scim-tokens`) de punta a
/// punta: listar, revocar, y confirmar que el token revocado deja de servir.
#[tokio::test]
async fn revocar_token_scim_lo_invalida_de_inmediato() {
    let entorno = common::levantar().await;
    let admin = common::registrar(&entorno, "admin@test.ellkan").await;
    common::promover_admin(&entorno.pool, admin.user_id).await;
    let sesion_admin = common::login(&entorno, &admin).await;

    let token = crear_token_scim(&entorno, sesion_admin).await;

    // Funciona antes de revocar.
    let resp = entorno
        .cliente
        .get(format!("{}/scim/v2/Users", entorno.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "el token recién creado debería funcionar");

    // Listado: aparece, sin revocar, sin exponer el token ni su hash.
    let resp = entorno
        .cliente
        .get(format!("{}/admin/scim-tokens", entorno.base))
        .bearer_auth(sesion_admin)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);
    let listado: Value = resp.json().await.unwrap();
    let filas = listado.as_array().unwrap();
    assert_eq!(filas.len(), 1);
    assert!(filas[0]["revoked_at"].is_null());
    let token_id = filas[0]["id"].as_str().unwrap().to_string();
    assert!(
        filas[0].get("token").is_none() && filas[0].get("token_hash").is_none(),
        "el listado nunca debe exponer el token ni su hash"
    );

    // Un no-admin no puede revocar.
    let otro = common::registrar(&entorno, "otro@test.ellkan").await;
    let sesion_otro = common::login(&entorno, &otro).await;
    let resp = entorno
        .cliente
        .delete(format!("{}/admin/scim-tokens/{token_id}", entorno.base))
        .bearer_auth(sesion_otro)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    // El admin revoca.
    let resp = entorno
        .cliente
        .delete(format!("{}/admin/scim-tokens/{token_id}", entorno.base))
        .bearer_auth(sesion_admin)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);

    // El token revocado ya no sirve.
    let resp = entorno
        .cliente
        .get(format!("{}/scim/v2/Users", entorno.base))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401, "un token SCIM revocado no debería seguir funcionando");

    // Revocar de nuevo (o un id inexistente) es idempotente, nunca error.
    let resp = entorno
        .cliente
        .delete(format!("{}/admin/scim-tokens/{token_id}", entorno.base))
        .bearer_auth(sesion_admin)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);

    let resp = entorno
        .cliente
        .get(format!("{}/admin/scim-tokens", entorno.base))
        .bearer_auth(sesion_admin)
        .send()
        .await
        .unwrap();
    let listado: Value = resp.json().await.unwrap();
    assert!(
        !listado.as_array().unwrap()[0]["revoked_at"].is_null(),
        "el listado debe reflejar que quedó revocado"
    );
}

/// #55: SCIM `/Groups`: crear con miembros, filtrar por nombre, agregar y
/// quitar por PATCH (forma de Entra), y borrar (los miembros salen).
#[tokio::test]
async fn ciclo_de_grupos_scim() {
    let entorno = common::levantar().await;
    let admin = common::registrar(&entorno, "admin@test.ellkan").await;
    common::promover_admin(&entorno.pool, admin.user_id).await;
    let sesion_admin = common::login(&entorno, &admin).await;
    let token = crear_token_scim(&entorno, sesion_admin).await;
    let ana = common::registrar(&entorno, "ana@test.ellkan").await;
    let beto = common::registrar(&entorno, "beto@test.ellkan").await;
    let url = format!("{}/scim/v2/Groups", entorno.base);

    let resp = entorno
        .cliente
        .post(&url)
        .bearer_auth(&token)
        .json(&json!({ "displayName": "Ventas", "externalId": "okta-g1", "members": [{ "value": ana.user_id }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{:?}", resp.text().await);
    let grupo: Value = resp.json().await.unwrap();
    let id = grupo["id"].as_str().unwrap().to_string();
    assert_eq!(grupo["members"].as_array().unwrap().len(), 1);

    let lista: Value = entorno
        .cliente
        .get(&url)
        .query(&[("filter", "displayName eq \"Ventas\"")])
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lista["totalResults"], 1);

    let resp = entorno
        .cliente
        .patch(format!("{url}/{id}"))
        .bearer_auth(&token)
        .json(&json!({ "Operations": [
            { "op": "add", "path": "members", "value": [{ "value": beto.user_id }] },
            { "op": "remove", "path": format!("members[value eq \"{}\"]", ana.user_id) },
            { "op": "replace", "path": "displayName", "value": "Ventas LATAM" }
        ] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);
    let grupo: Value = resp.json().await.unwrap();
    assert_eq!(grupo["displayName"], "Ventas LATAM");
    let miembros: Vec<&str> = grupo["members"].as_array().unwrap().iter().map(|m| m["value"].as_str().unwrap()).collect();
    assert_eq!(miembros, vec![beto.user_id.to_string().as_str()]);

    let resp = entorno.cliente.delete(format!("{url}/{id}")).bearer_auth(&token).send().await.unwrap();
    assert_eq!(resp.status(), 204);
    let resp = entorno.cliente.get(format!("{url}/{id}")).bearer_auth(&token).send().await.unwrap();
    assert_eq!(resp.status(), 404);
    let quedan: (i64,) = sqlx::query_as("select count(*) from group_members where group_id = $1::uuid")
        .bind(&id)
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert_eq!(quedan.0, 0);

    // Un grupo armado a mano no es visible por SCIM.
    let manual: (uuid::Uuid,) = sqlx::query_as("insert into groups (name) values ('Manual') returning id")
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    let resp = entorno.cliente.get(format!("{url}/{}", manual.0)).bearer_auth(&token).send().await.unwrap();
    assert_eq!(resp.status(), 404);
}

/// Un grupo del proveedor con el nombre de uno armado a mano no lo adopta.
#[tokio::test]
async fn no_adopta_un_grupo_manual_con_el_mismo_nombre() {
    use ellkan_backend::groups::repository::{GroupRepository, PgGroupRepository};

    let entorno = common::levantar().await;
    let manual: uuid::Uuid = sqlx::query_scalar("insert into groups (name) values ('Finanzas') returning id")
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    let grupos = PgGroupRepository { pool: entorno.pool.clone() };
    let externo = grupos.resolver_vinculado("scim", "ext-1", "Finanzas").await.unwrap();
    assert_ne!(externo, manual);
    assert_eq!(grupos.resolver_vinculado("oidc", "finanzas", "Finanzas").await.unwrap(), externo);
}

#[tokio::test]
async fn un_grupo_borrado_no_deja_managers() {
    use ellkan_backend::groups::repository::{GroupRepository, PgGroupRepository};

    let entorno = common::levantar().await;
    let usuario = common::registrar(&entorno, "manager@test.ellkan").await;
    let grupo: uuid::Uuid = sqlx::query_scalar("insert into groups (name) values ('Viejo') returning id")
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    sqlx::query("insert into group_members (group_id, user_id, is_admin) values ($1, $2, true)")
        .bind(grupo)
        .bind(usuario.user_id)
        .execute(&entorno.pool)
        .await
        .unwrap();
    PgGroupRepository { pool: entorno.pool.clone() }.eliminar(grupo).await.unwrap();
    let managers: i64 = sqlx::query_scalar("select count(*) from group_members where is_admin and user_id = $1")
        .bind(usuario.user_id)
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert_eq!(managers, 0);
}

/// Formas en que Entra/Okta dan de baja: filtro por userName, `"False"` como
/// texto, `PUT` y `DELETE`.
#[tokio::test]
async fn las_bajas_se_aplican_en_los_formatos_de_los_proveedores() {
    let entorno = common::levantar().await;
    let admin = common::registrar(&entorno, "admin@test.ellkan").await;
    common::promover_admin(&entorno.pool, admin.user_id).await;
    let token = crear_token_scim(&entorno, common::login(&entorno, &admin).await).await;
    let base = format!("{}/scim/v2/Users", entorno.base);
    let creado: Value = entorno
        .cliente
        .post(&base)
        .bearer_auth(&token)
        .json(&json!({ "externalId": "okta-9", "userName": "baja@test.ellkan", "emails": [{ "value": "baja@test.ellkan" }] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let url = format!("{base}/{}", creado["id"].as_str().unwrap());

    let lista: Value = entorno
        .cliente
        .get(&base)
        .query(&[("filter", r#"userName eq "baja@test.ellkan""#)])
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(lista["totalResults"], 1);

    let patch = json!({ "Operations": [{ "op": "Replace", "path": "active", "value": "False" }] });
    let resp: Value = entorno
        .cliente
        .patch(&url)
        .bearer_auth(&token)
        .json(&patch)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["active"], false);
    let resp: Value = entorno
        .cliente
        .put(&url)
        .bearer_auth(&token)
        .json(&json!({ "active": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(resp["active"], true);
    assert_eq!(entorno.cliente.delete(&url).bearer_auth(&token).send().await.unwrap().status(), 204);
    let resp: Value = entorno.cliente.get(&url).bearer_auth(&token).send().await.unwrap().json().await.unwrap();
    assert_eq!(resp["active"], false);
}
