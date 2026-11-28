// Autor: Athan Espinoza

//! spec/15 §6 (#54): grupos desde varias fuentes del directorio, vinculados
//! por id estable (un renombre conserva el grupo), y miembros pendientes que
//! completa un manager. Contra el OpenLDAP de prueba (`levantar-fixtures.sh`,
//! `uid=carol` en `ou=people`).

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ellkan_crypto::{aead, sellado};
use secrecy::SecretBox;
use serde_json::{Value, json};
use uuid::Uuid;

fn ldap_url() -> String {
    std::env::var("ELLKAN_TEST_LDAP_URL").unwrap_or_else(|_| "ldaps://localhost:6360".to_string())
}

async fn configurar(entorno: &common::Entorno, sesion: Uuid, fuentes: Value) {
    let resp = entorno
        .cliente
        .put(format!("{}/admin/directory-sync/config", entorno.base))
        .bearer_auth(sesion)
        .json(&json!({
            "ldap_url": ldap_url(),
            "bind_dn": "cn=admin,dc=ellkan-test,dc=example",
            "bind_password": "admin_password",
            "base_dn": "ou=people,dc=ellkan-test,dc=example",
            "attribute_mapping": { "external_id": "uid", "email": "mail", "display_name": "cn" },
            "sync_groups": true,
            "group_sources": fuentes,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);
}

async fn aplicar(entorno: &common::Entorno, sesion: Uuid) {
    let resp = entorno
        .cliente
        .post(format!("{}/admin/directory-sync/apply?confirm_mass_deactivation=true", entorno.base))
        .bearer_auth(sesion)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);
}

async fn grupo(entorno: &common::Entorno, nombre: &str) -> Option<Uuid> {
    sqlx::query_scalar("select id from groups where name = $1 and deleted_at is null")
        .bind(nombre)
        .fetch_optional(&entorno.pool)
        .await
        .unwrap()
}

async fn estado(entorno: &common::Entorno, group_id: Uuid, user_id: Uuid) -> Option<String> {
    sqlx::query_scalar("select status from group_members where group_id = $1 and user_id = $2")
        .bind(group_id)
        .bind(user_id)
        .fetch_optional(&entorno.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn varias_fuentes_vinculo_estable_y_miembros_pendientes() {
    let entorno = common::levantar().await;
    let admin = common::registrar(&entorno, "admin@test.ellkan").await;
    common::promover_admin(&entorno.pool, admin.user_id).await;
    let s_admin = common::login(&entorno, &admin).await;
    // Cuenta enrolada que el directorio conoce como `uid=carol`.
    let dave = common::registrar(&entorno, "carol@ellkan-test.example").await;
    sqlx::query("update users set external_id = 'carol', managed_by = 'directory_sync' where id = $1")
        .bind(dave.user_id)
        .execute(&entorno.pool)
        .await
        .unwrap();

    // Validación: tipo desconocido y atributo prohibido.
    let resp = entorno
        .cliente
        .put(format!("{}/admin/directory-sync/config", entorno.base))
        .bearer_auth(s_admin)
        .json(&json!({ "ldap_url": ldap_url(), "group_sources": [{ "kind": "attribute", "attribute": "userPassword" }] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    configurar(
        &entorno,
        s_admin,
        json!([
            { "kind": "ou", "prefix": "OU - " },
            { "kind": "attribute", "attribute": "sn", "prefix": "Apellido - " },
            // Sin `allow`: no trae ningún grupo del directorio (§6.3).
            { "kind": "member_of" }
        ]),
    )
    .await;
    aplicar(&entorno, s_admin).await;

    let ou = grupo(&entorno, "OU - people").await.expect("grupo de la OU");
    let apellido = grupo(&entorno, "Apellido - Prueba").await.expect("grupo del atributo");
    assert_eq!(estado(&entorno, ou, dave.user_id).await.as_deref(), Some("active"));
    assert_eq!(estado(&entorno, apellido, dave.user_id).await.as_deref(), Some("active"));
    let vinculo: String = sqlx::query_scalar("select external_id from group_external_links where group_id = $1")
        .bind(ou)
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert!(vinculo.starts_with("uuid:"), "la OU se vincula por su entryUUID, no por el nombre: {vinculo}");

    // Renombre: cambia el prefijo → el MISMO grupo, con el nombre nuevo.
    configurar(&entorno, s_admin, json!([{ "kind": "ou", "prefix": "Área - " }])).await;
    aplicar(&entorno, s_admin).await;
    assert_eq!(grupo(&entorno, "Área - people").await, Some(ou), "renombrado, no recreado");
    assert_eq!(estado(&entorno, apellido, dave.user_id).await, None, "salió del grupo que la fuente ya no trae");

    // Pendiente: el grupo ya comparte un recurso cuando dave vuelve a entrar.
    let dek = SecretBox::new(Box::new(ellkan_crypto::aleatoriedad::bytes_aleatorios::<32>()));
    let recurso = Uuid::now_v7();
    let mut aad = Vec::new();
    aad.extend_from_slice(recurso.as_bytes());
    aad.extend_from_slice(admin.user_id.as_bytes());
    let meta = aead::cifrar(&dek, b"{}", &aad).unwrap();
    let secreto = aead::cifrar(&dek, b"{\"password\":\"x\"}", &aad).unwrap();
    let resp = entorno
        .cliente
        .post(format!("{}/resources", entorno.base))
        .bearer_auth(s_admin)
        .json(&json!({
            "id": recurso,
            "resource_type_slug": "login-password",
            "metadata_ciphertext_b64": B64.encode(&meta.ciphertext),
            "metadata_nonce_b64": B64.encode(meta.nonce),
            "sealed_dek_b64": B64.encode(sellado::sellar_dek(admin.x25519.publica(), &dek)),
            "secret_ciphertext_b64": B64.encode(&secreto.ciphertext),
            "secret_nonce_b64": B64.encode(secreto.nonce),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    sqlx::query("delete from group_members where group_id = $1 and user_id = $2")
        .bind(ou)
        .bind(dave.user_id)
        .execute(&entorno.pool)
        .await
        .unwrap();
    sqlx::query(
        "insert into permissions (subject_type, subject_id, grantee_type, grantee_id, level) values ('resource', $1, 'group', $2, 'read')",
    )
    .bind(recurso)
    .bind(ou)
    .execute(&entorno.pool)
    .await
    .unwrap();
    aplicar(&entorno, s_admin).await;
    assert_eq!(estado(&entorno, ou, dave.user_id).await.as_deref(), Some("pending_envelopes"));

    let resp = entorno
        .cliente
        .get(format!("{}/groups/pending-members", entorno.base))
        .bearer_auth(s_admin)
        .send()
        .await
        .unwrap();
    let pendientes: Value = resp.json().await.unwrap();
    let p = pendientes
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["user_id"] == dave.user_id.to_string())
        .expect("dave pendiente");
    assert_eq!(p["resource_ids"], json!([recurso]));

    // Un tercero sin permiso sobre el grupo no ve pendientes ni completa.
    let otro = common::registrar(&entorno, "otro@test.ellkan").await;
    let s_otro = common::login(&entorno, &otro).await;
    let resp = entorno
        .cliente
        .get(format!("{}/groups/pending-members", entorno.base))
        .bearer_auth(s_otro)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.json::<Value>().await.unwrap(), json!([]));

    let cuerpo = json!({ "envelopes": [{
        "resource_id": recurso,
        "sealed_dek_b64": B64.encode(sellado::sellar_dek(dave.x25519.publica(), &dek)),
        "secret_ciphertext_b64": B64.encode(&secreto.ciphertext),
        "secret_nonce_b64": B64.encode(secreto.nonce),
    }]});
    let url = format!("{}/groups/{ou}/members/{}/envelopes", entorno.base, dave.user_id);
    let resp = entorno.cliente.post(&url).bearer_auth(s_otro).json(&cuerpo).send().await.unwrap();
    assert_eq!(resp.status(), 403);
    let resp = entorno
        .cliente
        .post(&url)
        .bearer_auth(s_admin)
        .json(&json!({ "envelopes": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400, "tienen que cubrir los recursos que le faltan");
    let resp = entorno.cliente.post(&url).bearer_auth(s_admin).json(&cuerpo).send().await.unwrap();
    assert_eq!(resp.status(), 204);
    assert_eq!(estado(&entorno, ou, dave.user_id).await.as_deref(), Some("active"));
    let sobres: i64 = sqlx::query_scalar("select count(*) from secret_envelopes where resource_id = $1 and user_id = $2")
        .bind(recurso)
        .bind(dave.user_id)
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert_eq!(sobres, 1);
}
