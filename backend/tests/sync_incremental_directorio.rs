// Autor: Athan Espinoza

//! spec/15 §2.1 (#53): corrida incremental (sólo lo cambiado desde el cursor,
//! sin detectar borrados) entre reconciliaciones completas, con búsqueda
//! paginada. Contra el OpenLDAP de prueba (`levantar-fixtures.sh`).

mod common;

use serde_json::{Value, json};
use uuid::Uuid;

fn ldap_url() -> String {
    std::env::var("ELLKAN_TEST_LDAP_URL").unwrap_or_else(|_| "ldaps://localhost:6360".to_string())
}

async fn aplicar(entorno: &common::Entorno, sesion: Uuid, consulta: &str) -> Value {
    let resp = entorno
        .cliente
        .post(format!("{}/admin/directory-sync/apply?{consulta}", entorno.base))
        .bearer_auth(sesion)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{:?}", resp.text().await);
    resp.json().await.unwrap()
}

fn ldap(args: &[&str], ldif: &str) {
    use std::io::Write;
    let mut hijo = std::process::Command::new("docker")
        .args(["exec", "-i", "ellkan-test-ldap"])
        .args(args)
        .args(["-x", "-H", "ldap://localhost", "-D", "cn=admin,dc=ellkan-test,dc=example", "-w", "admin_password"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("docker");
    hijo.stdin.take().unwrap().write_all(ldif.as_bytes()).unwrap();
    assert!(hijo.wait().unwrap().success(), "{args:?}");
}

#[tokio::test]
async fn la_incremental_trae_lo_nuevo_y_la_completa_detecta_las_bajas() {
    let entorno = common::levantar().await;
    let admin = common::registrar(&entorno, "admin@test.ellkan").await;
    common::promover_admin(&entorno.pool, admin.user_id).await;
    let s = common::login(&entorno, &admin).await;
    let resp = entorno
        .cliente
        .put(format!("{}/admin/directory-sync/config", entorno.base))
        .bearer_auth(s)
        .json(&json!({
            "ldap_url": ldap_url(),
            "bind_dn": "cn=admin,dc=ellkan-test,dc=example",
            "bind_password": "admin_password",
            "base_dn": "ou=people,dc=ellkan-test,dc=example",
            "attribute_mapping": { "external_id": "uid", "email": "mail", "display_name": "cn" },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Primera corrida: completa aunque se pida incremental (no hay cursor).
    aplicar(&entorno, s, "incremental=true").await;
    let cursor: Option<String> = sqlx::query_scalar("select sync_cursor from directory_sync_config")
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert!(cursor.as_deref().is_some_and(|c| c.len() == 15 && c.ends_with('Z')), "{cursor:?}");

    // Una cuenta del directorio que ya no está (borrada): la incremental no la ve.
    sqlx::query(
        "insert into users (email, display_name, external_id, managed_by, role_id, email_verified_at)
         values ('ida@test.ellkan', 'ida', 'ida-borrada', 'directory_sync', (select id from roles where name = 'user'), now())",
    )
    .execute(&entorno.pool)
    .await
    .unwrap();

    // Alguien nuevo en el directorio: la incremental lo trae.
    let uid = format!("nuevo{}", std::process::id());
    ldap(
        &["ldapadd"],
        &format!(
            "dn: uid={uid},ou=people,dc=ellkan-test,dc=example\nobjectClass: inetOrgPerson\nuid: {uid}\ncn: Nuevo\nsn: Nuevo\nmail: {uid}@ellkan-test.example\n"
        ),
    );
    let r = aplicar(&entorno, s, "incremental=true").await;
    let creado: i64 = sqlx::query_scalar("select count(*) from users where external_id = $1")
        .bind(&uid)
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert_eq!(creado, 1, "la incremental trae el alta: {r}");
    let activa: bool = sqlx::query_scalar("select active from users where external_id = 'ida-borrada'")
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert!(activa, "la incremental no detecta borrados");

    // La completa sí (con confirmación por si el tope de bajas la frena).
    aplicar(&entorno, s, "confirm_mass_deactivation=true").await;
    let activa: bool = sqlx::query_scalar("select active from users where external_id = 'ida-borrada'")
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert!(!activa, "la completa da de baja lo que ya no está");
    let completa: Option<time::OffsetDateTime> = sqlx::query_scalar("select last_full_sync_at from directory_sync_config")
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert!(completa.is_some());

    ldap(&["ldapdelete"], &format!("uid={uid},ou=people,dc=ellkan-test,dc=example\n"));
}
