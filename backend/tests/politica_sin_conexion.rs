// Autor: Athan Espinoza

//! spec/15 §7 (#56): la política de TTL sin conexión — la fija un admin, la
//! lee cualquier sesión (la app vinculada) y queda auditada.

mod common;

use serde_json::{Value, json};

#[tokio::test]
async fn el_admin_fija_el_ttl_y_cualquier_sesion_lo_lee() {
    let entorno = common::levantar().await;
    let admin = common::registrar(&entorno, "admin@test.ellkan").await;
    common::promover_admin(&entorno.pool, admin.user_id).await;
    let s_admin = common::login(&entorno, &admin).await;
    let ana = common::registrar(&entorno, "ana@test.ellkan").await;
    let s_ana = common::login(&entorno, &ana).await;

    let leer = |sesion| {
        let c = entorno.cliente.clone();
        let url = format!("{}/offline-policy", entorno.base);
        async move { c.get(url).bearer_auth(sesion).send().await.unwrap().json::<Value>().await.unwrap() }
    };
    assert_eq!(leer(s_ana).await["offline_max_hours"], Value::Null, "por defecto, sin límite");

    let put = |sesion, cuerpo: Value| {
        let c = entorno.cliente.clone();
        let url = format!("{}/admin/offline-policy", entorno.base);
        async move { c.put(url).bearer_auth(sesion).json(&cuerpo).send().await.unwrap().status().as_u16() }
    };
    assert_eq!(put(s_ana, json!({ "offline_max_hours": 24 })).await, 403, "sólo admins");
    assert_eq!(put(s_admin, json!({ "offline_max_hours": 0 })).await, 400);
    assert_eq!(put(s_admin, json!({ "offline_max_hours": 24 })).await, 200);
    assert_eq!(leer(s_ana).await["offline_max_hours"], 24);
    assert_eq!(put(s_admin, json!({ "offline_max_hours": null })).await, 200);
    assert_eq!(leer(s_ana).await["offline_max_hours"], Value::Null);

    let mut n = 0i64;
    for _ in 0..50 {
        n = sqlx::query_scalar("select count(*) from audit_log_entries where event_type = 'offline_policy.updated'")
            .fetch_one(&entorno.pool)
            .await
            .unwrap();
        if n >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(n, 2);
}
