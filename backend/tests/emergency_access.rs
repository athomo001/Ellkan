// Autor: Athan Espinoza

//! F-36: designar contacto, aceptar, denegar por política, aprobación
//! explícita del titular, y el job de timeout liberando por vencimiento sin
//! respuesta.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};

#[tokio::test]
async fn flujo_designar_aceptar_solicitar_aprobar() {
    let entorno = common::levantar().await;

    let titular = common::registrar(&entorno, "titular@test.ellkan").await;
    let sesion_titular = common::login(&entorno, &titular).await;
    let contacto = common::registrar(&entorno, "contacto@test.ellkan").await;
    let sesion_contacto = common::login(&entorno, &contacto).await;

    let resp = entorno
        .cliente
        .post(format!("{}/me/emergency-access", entorno.base))
        .bearer_auth(sesion_titular)
        .json(&json!({
            "grantee_id": contacto.user_id,
            "access_level": "view",
            "sealed_material_b64": B64.encode([7u8; 80]),
            "wait_time_days": 7,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let cuerpo: Value = resp.json().await.unwrap();
    let id = cuerpo["id"].as_str().unwrap().to_string();
    assert_eq!(cuerpo["status"], "invited");

    // El contacto no puede pedir acceso antes de aceptar.
    let resp = entorno
        .cliente
        .post(format!("{}/me/emergency-access/{id}/request", entorno.base))
        .bearer_auth(sesion_contacto)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    let resp = entorno
        .cliente
        .post(format!("{}/me/emergency-access/{id}/accept", entorno.base))
        .bearer_auth(sesion_contacto)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let resp = entorno
        .cliente
        .post(format!("{}/me/emergency-access/{id}/request", entorno.base))
        .bearer_auth(sesion_contacto)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Antes de aprobar, el material no se expone.
    let resp = entorno
        .cliente
        .get(format!("{}/me/emergency-access", entorno.base))
        .bearer_auth(sesion_contacto)
        .send()
        .await
        .unwrap();
    let lista: Value = resp.json().await.unwrap();
    let fila = lista.as_array().unwrap().iter().find(|f| f["id"] == id).unwrap();
    assert_eq!(fila["sealed_material_b64"], Value::Null, "sin aprobar, el material no debe exponerse");
    // Pendiente #131: la lista dice quién es la otra persona; la propia queda vacía.
    assert_eq!(fila["granter"]["email"], "titular@test.ellkan");
    assert_eq!(fila["grantee"]["email"], "");

    // El propio contacto no puede auto-aprobarse.
    let resp = entorno
        .cliente
        .post(format!("{}/me/emergency-access/{id}/approve", entorno.base))
        .bearer_auth(sesion_contacto)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    let resp = entorno
        .cliente
        .post(format!("{}/me/emergency-access/{id}/approve", entorno.base))
        .bearer_auth(sesion_titular)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let resp = entorno
        .cliente
        .get(format!("{}/me/emergency-access", entorno.base))
        .bearer_auth(sesion_contacto)
        .send()
        .await
        .unwrap();
    let lista: Value = resp.json().await.unwrap();
    let fila = lista.as_array().unwrap().iter().find(|f| f["id"] == id).unwrap();
    assert_eq!(B64.decode(fila["sealed_material_b64"].as_str().unwrap()).unwrap(), [7u8; 80]);
}

#[tokio::test]
async fn deshabilitado_por_politica_rechaza_nueva_designacion() {
    let entorno = common::levantar().await;

    let admin = common::registrar(&entorno, "admin@test.ellkan").await;
    common::promover_admin(&entorno.pool, admin.user_id).await;
    let sesion_admin = common::login(&entorno, &admin).await;
    let contacto = common::registrar(&entorno, "contacto@test.ellkan").await;

    let resp = entorno
        .cliente
        .put(format!("{}/admin/emergency-access-policy", entorno.base))
        .bearer_auth(sesion_admin)
        .json(&json!({ "enabled": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let resp = entorno
        .cliente
        .post(format!("{}/me/emergency-access", entorno.base))
        .bearer_auth(sesion_admin)
        .json(&json!({
            "grantee_id": contacto.user_id,
            "access_level": "view",
            "sealed_material_b64": B64.encode([0u8; 80]),
            "wait_time_days": 7,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403, "con la feature deshabilitada, designar debe fallar explícito");
}

#[tokio::test]
async fn el_titular_puede_revocar_y_desaparece_del_listado() {
    let entorno = common::levantar().await;

    let titular = common::registrar(&entorno, "titular@test.ellkan").await;
    let sesion_titular = common::login(&entorno, &titular).await;
    let contacto = common::registrar(&entorno, "contacto@test.ellkan").await;

    let resp = entorno
        .cliente
        .post(format!("{}/me/emergency-access", entorno.base))
        .bearer_auth(sesion_titular)
        .json(&json!({
            "grantee_id": contacto.user_id,
            "access_level": "takeover",
            "sealed_material_b64": B64.encode(b"x"),
            "wait_time_days": 7,
        }))
        .send()
        .await
        .unwrap();
    let cuerpo: Value = resp.json().await.unwrap();
    let id = cuerpo["id"].as_str().unwrap();

    let resp = entorno
        .cliente
        .delete(format!("{}/me/emergency-access/{id}", entorno.base))
        .bearer_auth(sesion_titular)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let resp = entorno
        .cliente
        .get(format!("{}/me/emergency-access", entorno.base))
        .bearer_auth(sesion_titular)
        .send()
        .await
        .unwrap();
    let lista: Value = resp.json().await.unwrap();
    assert!(lista.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn solicitud_vencida_se_resuelve_por_timeout_via_repositorio() {
    use ellkan_backend::emergency_access::repository::{
        EmergencyAccessRepository, EmergencyAccessRequestRepository, PgEmergencyAccessRepository, PgEmergencyAccessRequestRepository,
    };

    let entorno = common::levantar().await;

    let titular = common::registrar(&entorno, "titular@test.ellkan").await;
    let sesion_titular = common::login(&entorno, &titular).await;
    let contacto = common::registrar(&entorno, "contacto@test.ellkan").await;
    let sesion_contacto = common::login(&entorno, &contacto).await;

    let resp = entorno
        .cliente
        .post(format!("{}/me/emergency-access", entorno.base))
        .bearer_auth(sesion_titular)
        .json(&json!({
            "grantee_id": contacto.user_id,
            "access_level": "view",
            "sealed_material_b64": B64.encode([0u8; 80]),
            "wait_time_days": 1,
        }))
        .send()
        .await
        .unwrap();
    let cuerpo: Value = resp.json().await.unwrap();
    let id: uuid::Uuid = cuerpo["id"].as_str().unwrap().parse().unwrap();

    entorno
        .cliente
        .post(format!("{}/me/emergency-access/{id}/accept", entorno.base))
        .bearer_auth(sesion_contacto)
        .send()
        .await
        .unwrap();
    entorno
        .cliente
        .post(format!("{}/me/emergency-access/{id}/request", entorno.base))
        .bearer_auth(sesion_contacto)
        .send()
        .await
        .unwrap();

    // Simula que el plazo de 1 día ya venció, sin que el titular respondiera.
    sqlx::query("update emergency_access_requests set requested_at = now() - interval '2 days' where emergency_access_id = $1")
        .bind(id)
        .execute(&entorno.pool)
        .await
        .unwrap();

    let accesos = PgEmergencyAccessRepository { pool: entorno.pool.clone() };
    let requests = PgEmergencyAccessRequestRepository { pool: entorno.pool.clone() };

    let vencidas = requests.listar_vencidas().await.unwrap();
    assert_eq!(vencidas.len(), 1, "la solicitud vencida debe aparecer en el listado del job");
    assert_eq!(vencidas[0].1, titular.user_id);

    let resuelta = requests.resolver(vencidas[0].0.id, "granted_by_timeout").await.unwrap();
    assert!(resuelta);
    accesos.marcar_status(id, "confirmed").await.unwrap();

    let resp = entorno
        .cliente
        .get(format!("{}/me/emergency-access", entorno.base))
        .bearer_auth(sesion_contacto)
        .send()
        .await
        .unwrap();
    let lista: Value = resp.json().await.unwrap();
    let fila = lista.as_array().unwrap().iter().find(|f| f["id"] == id.to_string()).unwrap();
    assert_eq!(fila["status"], "confirmed");
    assert_eq!(
        B64.decode(fila["sealed_material_b64"].as_str().unwrap()).unwrap(),
        [0u8; 80],
        "tras el timeout, el contacto debe poder leer el material sin aprobación explícita"
    );
}

/// Regresión H-30 (auditoría 2026-08-12): el job de timeout (F-36) ignoraba
/// el resultado de `resolver` (una CAS `where status = 'pending'`) — si el
/// titular ya había aprobado/rechazado la solicitud en el ínterin (antes de
/// que el job la procesara, pero después de que quedó "vencida"), el job
/// seguía adelante igual y auditaba falsamente "otorgado por timeout" pese a
/// una decisión real y distinta del titular. Este test ejerce exactamente
/// la llamada que el job hace (`resolver(id, "granted_by_timeout")`) después
/// de que el titular ya resolvió, y confirma que es un no-op.
#[tokio::test]
async fn el_job_de_timeout_no_pisa_una_resolucion_ya_hecha_por_el_titular() {
    use ellkan_backend::emergency_access::repository::{EmergencyAccessRequestRepository, PgEmergencyAccessRequestRepository};

    let entorno = common::levantar().await;

    let titular = common::registrar(&entorno, "titular-h30@test.ellkan").await;
    let sesion_titular = common::login(&entorno, &titular).await;
    let contacto = common::registrar(&entorno, "contacto-h30@test.ellkan").await;
    let sesion_contacto = common::login(&entorno, &contacto).await;

    let resp = entorno
        .cliente
        .post(format!("{}/me/emergency-access", entorno.base))
        .bearer_auth(sesion_titular)
        .json(&json!({
            "grantee_id": contacto.user_id,
            "access_level": "view",
            "sealed_material_b64": B64.encode([0u8; 80]),
            "wait_time_days": 1,
        }))
        .send()
        .await
        .unwrap();
    let cuerpo: Value = resp.json().await.unwrap();
    let id: uuid::Uuid = cuerpo["id"].as_str().unwrap().parse().unwrap();

    entorno
        .cliente
        .post(format!("{}/me/emergency-access/{id}/accept", entorno.base))
        .bearer_auth(sesion_contacto)
        .send()
        .await
        .unwrap();
    entorno
        .cliente
        .post(format!("{}/me/emergency-access/{id}/request", entorno.base))
        .bearer_auth(sesion_contacto)
        .send()
        .await
        .unwrap();

    // Simula que el plazo ya venció (mismo criterio que
    // `solicitud_vencida_se_resuelve_por_timeout_via_repositorio`).
    sqlx::query("update emergency_access_requests set requested_at = now() - interval '2 days' where emergency_access_id = $1")
        .bind(id)
        .execute(&entorno.pool)
        .await
        .unwrap();

    // El titular, todavía a tiempo, la rechaza explícitamente ANTES de que
    // el job la procese.
    let resp = entorno
        .cliente
        .post(format!("{}/me/emergency-access/{id}/reject", entorno.base))
        .bearer_auth(sesion_titular)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // El job corre de todos modos (ya estaba "vencida" al momento de listar) —
    // se llama directo al mismo método que usa `job.rs::spawn`.
    let requests = PgEmergencyAccessRequestRepository { pool: entorno.pool.clone() };
    let pisada = requests.resolver(id, "granted_by_timeout").await.unwrap();
    assert!(!pisada, "resolver debe ser un no-op (CAS) si el titular ya resolvió la solicitud");

    // El estado real sigue siendo el rechazo del titular, no "otorgado por timeout".
    let (status,): (String,) = sqlx::query_as("select status from emergency_access_requests where emergency_access_id = $1")
        .bind(id)
        .fetch_one(&entorno.pool)
        .await
        .unwrap();
    assert_eq!(status, "rejected", "el rechazo real del titular no debería haber sido pisado por el job");
}

/// QA-22: el titular recibe un email apenas el contacto pide acceso (con la
/// fecha en que se concede solo), y un recordatorio a mitad del plazo que
/// sale una sola vez.
#[tokio::test]
async fn el_titular_recibe_aviso_y_un_solo_recordatorio() {
    use ellkan_backend::emergency_access::repository::{EmergencyAccessRequestRepository, PgEmergencyAccessRequestRepository};

    let entorno = common::levantar().await;
    let titular = common::registrar(&entorno, "titular@test.ellkan").await;
    let sesion_titular = common::login(&entorno, &titular).await;
    let contacto = common::registrar(&entorno, "contacto@test.ellkan").await;
    let sesion_contacto = common::login(&entorno, &contacto).await;

    let resp = entorno
        .cliente
        .post(format!("{}/me/emergency-access", entorno.base))
        .bearer_auth(sesion_titular)
        .json(&json!({
            "grantee_id": contacto.user_id,
            "access_level": "view",
            "sealed_material_b64": B64.encode([0u8; 80]),
            "wait_time_days": 4,
        }))
        .send()
        .await
        .unwrap();
    let cuerpo: Value = resp.json().await.unwrap();
    let id: uuid::Uuid = cuerpo["id"].as_str().unwrap().parse().unwrap();
    for paso in ["accept", "request"] {
        let resp = entorno
            .cliente
            .post(format!("{}/me/emergency-access/{id}/{paso}", entorno.base))
            .bearer_auth(sesion_contacto)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "{paso}");
    }

    // El email lo encola un consumidor de eventos, después de la respuesta.
    let mut aviso: Option<(String,)> = None;
    for _ in 0..50 {
        aviso = sqlx::query_as("select body from outbound_emails where recipient = $1 and subject ilike '%acceso de emergencia%'")
            .bind(&titular.email)
            .fetch_optional(&entorno.pool)
            .await
            .unwrap();
        if aviso.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let (cuerpo,) = aviso.expect("el titular debería recibir el aviso al crearse la solicitud");
    assert!(cuerpo.contains(&contacto.email), "el aviso dice quién lo pidió");
    assert!(cuerpo.contains("UTC"), "el aviso dice cuándo se concede solo");

    let requests = PgEmergencyAccessRequestRepository { pool: entorno.pool.clone() };
    assert!(
        requests.tomar_para_recordatorio().await.unwrap().is_empty(),
        "antes de la mitad del plazo no hay recordatorio"
    );

    // Pasaron 3 de los 4 días sin respuesta.
    sqlx::query("update emergency_access_requests set requested_at = now() - interval '3 days' where emergency_access_id = $1")
        .bind(id)
        .execute(&entorno.pool)
        .await
        .unwrap();
    let recordatorios = requests.tomar_para_recordatorio().await.unwrap();
    assert_eq!(recordatorios.len(), 1);
    assert_eq!(recordatorios[0].granter_email, titular.email);
    assert!(requests.tomar_para_recordatorio().await.unwrap().is_empty(), "el recordatorio sale una sola vez");
}

/// Una designación `view` antigua (selló las dos privadas) deja de entregarse
/// y apagar la política corta lo ya concedido.
#[tokio::test]
async fn view_antiguo_y_politica_apagada_no_entregan_el_material() {
    let entorno = common::levantar().await;
    let titular = common::registrar(&entorno, "titular@test.ellkan").await;
    let s_titular = common::login(&entorno, &titular).await;
    let contacto = common::registrar(&entorno, "contacto@test.ellkan").await;
    let s_contacto = common::login(&entorno, &contacto).await;
    let url = format!("{}/me/emergency-access", entorno.base);
    let designar = |largo: usize| {
        entorno.cliente.post(&url).bearer_auth(s_titular).json(&json!({
            "grantee_id": contacto.user_id,
            "access_level": "view",
            "sealed_material_b64": B64.encode(vec![7u8; largo]),
            "wait_time_days": 7,
        }))
    };
    assert_eq!(designar(112).send().await.unwrap().status(), 400);

    let cuerpo: Value = designar(80).send().await.unwrap().json().await.unwrap();
    let id = cuerpo["id"].as_str().unwrap().to_string();
    for (sesion, paso) in [(s_contacto, "accept"), (s_contacto, "request"), (s_titular, "approve")] {
        let resp = entorno.cliente.post(format!("{url}/{id}/{paso}")).bearer_auth(sesion).send().await.unwrap();
        assert_eq!(resp.status(), 200, "{paso}");
    }
    let material = || async {
        let lista: Value = entorno.cliente.get(&url).bearer_auth(s_contacto).send().await.unwrap().json().await.unwrap();
        lista[0]["sealed_material_b64"].clone()
    };
    assert!(material().await.is_string());

    sqlx::query("update organizations set emergency_access_enabled = false")
        .execute(&entorno.pool)
        .await
        .unwrap();
    assert_eq!(material().await, Value::Null);
    let resp = entorno.cliente.get(format!("{url}/{id}/vault")).bearer_auth(s_contacto).send().await.unwrap();
    assert_eq!(resp.status(), 403);

    sqlx::query("update organizations set emergency_access_enabled = true")
        .execute(&entorno.pool)
        .await
        .unwrap();
    sqlx::query("update emergency_access set sealed_material = $1")
        .bind(vec![7u8; 112])
        .execute(&entorno.pool)
        .await
        .unwrap();
    assert_eq!(material().await, Value::Null);
}
