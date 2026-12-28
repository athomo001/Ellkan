// Autor: Athan Espinoza

//! F-56 fase 2 (pendiente #63): la extensión emparejada como cliente
//! delgado. En vez de loguearse por su cuenta y descifrar con su propia copia
//! de las claves, le pregunta a la app «¿estás desbloqueada?», «¿qué claves
//! tenés?» y «dame el secreto de ésta»; contesta la ventana de la app, que ya
//! tiene la bóveda abierta (`frontend/src/lib/tauri/puenteExtension.ts`) y,
//! desde #64, las claves en el llavero nativo. La extensión no guarda claves
//! ni copia de la bóveda, y con la app bloqueada no recibe ningún secreto
//! (desbloqueo compartido: lo que vale es el estado de la app).
//!
//! Llega por el canal de native messaging (`canal_extension.rs`, pedido
//! `{"tipo": "boveda", "op", "args"}`), que ya sólo atiende al host oficial.
//! Este módulo reenvía el pedido a la ventana con un evento y espera su
//! respuesta (`responder_boveda_extension`), con tiempo máximo.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde_json::{Value, json};
use tauri::{AppHandle, Emitter, Manager};

static APP: OnceLock<AppHandle> = OnceLock::new();
static SIGUIENTE: AtomicU64 = AtomicU64::new(1);
static PENDIENTES: Mutex<Option<HashMap<u64, tokio::sync::oneshot::Sender<Value>>>> = Mutex::new(None);

const ESPERA: Duration = Duration::from_secs(20);

/// Lo que puede pedir cada origen. La extensión: estado, lista sin secretos,
/// el secreto de un recurso y emparejarse (la ventana exige el token de un
/// cliente confirmado para listar o revelar). La terminal (#65, CLI y agente SSH): buscar
/// por nombre, un secreto, las claves SSH y la credencial de git de un host.
const OPERACIONES_EXTENSION: &[&str] = &["estado", "listar", "secreto", "emparejar"];
const OPERACIONES_TERMINAL: &[&str] = &["estado", "buscar", "secreto", "ssh_claves", "credencial_git"];

pub fn fijar_app(app: AppHandle) {
  let _ = APP.set(app);
}

/// Atiende un pedido `boveda` de la extensión.
#[allow(dead_code)] // sólo lo llama el canal de native messaging (Windows)
pub async fn atender(op: &str, args: Value) -> Result<Value, String> {
  atender_desde("extension", op, args).await
}

/// Atiende un pedido de `origen` (`extension` o `terminal`).
pub async fn atender_desde(origen: &str, op: &str, args: Value) -> Result<Value, String> {
  let app = APP.get().ok_or("la app todavía está arrancando")?;
  if op == "abrir_app" && origen == "extension" {
    // «Desbloqueá Ellkan»: trae la ventana al frente para que el usuario
    // escriba la contraseña ahí (nunca en la extensión).
    if let Some(ventana) = app.get_webview_window("main") {
      let _ = ventana.show();
      let _ = ventana.unminimize();
      let _ = ventana.set_focus();
    }
    return Ok(json!({ "ok": true }));
  }
  let permitidas = if origen == "terminal" {
    OPERACIONES_TERMINAL
  } else {
    OPERACIONES_EXTENSION
  };
  if !permitidas.contains(&op) {
    return Err("operación desconocida".into());
  }
  let id = SIGUIENTE.fetch_add(1, Ordering::Relaxed);
  let (tx, rx) = tokio::sync::oneshot::channel();
  PENDIENTES
    .lock()
    .map_err(|_| "puente no disponible")?
    .get_or_insert_with(HashMap::new)
    .insert(id, tx);
  if let Err(e) = app.emit_to("main", "extension-boveda", json!({ "id": id, "op": op, "args": args, "origen": origen })) {
    quitar(id);
    return Err(format!("no se pudo avisar a la ventana: {e}"));
  }
  match tokio::time::timeout(ESPERA, rx).await {
    Ok(Ok(v)) => {
      // Hay una confirmación de emparejamiento esperando: la ventana al frente.
      if op == "emparejar"
        && v.get("mostrar").and_then(Value::as_bool) == Some(true)
        && let Some(ventana) = app.get_webview_window("main")
      {
        let _ = ventana.show();
        let _ = ventana.unminimize();
        let _ = ventana.set_focus();
      }
      Ok(v)
    }
    _ => {
      quitar(id);
      Err("la app no respondió".into())
    }
  }
}

fn quitar(id: u64) {
  if let Ok(mut g) = PENDIENTES.lock()
    && let Some(m) = g.as_mut()
  {
    m.remove(&id);
  }
}

/// La ventana contesta un pedido de la extensión.
#[tauri::command]
pub fn responder_boveda_extension(id: u64, resultado: Value) {
  let tx = PENDIENTES.lock().ok().and_then(|mut g| g.as_mut().and_then(|m| m.remove(&id)));
  if let Some(tx) = tx {
    let _ = tx.send(resultado);
  }
}
