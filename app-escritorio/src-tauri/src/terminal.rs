// Autor: Athan Espinoza

//! F-55 (pendiente #65): que la terminal use Ellkan, sin teclear contraseñas.
//!
//! - **Agente SSH**: implementa el protocolo de `ssh-agent` (draft-miller-
//!   ssh-agent) en un socket propio. `ssh`, `git` y `scp` le piden las claves
//!   públicas y que firme; la clave privada (un campo del recurso SSH en la
//!   bóveda) nunca se escribe a disco. Ed25519 y ECDSA (sin RSA: su crate
//!   tiene un aviso de canal lateral al firmar).
//! - **Canal de la CLI**: `ellkan-cli run`, `env` y `git-credential` le
//!   preguntan a la app en curso, sin otro login.
//!
//! En los dos casos contesta la ventana de la app con la bóveda abierta
//! (`puente_extension::atender_desde("terminal", …)`): con la bóveda
//! bloqueada no sale ninguna clave ni secreto. Todo apagado hasta que el
//! usuario lo activa en Ajustes (`terminal.json` en la carpeta de datos);
//! los sockets son sólo de este usuario (tubería con ACL de dueño en
//! Windows, socket `0600` en Linux).

use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};
use signature::Signer;
use ssh_encoding::Encode;
use ssh_key::{PrivateKey, Signature};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

static HABILITADA: AtomicBool = AtomicBool::new(false);
const MAX_MENSAJE: usize = 256 * 1024;

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct Config {
  habilitada: bool,
}

fn ruta_config() -> std::path::PathBuf {
  crate::datadir().join("terminal.json")
}

pub fn cargar() {
  let c: Config = std::fs::read(ruta_config()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
  HABILITADA.store(c.habilitada, Ordering::Relaxed);
}

/// Rutas de los sockets, para Ajustes y `desktop.json`.
#[derive(Clone, serde::Serialize, Default)]
pub struct Rutas {
  pub agente_ssh: Option<String>,
  pub cli: Option<String>,
}

static RUTAS: std::sync::OnceLock<Rutas> = std::sync::OnceLock::new();

pub fn rutas() -> Rutas {
  RUTAS.get().cloned().unwrap_or_default()
}

#[tauri::command]
pub fn estado_terminal() -> Value {
  json!({ "habilitada": HABILITADA.load(Ordering::Relaxed), "rutas": rutas() })
}

#[tauri::command]
pub fn configurar_terminal(habilitada: bool) -> Result<Value, String> {
  let bytes = serde_json::to_vec(&Config { habilitada }).map_err(|e| e.to_string())?;
  std::fs::write(ruta_config(), bytes).map_err(|e| format!("no se pudo guardar: {e}"))?;
  HABILITADA.store(habilitada, Ordering::Relaxed);
  log::info!("[terminal] integración con la terminal {}", if habilitada { "activada" } else { "desactivada" });
  Ok(estado_terminal())
}

// ---------------------------------------------------------------------------
// Protocolo del agente SSH (puro, testeable).

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

pub struct Identidad {
  pub clave: PrivateKey,
  pub comentario: String,
}

fn blob_publico(clave: &PrivateKey) -> Vec<u8> {
  let mut v = Vec::new();
  let _ = clave.public_key().key_data().encode(&mut v);
  v
}

fn poner_string(v: &mut Vec<u8>, s: &[u8]) {
  v.extend_from_slice(&(s.len() as u32).to_be_bytes());
  v.extend_from_slice(s);
}

fn leer_string<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
  if b.len() < 4 {
    return None;
  }
  let n = u32::from_be_bytes(b[..4].try_into().ok()?) as usize;
  let resto = &b[4..];
  if resto.len() < n {
    return None;
  }
  let (s, r) = resto.split_at(n);
  *b = r;
  Some(s)
}

/// Responde un mensaje del agente (tipo + datos, sin el largo).
pub fn responder_agente(mensaje: &[u8], identidades: &[Identidad]) -> Vec<u8> {
  match mensaje.first() {
    Some(&SSH_AGENTC_REQUEST_IDENTITIES) => {
      let mut v = vec![SSH_AGENT_IDENTITIES_ANSWER];
      v.extend_from_slice(&(identidades.len() as u32).to_be_bytes());
      for i in identidades {
        poner_string(&mut v, &blob_publico(&i.clave));
        poner_string(&mut v, i.comentario.as_bytes());
      }
      v
    }
    Some(&SSH_AGENTC_SIGN_REQUEST) => {
      let mut b = &mensaje[1..];
      let (Some(blob), Some(datos)) = (leer_string(&mut b), leer_string(&mut b)) else {
        return vec![SSH_AGENT_FAILURE];
      };
      let Some(id) = identidades.iter().find(|i| blob_publico(&i.clave) == blob) else {
        return vec![SSH_AGENT_FAILURE];
      };
      let firma: Result<Signature, _> = id.clave.try_sign(datos);
      let mut sig = Vec::new();
      match firma {
        Ok(f) if f.encode(&mut sig).is_ok() => {
          let mut v = vec![SSH_AGENT_SIGN_RESPONSE];
          poner_string(&mut v, &sig);
          v
        }
        _ => vec![SSH_AGENT_FAILURE],
      }
    }
    _ => vec![SSH_AGENT_FAILURE],
  }
}

/// Claves SSH de la bóveda, abiertas por la ventana. Vacío si está bloqueada,
/// si la integración está apagada o si una clave no se puede leer.
async fn identidades() -> Vec<Identidad> {
  if !HABILITADA.load(Ordering::Relaxed) {
    return Vec::new();
  }
  let Ok(r) = crate::puente_extension::atender_desde("terminal", "ssh_claves", Value::Null).await else {
    return Vec::new();
  };
  let mut out = Vec::new();
  for c in r.get("claves").and_then(Value::as_array).cloned().unwrap_or_default() {
    let nombre = c.get("nombre").and_then(Value::as_str).unwrap_or("").to_string();
    let Some(texto) = c.get("clave").and_then(Value::as_str).map(|t| Zeroizing::new(t.to_string())) else {
      continue;
    };
    match PrivateKey::from_openssh(texto.as_bytes()) {
      Ok(k) if k.is_encrypted() => {
        log::warn!("[agente ssh] «{nombre}»: la clave tiene passphrase propia; guardala sin passphrase (la bóveda ya la cifra)")
      }
      Ok(k) => out.push(Identidad { clave: k, comentario: format!("ellkan: {nombre}") }),
      Err(e) => log::warn!("[agente ssh] «{nombre}»: no es una clave OpenSSH Ed25519/ECDSA ({e})"),
    }
  }
  out
}

async fn servir_agente<S: AsyncRead + AsyncWrite + Unpin>(mut s: S) {
  loop {
    let Ok(largo) = s.read_u32().await else { return };
    let largo = largo as usize;
    if largo == 0 || largo > MAX_MENSAJE {
      return;
    }
    let mut m = vec![0u8; largo];
    if s.read_exact(&mut m).await.is_err() {
      return;
    }
    let ids = if matches!(m[0], SSH_AGENTC_REQUEST_IDENTITIES | SSH_AGENTC_SIGN_REQUEST) {
      identidades().await
    } else {
      Vec::new()
    };
    if m[0] == SSH_AGENTC_SIGN_REQUEST {
      log::info!("[agente ssh] firma pedida ({} clave(s) disponibles)", ids.len());
    }
    let r = responder_agente(&m, &ids);
    if s.write_u32(r.len() as u32).await.is_err() || s.write_all(&r).await.is_err() {
      return;
    }
  }
}

type Contestar = std::pin::Pin<Box<dyn std::future::Future<Output = Result<Value, String>> + Send>>;

/// Producción: contesta la ventana de la app por el puente.
async fn servir_cli<S: AsyncRead + AsyncWrite + Unpin>(s: S) {
  servir_cli_con(s, |op, args| {
    Box::pin(async move { crate::puente_extension::atender_desde("terminal", &op, args).await })
  })
  .await
}

/// Un pedido de la CLI: `{ "op", "args" }` → respuesta JSON. Sólo
/// operaciones de lectura. `contestar` es el puente (separado para poder
/// probar el canal sin arrastrar el WebView de Tauri al binario de tests).
async fn servir_cli_con<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, contestar: impl Fn(String, Value) -> Contestar) {
  let Ok(largo) = s.read_u32_le().await else { return };
  let largo = largo as usize;
  if largo > MAX_MENSAJE {
    return;
  }
  let mut b = vec![0u8; largo];
  if s.read_exact(&mut b).await.is_err() {
    return;
  }
  let respuesta = match serde_json::from_slice::<Value>(&b) {
    _ if !HABILITADA.load(Ordering::Relaxed) => {
      json!({ "error": "la integración con la terminal está desactivada (Ellkan → Ajustes → Escritorio)" })
    }
    Ok(p) => {
      let op = p.get("op").and_then(Value::as_str).unwrap_or("");
      match op {
        "estado" | "buscar" | "secreto" | "credencial_git" => {
          log::info!("[cli] {op}");
          match contestar(op.to_string(), p.get("args").cloned().unwrap_or(Value::Null)).await {
            Ok(r) => json!({ "resultado": r }),
            Err(e) => json!({ "error": e }),
          }
        }
        _ => json!({ "error": "operación desconocida" }),
      }
    }
    Err(_) => json!({ "error": "pedido ilegible" }),
  };
  let Ok(bytes) = serde_json::to_vec(&respuesta) else { return };
  let _ = s.write_u32_le(bytes.len() as u32).await;
  let _ = s.write_all(&bytes).await;
  let _ = s.flush().await;
}

// ---------------------------------------------------------------------------
// Transporte.

#[cfg(windows)]
fn usuario() -> String {
  std::env::var("USERNAME")
    .unwrap_or_default()
    .chars()
    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
    .collect()
}

/// Arranca el agente SSH y el canal de la CLI. Los sockets existen siempre;
/// contestan sólo con la integración activada.
pub fn iniciar() {
  cargar();
  let mut r = Rutas::default();
  #[cfg(windows)]
  {
    // Nombre FIJO para el agente: va en `~/.ssh/config` (`IdentityAgent`).
    let agente = crate::tuberia::ruta_de(&format!("ellkan-ssh-agent-{}", usuario()));
    match escuchar_tuberia(agente.clone(), true) {
      Ok(()) => r.agente_ssh = Some(agente),
      Err(e) => log::warn!("[agente ssh] no disponible: {e}"),
    }
    match crate::tuberia::nombre_aleatorio().map(|n| crate::tuberia::ruta_de(&n.replacen("ellkan-conectar-", "ellkan-cli-", 1))) {
      Ok(cli) => match escuchar_tuberia(cli.clone(), false) {
        Ok(()) => r.cli = Some(cli),
        Err(e) => log::warn!("[cli] canal no disponible: {e}"),
      },
      Err(e) => log::warn!("[cli] canal no disponible: {e}"),
    }
  }
  #[cfg(unix)]
  {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
      .map(std::path::PathBuf::from)
      .unwrap_or_else(|| crate::datadir())
      .join("ellkan");
    match escuchar_unix(dir.join("ssh-agent.sock"), true) {
      Ok(p) => r.agente_ssh = Some(p),
      Err(e) => log::warn!("[agente ssh] no disponible: {e}"),
    }
    match escuchar_unix(dir.join("cli.sock"), false) {
      Ok(p) => r.cli = Some(p),
      Err(e) => log::warn!("[cli] canal no disponible: {e}"),
    }
  }
  let _ = RUTAS.set(r);
}

#[cfg(windows)]
fn escuchar_tuberia(ruta: String, agente: bool) -> Result<(), String> {
  let primera = crate::canal_extension::crear_tuberia(&ruta, true).map_err(|e| e.to_string())?;
  tauri::async_runtime::spawn(async move {
    let mut servidor = primera;
    loop {
      if servidor.connect().await.is_err() {
        continue;
      }
      let conectado = servidor;
      servidor = match crate::canal_extension::crear_tuberia(&ruta, false) {
        Ok(s) => s,
        Err(e) => {
          log::error!("[terminal] {ruta}: no se pudo seguir escuchando: {e}");
          return;
        }
      };
      if agente {
        tauri::async_runtime::spawn(servir_agente(conectado));
      } else {
        tauri::async_runtime::spawn(servir_cli(conectado));
      }
    }
  });
  Ok(())
}

#[cfg(unix)]
fn escuchar_unix(ruta: std::path::PathBuf, agente: bool) -> Result<String, String> {
  use std::os::unix::fs::PermissionsExt;
  if let Some(dir) = ruta.parent() {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
  }
  let _ = std::fs::remove_file(&ruta);
  let listener = std::os::unix::net::UnixListener::bind(&ruta).map_err(|e| e.to_string())?;
  std::fs::set_permissions(&ruta, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
  listener.set_nonblocking(true).map_err(|e| e.to_string())?;
  let texto = ruta.display().to_string();
  tauri::async_runtime::spawn(async move {
    let Ok(listener) = tokio::net::UnixListener::from_std(listener) else {
      return;
    };
    while let Ok((s, _)) = listener.accept().await {
      if agente {
        tokio::spawn(servir_agente(s));
      } else {
        tokio::spawn(servir_cli(s));
      }
    }
  });
  Ok(texto)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn clave() -> PrivateKey {
    use std::sync::atomic::AtomicU8;
    static N: AtomicU8 = AtomicU8::new(1);
    let semilla = [N.fetch_add(1, Ordering::Relaxed); 32];
    PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&semilla))
  }

  #[test]
  fn lista_identidades_y_firma_con_la_pedida() {
    let k = clave();
    let ids = vec![Identidad { clave: k.clone(), comentario: "ellkan: srv".into() }];
    let r = responder_agente(&[SSH_AGENTC_REQUEST_IDENTITIES], &ids);
    assert_eq!(r[0], SSH_AGENT_IDENTITIES_ANSWER);
    assert_eq!(u32::from_be_bytes(r[1..5].try_into().unwrap()), 1);

    let mut pedido = vec![SSH_AGENTC_SIGN_REQUEST];
    poner_string(&mut pedido, &blob_publico(&k));
    poner_string(&mut pedido, b"datos a firmar");
    pedido.extend_from_slice(&0u32.to_be_bytes());
    let r = responder_agente(&pedido, &ids);
    assert_eq!(r[0], SSH_AGENT_SIGN_RESPONSE);
    let mut b = &r[1..];
    let sig_blob = leer_string(&mut b).unwrap();
    let sig: Signature = ssh_encoding::Decode::decode(&mut &sig_blob[..]).unwrap();
    assert!(signature::Verifier::verify(k.public_key().key_data(), b"datos a firmar", &sig).is_ok());
  }

  /// El canal de la CLI de punta a punta en Windows: tubería real y el mismo
  /// framing que `cli/src/app_local.rs`, con un `contestar` falso (sin la
  /// ventana). Apagado contesta que está desactivado; la CLI no puede pedir
  /// las claves SSH (sólo el agente).
  #[cfg(windows)]
  #[test]
  fn el_canal_de_la_cli_contesta_por_la_tuberia() {
    use std::io::{Read, Write};
    let rt = tokio::runtime::Runtime::new().unwrap();
    let ruta = crate::tuberia::ruta_de(&format!("ellkan-cli-prueba-{}", std::process::id()));
    let ruta_srv = ruta.clone();
    let _g = rt.enter();
    let primera = crate::canal_extension::crear_tuberia(&ruta, true).unwrap();
    rt.spawn(async move {
      let mut servidor = primera;
      loop {
        if servidor.connect().await.is_err() {
          return;
        }
        let conectado = servidor;
        servidor = crate::canal_extension::crear_tuberia(&ruta_srv, false).unwrap();
        tokio::spawn(servir_cli_con(conectado, |op, _| Box::pin(async move { Ok(json!({ "op": op })) })));
      }
    });
    let pedir = |cuerpo: &[u8]| -> Value {
      let mut f = std::fs::OpenOptions::new().read(true).write(true).open(&ruta).unwrap();
      f.write_all(&(cuerpo.len() as u32).to_le_bytes()).unwrap();
      f.write_all(cuerpo).unwrap();
      let mut largo = [0u8; 4];
      f.read_exact(&mut largo).unwrap();
      let mut b = vec![0u8; u32::from_le_bytes(largo) as usize];
      f.read_exact(&mut b).unwrap();
      serde_json::from_slice(&b).unwrap()
    };
    HABILITADA.store(false, Ordering::Relaxed);
    let r = pedir(br#"{"op":"estado"}"#);
    assert!(r["error"].as_str().unwrap().contains("desactivada"), "{r}");
    HABILITADA.store(true, Ordering::Relaxed);
    let r = pedir(br#"{"op":"ssh_claves"}"#);
    assert_eq!(r["error"], "operación desconocida", "la CLI no puede pedir claves SSH: {r}");
    let r = pedir(br#"{"op":"buscar","args":{"nombre":"x"}}"#);
    assert_eq!(r["resultado"]["op"], "buscar", "{r}");
    HABILITADA.store(false, Ordering::Relaxed);
  }

  #[test]
  fn sin_claves_o_con_otra_clave_falla() {
    assert_eq!(
      responder_agente(&[SSH_AGENTC_REQUEST_IDENTITIES], &[])[..5],
      [SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0]
    );
    let mut pedido = vec![SSH_AGENTC_SIGN_REQUEST];
    poner_string(&mut pedido, &blob_publico(&clave()));
    poner_string(&mut pedido, b"x");
    let ids = vec![Identidad { clave: clave(), comentario: String::new() }];
    assert_eq!(responder_agente(&pedido, &ids), [SSH_AGENT_FAILURE]);
    assert_eq!(responder_agente(&[99], &ids), [SSH_AGENT_FAILURE]);
    assert_eq!(responder_agente(&[SSH_AGENTC_SIGN_REQUEST, 0, 0], &ids), [SSH_AGENT_FAILURE]);
  }
}
