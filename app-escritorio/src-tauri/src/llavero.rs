// Autor: Athan Espinoza

//! #64 (3): llavero nativo de la app de escritorio. Mientras la bóveda está
//! desbloqueada, las dos privadas de la sesión viven en este proceso de Rust,
//! no en la WebView: la interfaz pide «abrí este sobre» o «firmá esto» por
//! IPC (`frontend/src/lib/crypto/llavero.ts::LlaveroNativo`).
//!
//! En Windows, cada llavero ocupa su propia página de memoria:
//!   - `VirtualLock`: no se pagina a disco (`pagefile.sys`), ni la vuelca la
//!     hibernación como memoria paginable.
//!   - `CryptProtectMemory(SAME_PROCESS)`: cifrada en reposo con una clave
//!     del proceso; se descifra sólo durante cada operación, bajo un mutex, y
//!     se vuelve a cifrar enseguida. Un volcado de memoria tomado entre
//!     operaciones no tiene las claves en claro.
//!   - Al cerrar (bloquear/cerrar sesión) se pone en cero, se desbloquea y
//!     se libera.
//!
//! En otros sistemas (macOS/Linux): memoria que se pone en cero al cerrarse,
//! sin cifrado en reposo (pendiente de `mlock`).
//!
//! Cualquier código de la WebView podía leer las claves cuando eran un
//! `Uint8Array`; ahora puede pedir operaciones (igual que antes) pero las
//! claves sólo salen con `llavero_exportar`, que usan los re-sellados.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use zeroize::Zeroize;

/// 32 bytes X25519 || 32 bytes Ed25519.
const LARGO: usize = 64;

struct Material {
  #[cfg(windows)]
  pagina: windows_mem::Pagina,
  #[cfg(not(windows))]
  bytes: Box<zeroize::Zeroizing<[u8; LARGO]>>,
}

impl Material {
  fn nuevo(x25519: &[u8], ed25519: &[u8]) -> Result<Self, String> {
    if x25519.len() != 32 || ed25519.len() != 32 {
      return Err("las claves privadas deben ser de 32 bytes".into());
    }
    let mut juntas = zeroize::Zeroizing::new([0u8; LARGO]);
    juntas[..32].copy_from_slice(x25519);
    juntas[32..].copy_from_slice(ed25519);
    #[cfg(windows)]
    {
      Ok(Material { pagina: windows_mem::Pagina::nueva(&juntas)? })
    }
    #[cfg(not(windows))]
    {
      Ok(Material { bytes: Box::new(juntas) })
    }
  }

  /// Da acceso a las privadas en claro durante `f` (en Windows, descifra en
  /// el lugar y vuelve a cifrar al terminar).
  fn con<T>(&mut self, f: impl FnOnce(&[u8; 32], &[u8; 32]) -> T) -> Result<T, String> {
    #[cfg(windows)]
    {
      self.pagina.con(|b| {
        let (x, ed) = partir(b);
        f(&x, &ed)
      })
    }
    #[cfg(not(windows))]
    {
      let (x, ed) = partir(&self.bytes);
      Ok(f(&x, &ed))
    }
  }
}

fn partir(b: &[u8; LARGO]) -> (zeroize::Zeroizing<[u8; 32]>, zeroize::Zeroizing<[u8; 32]>) {
  let mut x = zeroize::Zeroizing::new([0u8; 32]);
  let mut ed = zeroize::Zeroizing::new([0u8; 32]);
  x.copy_from_slice(&b[..32]);
  ed.copy_from_slice(&b[32..]);
  (x, ed)
}

static SIGUIENTE: AtomicU32 = AtomicU32::new(1);
static LLAVEROS: Mutex<Option<HashMap<u32, Material>>> = Mutex::new(None);

fn con_llavero<T>(id: u32, f: impl FnOnce(&[u8; 32], &[u8; 32]) -> T) -> Result<T, String> {
  let mut guard = LLAVEROS.lock().map_err(|_| "llavero no disponible".to_string())?;
  let material = guard.as_mut().and_then(|m| m.get_mut(&id)).ok_or("la bóveda está bloqueada")?;
  material.con(f)
}

/// Guarda las privadas recién abiertas y devuelve un identificador. Los
/// `Vec` de entrada se ponen en cero.
#[tauri::command]
pub fn llavero_cargar(mut x25519: Vec<u8>, mut ed25519: Vec<u8>) -> Result<u32, String> {
  let material = Material::nuevo(&x25519, &ed25519);
  x25519.zeroize();
  ed25519.zeroize();
  let material = material?;
  let id = SIGUIENTE.fetch_add(1, Ordering::Relaxed);
  let mut guard = LLAVEROS.lock().map_err(|_| "llavero no disponible".to_string())?;
  guard.get_or_insert_with(HashMap::new).insert(id, material);
  Ok(id)
}

#[tauri::command]
pub fn llavero_abrir_sellado(id: u32, sellado: Vec<u8>) -> Result<Vec<u8>, String> {
  con_llavero(id, |x, _| ellkan_crypto::llavero::abrir_sellado(x, &sellado))?
    .map_err(|_| "no se pudo abrir (clave incorrecta o datos corruptos)".to_string())
}

#[tauri::command]
pub fn llavero_firmar(id: u32, mensaje: Vec<u8>) -> Result<Vec<u8>, String> {
  con_llavero(id, |_, ed| ellkan_crypto::llavero::firmar(ed, &mensaje).to_vec())
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub fn llavero_firmar_reemplazo(
  id: u32,
  challenge: Vec<u8>,
  blob: Vec<u8>,
  nonce: Vec<u8>,
  salt: Vec<u8>,
  m_cost_kib: u32,
  t_cost: u32,
  p_cost: u32,
  auth_key: Vec<u8>,
) -> Result<Vec<u8>, String> {
  let parametros = ellkan_crypto::derivacion::ParametrosKdf { m_cost_kib, t_cost, p_cost };
  let r = ellkan_crypto::clave_privada::Reemplazo {
    blob: &blob,
    nonce: &nonce,
    salt: &salt,
    parametros: &parametros,
    auth_key: &auth_key,
  };
  con_llavero(id, |_, ed| ellkan_crypto::llavero::firmar_reemplazo(ed, &challenge, &r).to_vec())
}

/// Copias para un re-sellado puntual (la WebView las pone en cero).
#[tauri::command]
pub fn llavero_exportar(id: u32) -> Result<(Vec<u8>, Vec<u8>), String> {
  con_llavero(id, |x, ed| (x.to_vec(), ed.to_vec()))
}

/// Pone en cero y libera. Un id que ya no existe no es error.
#[tauri::command]
pub fn llavero_cerrar(id: u32) {
  if let Ok(mut guard) = LLAVEROS.lock()
    && let Some(m) = guard.as_mut()
  {
    m.remove(&id);
  }
}

#[cfg(windows)]
mod windows_mem {
  //! Una página por llavero: `VirtualAlloc` + `VirtualLock`, contenido
  //! cifrado con `CryptProtectMemory` salvo durante cada operación.

  use std::ffi::c_void;

  use windows::Win32::Security::Cryptography::{CRYPTPROTECTMEMORY_SAME_PROCESS, CryptProtectMemory, CryptUnprotectMemory};
  use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualLock, VirtualUnlock,
  };

  use super::LARGO;

  const TAMANO: usize = 4096;

  pub struct Pagina {
    ptr: *mut c_void,
  }

  // La página sólo se toca con el mutex de `LLAVEROS` tomado.
  unsafe impl Send for Pagina {}

  impl Pagina {
    pub fn nueva(contenido: &[u8; LARGO]) -> Result<Self, String> {
      // SAFETY: reserva y confirma una página nueva, propia; se comprueba que
      // no sea nula antes de usarla.
      let ptr = unsafe { VirtualAlloc(None, TAMANO, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
      if ptr.is_null() {
        return Err("no se pudo reservar memoria para el llavero".into());
      }
      let pagina = Pagina { ptr };
      // SAFETY: `ptr` es una página válida de `TAMANO` bytes.
      unsafe {
        // Si Windows no deja bloquearla (cuota de páginas bloqueadas), se
        // sigue: el cifrado en reposo protege igual de un volcado.
        if let Err(e) = VirtualLock(pagina.ptr, TAMANO) {
          log::warn!("[llavero] VirtualLock falló ({e}); sigue sin bloquear la página");
        }
        std::ptr::copy_nonoverlapping(contenido.as_ptr(), pagina.ptr as *mut u8, LARGO);
        CryptProtectMemory(pagina.ptr, LARGO as u32, CRYPTPROTECTMEMORY_SAME_PROCESS).map_err(|e| format!("CryptProtectMemory: {e}"))?;
      }
      Ok(pagina)
    }

    pub fn con<T>(&mut self, f: impl FnOnce(&[u8; LARGO]) -> T) -> Result<T, String> {
      // SAFETY: la página es nuestra y tiene `LARGO` bytes cifrados (múltiplo
      // de CRYPTPROTECTMEMORY_BLOCK_SIZE = 16); se vuelve a cifrar siempre,
      // también si `f` entra en pánico (guard).
      unsafe {
        CryptUnprotectMemory(self.ptr, LARGO as u32, CRYPTPROTECTMEMORY_SAME_PROCESS).map_err(|e| format!("CryptUnprotectMemory: {e}"))?;
      }
      struct Recifrar(*mut c_void);
      impl Drop for Recifrar {
        fn drop(&mut self) {
          // SAFETY: misma página, en claro mientras dura la operación.
          unsafe {
            if CryptProtectMemory(self.0, LARGO as u32, CRYPTPROTECTMEMORY_SAME_PROCESS).is_err() {
              // No se pudo volver a cifrar: mejor perder las claves que dejarlas en claro.
              std::ptr::write_bytes(self.0 as *mut u8, 0, LARGO);
            }
          }
        }
      }
      let _guard = Recifrar(self.ptr);
      // SAFETY: `LARGO` bytes válidos y alineados a página.
      let bytes = unsafe { &*(self.ptr as *const [u8; LARGO]) };
      Ok(f(bytes))
    }
  }

  impl Drop for Pagina {
    fn drop(&mut self) {
      // SAFETY: la página es nuestra; se pone en cero antes de liberarla.
      unsafe {
        for i in 0..TAMANO {
          std::ptr::write_volatile((self.ptr as *mut u8).add(i), 0);
        }
        let _ = VirtualUnlock(self.ptr, TAMANO);
        let _ = VirtualFree(self.ptr, 0, MEM_RELEASE);
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn carga_opera_y_cierra() {
    let x = [7u8; 32];
    let ed = [9u8; 32];
    let id = llavero_cargar(x.to_vec(), ed.to_vec()).unwrap();
    let publica = ellkan_crypto::llavero::publica_x25519(&x);
    let sellado = ellkan_crypto::llavero::sellar_para(&publica, b"secreto");
    assert_eq!(llavero_abrir_sellado(id, sellado.clone()).unwrap(), b"secreto");
    // Dos veces: el cifrado en reposo se deshace y se rehace bien.
    assert_eq!(llavero_abrir_sellado(id, sellado.clone()).unwrap(), b"secreto");
    assert_eq!(llavero_firmar(id, b"m".to_vec()).unwrap(), ellkan_crypto::llavero::firmar(&ed, b"m").to_vec());
    let (ex, eed) = llavero_exportar(id).unwrap();
    assert_eq!((ex.as_slice(), eed.as_slice()), (&x[..], &ed[..]));
    llavero_cerrar(id);
    assert!(llavero_abrir_sellado(id, sellado).is_err(), "cerrado no opera");
  }
}
