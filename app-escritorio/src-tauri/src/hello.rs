// Autor: Athan Espinoza

//! Desbloqueo con Windows Hello de verdad: una clave RSA del usuario que
//! Windows sólo usa para firmar después de pedir huella, cara o PIN. La firma
//! de un desafío fijo es siempre la misma (PKCS#1 v1.5), así que la ventana
//! deriva de ella la clave que envuelve la contraseña. No queda ninguna clave
//! guardada que otro programa pueda leer: sin pasar por Windows Hello no hay
//! firma.
//!
//! Fuera de Windows no hay equivalente y queda apagado.

#[cfg(windows)]
mod interno {
  use windows::Security::Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
  use windows::Security::Cryptography::CryptographicBuffer;
  use windows::core::{Array, HSTRING};

  fn nombre(cuenta: &str) -> HSTRING {
    HSTRING::from(format!("Ellkan/{cuenta}"))
  }

  fn error(e: windows::core::Error) -> String {
    format!("Windows Hello: {e}")
  }

  fn exigir_exito(estado: KeyCredentialStatus) -> Result<(), String> {
    match estado {
      KeyCredentialStatus::Success => Ok(()),
      KeyCredentialStatus::UserCanceled => Err("Se canceló Windows Hello.".into()),
      otro => Err(format!("Windows Hello no verificó la identidad (estado {}).", otro.0)),
    }
  }

  pub fn disponible() -> bool {
    KeyCredentialManager::IsSupportedAsync().and_then(|op| op.get()).unwrap_or(false)
  }

  pub fn firmar(cuenta: &str, desafio: &[u8], crear: bool) -> Result<Vec<u8>, String> {
    let nombre = nombre(cuenta);
    let recuperada = if crear {
      KeyCredentialManager::RequestCreateAsync(&nombre, KeyCredentialCreationOption::ReplaceExisting)
    } else {
      KeyCredentialManager::OpenAsync(&nombre)
    }
    .and_then(|op| op.get())
    .map_err(error)?;
    exigir_exito(recuperada.Status().map_err(error)?)?;
    let credencial = recuperada.Credential().map_err(error)?;
    let datos = CryptographicBuffer::CreateFromByteArray(desafio).map_err(error)?;
    let firmada = credencial.RequestSignAsync(&datos).and_then(|op| op.get()).map_err(error)?;
    exigir_exito(firmada.Status().map_err(error)?)?;
    let mut bytes = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&firmada.Result().map_err(error)?, &mut bytes).map_err(error)?;
    Ok(bytes.to_vec())
  }

  pub fn borrar(cuenta: &str) {
    // Si no existe, no hay nada que borrar.
    let _ = KeyCredentialManager::DeleteAsync(&nombre(cuenta)).and_then(|op| op.get());
  }
}

#[cfg(not(windows))]
mod interno {
  pub fn disponible() -> bool {
    false
  }

  pub fn firmar(_cuenta: &str, _desafio: &[u8], _crear: bool) -> Result<Vec<u8>, String> {
    Err("Windows Hello sólo existe en Windows.".into())
  }

  pub fn borrar(_cuenta: &str) {}
}

// Las llamadas a Windows bloquean hasta que el usuario contesta el diálogo:
// van en un hilo aparte para no trabar el de la ventana.

#[tauri::command]
pub async fn hello_disponible() -> bool {
  tauri::async_runtime::spawn_blocking(interno::disponible).await.unwrap_or(false)
}

#[tauri::command]
pub async fn hello_firmar(cuenta: String, desafio_b64: String, crear: bool) -> Result<String, String> {
  let desafio = ellkan_backend::b64::decode(&desafio_b64).map_err(|_| "desafío inválido".to_string())?;
  tauri::async_runtime::spawn_blocking(move || interno::firmar(&cuenta, &desafio, crear).map(|f| ellkan_backend::b64::encode(&f)))
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn hello_borrar(cuenta: String) {
  let _ = tauri::async_runtime::spawn_blocking(move || interno::borrar(&cuenta)).await;
}
