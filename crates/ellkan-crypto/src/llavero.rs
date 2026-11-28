// Autor: Athan Espinoza

//! #64: operaciones con las privadas de la sesión a partir de los bytes
//! crudos, sin que el llamador maneje tipos de `dalek`. Las usan el
//! `Llavero` del WASM (`wasm_api.rs`) y el llavero nativo de la app de
//! escritorio (`src-tauri/src/llavero.rs`), que guarda los bytes en memoria
//! bloqueada y cifrada. Las copias intermedias (`StaticSecret`,
//! `SigningKey`) se ponen en cero al soltarse.

use ed25519_dalek::{Signer, SigningKey};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::clave_privada::Reemplazo;
use crate::sellado::ErrorSellado;

pub fn abrir_sellado(x25519_privada: &[u8; 32], sellado: &[u8]) -> Result<Vec<u8>, ErrorSellado> {
    crate::sellado::abrir_bytes(&StaticSecret::from(*x25519_privada), sellado)
}

pub fn firmar(ed25519_privada: &[u8; 32], mensaje: &[u8]) -> [u8; 64] {
    SigningKey::from_bytes(ed25519_privada).sign(mensaje).to_bytes()
}

pub fn firmar_reemplazo(ed25519_privada: &[u8; 32], challenge: &[u8], r: &Reemplazo<'_>) -> [u8; 64] {
    crate::clave_privada::firmar_reemplazo_clave_privada(ed25519_privada, challenge, r)
}

/// Sella `payload` para una pública X25519 dada en bytes (caja anónima).
pub fn sellar_para(publica_x25519: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    crate::sellado::sellar_bytes(&PublicKey::from(*publica_x25519), payload)
}

pub fn publica_x25519(x25519_privada: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*x25519_privada)).to_bytes()
}

pub fn publica_ed25519(ed25519_privada: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(ed25519_privada).verifying_key().to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claves::{KeypairAcuerdo, KeypairFirma};

    #[test]
    fn abre_lo_sellado_y_firma_verificable() {
        let x = KeypairAcuerdo::generar();
        let ed = KeypairFirma::generar();
        let xb: [u8; 32] = x.privada().to_bytes();
        let eb: [u8; 32] = ed.firmante().to_bytes();
        let sellado = crate::sellado::sellar_bytes(x.publica(), b"hola");
        assert_eq!(abrir_sellado(&xb, &sellado).unwrap(), b"hola");
        assert_eq!(&publica_x25519(&xb), x.publica().as_bytes());
        let firma = firmar(&eb, b"m");
        use ed25519_dalek::Verifier;
        assert!(ed.verificadora().verify(b"m", &ed25519_dalek::Signature::from_bytes(&firma)).is_ok());
        assert_eq!(publica_ed25519(&eb), ed.verificadora().to_bytes());
    }
}
