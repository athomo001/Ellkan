// Autor: Athan Espinoza

//! Superficie JS del núcleo criptográfico (F-01/F-38, Fase 1.4) — cada
//! función es un wrapper delgado sobre el resto del crate, nunca reimplementa
//! nada acá. Tipos simples (`Vec<u8>`/`String`) cruzan la frontera hacia
//! `Uint8Array`/`string` de JS automáticamente vía `wasm-bindgen`; structs
//! exportados usan getters en vez de campos públicos porque wasm-bindgen no
//! soporta acceso directo a campos de un struct exportado.
//!
//! La clave privada en claro cruza hacia JS sólo al abrir el blob: desde #64
//! la sesión la guarda en un `Llavero` (memoria del WASM, en cero al
//! cerrarse) y no como `Uint8Array`. Nunca se persiste a disco desde acá.

use secrecy::SecretBox;
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

use crate::aead::{self, Envoltura};
use crate::aleatoriedad::bytes_aleatorios;
use crate::clave_privada::{Reemplazo, cifrar_clave_privada, descifrar_con_clave_de_envoltura};
use crate::derivacion::ParametrosKdf;
use crate::prf;
use crate::secretos::PassphraseSecreta;
use crate::totp;

fn passphrase_de(valor: String) -> PassphraseSecreta {
    SecretBox::new(Box::new(valor))
}

fn err_js(msg: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&msg.to_string())
}

fn parametros_de(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> ParametrosKdf {
    ParametrosKdf { m_cost_kib, t_cost, p_cost }
}

/// QA-03: parámetros de Argon2id con que se sella toda clave nueva
/// (`[m_cost_kib, t_cost, p_cost]`). Los clientes no los repiten a mano.
#[wasm_bindgen]
pub fn parametros_kdf_actuales() -> Vec<u32> {
    let p = ParametrosKdf::ACTUAL;
    vec![p.m_cost_kib, p.t_cost, p.p_cost]
}

#[wasm_bindgen]
pub struct Identidad {
    x25519_public: Vec<u8>,
    x25519_private: Vec<u8>,
    ed25519_public: Vec<u8>,
    ed25519_private: Vec<u8>,
}

#[wasm_bindgen]
impl Identidad {
    #[wasm_bindgen(getter)]
    pub fn x25519_public(&self) -> Vec<u8> {
        self.x25519_public.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn x25519_private(&self) -> Vec<u8> {
        self.x25519_private.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn ed25519_public(&self) -> Vec<u8> {
        self.ed25519_public.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn ed25519_private(&self) -> Vec<u8> {
        self.ed25519_private.clone()
    }
}

/// Genera los dos keypairs de identidad de un usuario nuevo (F-01) — X25519
/// para acuerdo de claves (compartir), Ed25519 para firmar el desafío de
/// login.
#[wasm_bindgen]
pub fn generar_identidad() -> Identidad {
    let x = crate::claves::KeypairAcuerdo::generar();
    let e = crate::claves::KeypairFirma::generar();
    Identidad {
        x25519_public: x.publica().as_bytes().to_vec(),
        x25519_private: x.privada().to_bytes().to_vec(),
        ed25519_public: e.verificadora().to_bytes().to_vec(),
        ed25519_private: e.firmante().to_bytes().to_vec(),
    }
}

#[wasm_bindgen]
pub fn generar_salt_kdf() -> Vec<u8> {
    bytes_aleatorios::<16>().to_vec()
}

#[wasm_bindgen]
pub struct BlobClavePrivada {
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    auth_key: Vec<u8>,
}

#[wasm_bindgen]
impl BlobClavePrivada {
    #[wasm_bindgen(getter)]
    pub fn ciphertext(&self) -> Vec<u8> {
        self.ciphertext.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn nonce(&self) -> Vec<u8> {
        self.nonce.clone()
    }
    /// QA-03: la `auth_key` del mismo Argon2id, para registrar el verificador.
    #[wasm_bindgen(getter)]
    pub fn auth_key(&self) -> Vec<u8> {
        self.auth_key.clone()
    }
}

impl Drop for BlobClavePrivada {
    fn drop(&mut self) {
        self.auth_key.zeroize();
    }
}

/// Cadena completa Argon2id→HKDF→XChaCha20-Poly1305 (F-01) — cifra los dos
/// privados concatenados (64 bytes) con una clave derivada de la
/// passphrase, nunca con el output de Argon2id directo. QA-03: con los
/// parámetros que se indiquen (los de `parametros_kdf_actuales`).
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn sellar_clave_privada(
    passphrase: String,
    salt: Vec<u8>,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    mut x25519_private: Vec<u8>,
    mut ed25519_private: Vec<u8>,
    aad: Vec<u8>,
) -> Result<BlobClavePrivada, JsValue> {
    let salt: [u8; 16] = salt.try_into().map_err(|_| err_js("salt debe ser de 16 bytes"))?;
    let mut privadas = Vec::with_capacity(64);
    privadas.extend_from_slice(&x25519_private);
    privadas.extend_from_slice(&ed25519_private);
    // Hallazgo de seguridad (auditoría 2026-08-12, H-05): las claves
    // privadas en claro quedaban en el heap sin zeroize al salir de scope
    // — acá y en `privadas` más abajo.
    x25519_private.zeroize();
    ed25519_private.zeroize();

    let resultado =
        cifrar_clave_privada(&passphrase_de(passphrase), salt, parametros_de(m_cost_kib, t_cost, p_cost), &privadas, &aad).map_err(err_js);
    privadas.zeroize();
    let sellada = resultado?;
    use secrecy::ExposeSecret;
    Ok(BlobClavePrivada {
        ciphertext: sellada.blob.envoltura.ciphertext,
        nonce: sellada.blob.envoltura.nonce.to_vec(),
        auth_key: sellada.auth_key.expose_secret().to_vec(),
    })
}

/// QA-03: las dos claves del desbloqueo, de un solo Argon2id.
#[wasm_bindgen]
pub struct Desbloqueo {
    auth_key: Vec<u8>,
    clave_envoltura: Vec<u8>,
}

#[wasm_bindgen]
impl Desbloqueo {
    /// Se le prueba al servidor (`POST /auth/key-material`) para que entregue el blob.
    #[wasm_bindgen(getter)]
    pub fn auth_key(&self) -> Vec<u8> {
        self.auth_key.clone()
    }
    /// Abre el blob (`abrir_clave_privada`). Nunca sale del cliente.
    #[wasm_bindgen(getter)]
    pub fn clave_envoltura(&self) -> Vec<u8> {
        self.clave_envoltura.clone()
    }
}

impl Drop for Desbloqueo {
    fn drop(&mut self) {
        self.auth_key.zeroize();
        self.clave_envoltura.zeroize();
    }
}

/// QA-03: el paso caro del desbloqueo (Argon2id con los parámetros que
/// devolvió `/auth/prelogin`). Rechaza parámetros fuera de rango: un
/// servidor hostil no puede pedir derivar con 4 GiB.
#[wasm_bindgen]
pub fn derivar_desbloqueo(passphrase: String, salt: Vec<u8>, m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Desbloqueo, JsValue> {
    use secrecy::ExposeSecret;
    let salt: [u8; 16] = salt.try_into().map_err(|_| err_js("salt debe ser de 16 bytes"))?;
    let d = crate::derivacion::derivar_desbloqueo(&passphrase_de(passphrase), &salt, &parametros_de(m_cost_kib, t_cost, p_cost))
        .map_err(err_js)?;
    Ok(Desbloqueo {
        auth_key: d.auth_key.expose_secret().to_vec(),
        clave_envoltura: d.clave_envoltura.expose_secret().to_vec(),
    })
}

#[wasm_bindgen]
pub struct ClavePrivadaAbierta {
    x25519_private: Vec<u8>,
    ed25519_private: Vec<u8>,
}

#[wasm_bindgen]
impl ClavePrivadaAbierta {
    #[wasm_bindgen(getter)]
    pub fn x25519_private(&self) -> Vec<u8> {
        self.x25519_private.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn ed25519_private(&self) -> Vec<u8> {
        self.ed25519_private.clone()
    }
}

/// Reconstruye la clave privada a partir de la clave de envoltura (de
/// `derivar_desbloqueo`) + el blob guardado en el servidor (F-01) — nunca se
/// cachea el resultado, el llamador lo mantiene sólo en el store "memory"
/// de la sesión.
#[wasm_bindgen]
pub fn abrir_clave_privada(
    mut clave_envoltura: Vec<u8>,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    aad: Vec<u8>,
) -> Result<ClavePrivadaAbierta, JsValue> {
    let nonce: [u8; 24] = nonce.try_into().map_err(|_| err_js("nonce debe ser de 24 bytes"))?;
    let arreglo: Result<[u8; 32], _> = clave_envoltura.as_slice().try_into();
    clave_envoltura.zeroize();
    let clave = SecretBox::new(Box::new(arreglo.map_err(|_| err_js("clave de envoltura debe ser de 32 bytes"))?));
    let privadas = descifrar_con_clave_de_envoltura(&clave, &Envoltura { nonce, ciphertext }, &aad)
        .map_err(|_| err_js("passphrase incorrecta o blob inválido"))?;
    if privadas.len() != 64 {
        return Err(err_js("blob de clave privada corrupto"));
    }
    Ok(ClavePrivadaAbierta {
        x25519_private: privadas[..32].to_vec(),
        ed25519_private: privadas[32..].to_vec(),
    })
}

/// Firma un nonce de desafío de login con la clave Ed25519 (F-01/F-02).
#[wasm_bindgen]
pub fn firmar(ed25519_private: Vec<u8>, mensaje: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    use ed25519_dalek::{Signer, SigningKey};
    let arreglo: [u8; 32] = ed25519_private.try_into().map_err(|_| err_js("clave privada debe ser de 32 bytes"))?;
    let firmante = SigningKey::from_bytes(&arreglo);
    Ok(firmante.sign(&mensaje).to_bytes().to_vec())
}

/// QA-06: prueba de posesión que exige el servidor para reemplazar el blob
/// sellado (`/me/change-passphrase`, reset por recovery kit, account
/// recovery). Ver `clave_privada::mensaje_reemplazo_clave_privada`.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn firmar_reemplazo_clave_privada(
    ed25519_private: Vec<u8>,
    challenge: Vec<u8>,
    blob: Vec<u8>,
    nonce: Vec<u8>,
    salt: Vec<u8>,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    auth_key: Vec<u8>,
) -> Result<Vec<u8>, JsValue> {
    let mut arreglo: [u8; 32] = ed25519_private.try_into().map_err(|_| err_js("clave privada debe ser de 32 bytes"))?;
    let parametros = parametros_de(m_cost_kib, t_cost, p_cost);
    let r = Reemplazo {
        blob: &blob,
        nonce: &nonce,
        salt: &salt,
        parametros: &parametros,
        auth_key: &auth_key,
    };
    let firma = crate::clave_privada::firmar_reemplazo_clave_privada(&arreglo, &challenge, &r);
    arreglo.zeroize();
    Ok(firma.to_vec())
}

#[wasm_bindgen]
pub fn clave_publica_x25519_de(x25519_private: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    use x25519_dalek::{PublicKey, StaticSecret};
    let arreglo: [u8; 32] = x25519_private.try_into().map_err(|_| err_js("clave privada debe ser de 32 bytes"))?;
    let privada = StaticSecret::from(arreglo);
    Ok(PublicKey::from(&privada).as_bytes().to_vec())
}

#[wasm_bindgen]
pub fn clave_publica_ed25519_de(ed25519_private: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    use ed25519_dalek::SigningKey;
    let arreglo: [u8; 32] = ed25519_private.try_into().map_err(|_| err_js("clave privada debe ser de 32 bytes"))?;
    let firmante = SigningKey::from_bytes(&arreglo);
    Ok(firmante.verifying_key().to_bytes().to_vec())
}

#[wasm_bindgen]
pub fn generar_dek() -> Vec<u8> {
    bytes_aleatorios::<32>().to_vec()
}

/// Sella una DEK (o cualquier payload corto) para la clave pública X25519
/// de un destinatario (F-05/F-06/F-11/F-16/F-36) — caja anónima
/// `crypto_box`, el destinatario no necesita saber quién selló.
#[wasm_bindgen]
pub fn sellar_para(x25519_public_destinatario: Vec<u8>, payload: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    use x25519_dalek::PublicKey;
    let arreglo: [u8; 32] = x25519_public_destinatario.try_into().map_err(|_| err_js("clave pública debe ser de 32 bytes"))?;
    let publica = PublicKey::from(arreglo);
    Ok(crate::sellado::sellar_bytes(&publica, &payload))
}

#[wasm_bindgen]
pub fn abrir_sellado(x25519_private: Vec<u8>, sellado: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    use x25519_dalek::StaticSecret;
    let arreglo: [u8; 32] = x25519_private.try_into().map_err(|_| err_js("clave privada debe ser de 32 bytes"))?;
    let privada = StaticSecret::from(arreglo);
    crate::sellado::abrir_bytes(&privada, &sellado).map_err(|_| err_js("no se pudo abrir (clave incorrecta o datos corruptos)"))
}

#[wasm_bindgen]
pub struct Cifrado {
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
}

#[wasm_bindgen]
impl Cifrado {
    #[wasm_bindgen(getter)]
    pub fn ciphertext(&self) -> Vec<u8> {
        self.ciphertext.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn nonce(&self) -> Vec<u8> {
        self.nonce.clone()
    }
}

/// AEAD genérico (F-05/F-06/F-07) — usado para metadata y secreto de un
/// recurso, siempre con AAD explícito (nunca reusado fuera del contexto
/// para el que se selló).
#[wasm_bindgen]
pub fn cifrar_aead(clave: Vec<u8>, plaintext: Vec<u8>, aad: Vec<u8>) -> Result<Cifrado, JsValue> {
    let clave: [u8; 32] = clave.try_into().map_err(|_| err_js("clave debe ser de 32 bytes"))?;
    let clave: crate::secretos::ClaveSecreta32 = SecretBox::new(Box::new(clave));
    let envoltura = aead::cifrar(&clave, &plaintext, &aad).map_err(err_js)?;
    Ok(Cifrado { ciphertext: envoltura.ciphertext, nonce: envoltura.nonce.to_vec() })
}

#[wasm_bindgen]
pub fn descifrar_aead(clave: Vec<u8>, nonce: Vec<u8>, ciphertext: Vec<u8>, aad: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    let clave: [u8; 32] = clave.try_into().map_err(|_| err_js("clave debe ser de 32 bytes"))?;
    let clave: crate::secretos::ClaveSecreta32 = SecretBox::new(Box::new(clave));
    let nonce: [u8; 24] = nonce.try_into().map_err(|_| err_js("nonce debe ser de 24 bytes"))?;
    aead::descifrar(&clave, &Envoltura { nonce, ciphertext }, &aad)
        .map_err(|_| err_js("no se pudo descifrar (clave incorrecta o datos corruptos)"))
}

/// F-26: combina la clave del fragmento de la URL (nunca llega al
/// servidor) con la capa opcional de passphrase de un external share —
/// Argon2id(passphrase, salt) → HKDF-combinar con la clave del fragmento.
/// El resultado es la clave real de `descifrar_aead`/`cifrar_aead` cuando
/// `password_protected` está activo; sin esta función el destinatario
/// necesitaría reimplementar Argon2id en TS, que es exactamente lo que el
/// resto de este archivo evita.
#[wasm_bindgen]
pub fn combinar_clave_de_share_con_passphrase(clave_fragmento: Vec<u8>, passphrase: String, salt: Vec<u8>) -> Result<Vec<u8>, JsValue> {
    use secrecy::ExposeSecret;
    let salt: [u8; 16] = salt.try_into().map_err(|_| err_js("salt debe ser de 16 bytes"))?;
    // Parámetros fijos del protocolo de F-26: los links ya emitidos tienen que
    // seguir abriendo. La capa de passphrase es adicional a la clave del
    // fragmento (que nunca llega al servidor), no la única protección.
    let derivada_passphrase =
        crate::derivacion::derivar_clave_maestra(&passphrase_de(passphrase), &salt, &ParametrosKdf::LEGADO).map_err(err_js)?;
    let combinada = crate::derivacion::combinar_secretos(
        &clave_fragmento,
        derivada_passphrase.expose_secret(),
        crate::derivacion::contexto::EXTERNAL_SHARE_PASSPHRASE,
    );
    Ok(combinada.expose_secret().to_vec())
}

/// F-38: desbloqueo local por TOTP, alternativa a la passphrase — nunca
/// toca el servidor (distinto de F-14, que sí es server-verified).
#[wasm_bindgen]
pub fn totp_generar_secreto() -> Vec<u8> {
    totp::generar_secreto_totp().to_vec()
}

#[wasm_bindgen]
pub fn totp_codigo_actual(secreto: Vec<u8>, ahora_unix_segundos: u64) -> u32 {
    totp::codigo_totp(&secreto, ahora_unix_segundos)
}

#[wasm_bindgen]
pub fn totp_verificar(secreto: Vec<u8>, codigo: u32, ahora_unix_segundos: u64) -> bool {
    totp::verificar_totp(&secreto, codigo, ahora_unix_segundos)
}

/// F-38: envuelve la passphrase con una clave derivada (HKDF, sin Argon2id)
/// del secreto TOTP local — el resultado se guarda cifrado sólo en este
/// dispositivo (`localStorage`), nunca en el servidor.
#[wasm_bindgen]
pub fn totp_envolver_passphrase(secreto: Vec<u8>, passphrase: String, aad: Vec<u8>) -> Result<Cifrado, JsValue> {
    let envoltura = totp::envolver_passphrase(&secreto, &passphrase_de(passphrase), &aad).map_err(err_js)?;
    Ok(Cifrado { ciphertext: envoltura.ciphertext, nonce: envoltura.nonce.to_vec() })
}

/// F-38: reconstruye la passphrase a partir del código TOTP ya verificado —
/// el llamador ya corrió `totp_verificar` (o el control de intentos propio)
/// antes de llegar acá.
#[wasm_bindgen]
pub fn totp_desenvolver_passphrase(secreto: Vec<u8>, nonce: Vec<u8>, ciphertext: Vec<u8>, aad: Vec<u8>) -> Result<String, JsValue> {
    use secrecy::ExposeSecret;
    let nonce: [u8; 24] = nonce.try_into().map_err(|_| err_js("nonce debe ser de 24 bytes"))?;
    let envoltura = Envoltura { nonce, ciphertext };
    let passphrase = totp::desenvolver_passphrase(&secreto, &envoltura, &aad)
        .map_err(|_| err_js("no se pudo recuperar la passphrase (secreto TOTP incorrecto o datos corruptos)"))?;
    Ok(passphrase.expose_secret().clone())
}

/// F-03 (PRF): envuelve la passphrase con una clave derivada (HKDF, sin
/// Argon2id) del output de la extensión PRF de WebAuthn obtenido al
/// registrar la passkey — el resultado se manda al backend como
/// `prf_wrapped_private_key_b64`, un blob opaco que el servidor nunca
/// puede descifrar.
#[wasm_bindgen]
pub fn prf_envolver_passphrase(prf_output: Vec<u8>, passphrase: String, aad: Vec<u8>) -> Result<Cifrado, JsValue> {
    let envoltura = prf::envolver_passphrase(&prf_output, &passphrase_de(passphrase), &aad).map_err(err_js)?;
    Ok(Cifrado { ciphertext: envoltura.ciphertext, nonce: envoltura.nonce.to_vec() })
}

/// F-03 (PRF): reconstruye la passphrase a partir del output de PRF
/// obtenido en la ceremonia de login (`getClientExtensionResults().prf`).
#[wasm_bindgen]
pub fn prf_desenvolver_passphrase(prf_output: Vec<u8>, nonce: Vec<u8>, ciphertext: Vec<u8>, aad: Vec<u8>) -> Result<String, JsValue> {
    use secrecy::ExposeSecret;
    let nonce: [u8; 24] = nonce.try_into().map_err(|_| err_js("nonce debe ser de 24 bytes"))?;
    let envoltura = Envoltura { nonce, ciphertext };
    let passphrase = prf::desenvolver_passphrase(&prf_output, &envoltura, &aad)
        .map_err(|_| err_js("no se pudo recuperar la passphrase (output de PRF incorrecto o datos corruptos)"))?;
    Ok(passphrase.expose_secret().clone())
}

/// Compartir externo por archivo — alternativa a F-26 que no depende de que
/// el servidor sea alcanzable desde afuera (ver docs/activeContext.md):
/// `.7z` con AES-256 + header cifrado (los nombres de archivo también
/// quedan ilegibles sin la contraseña), generado 100% client-side. Nunca
/// toca el servidor, ni siquiera como blob opaco — la contraseña la elige
/// quien comparte y se la pasa al destinatario por otro canal.
#[wasm_bindgen]
pub fn crear_archivo_7z_cifrado(nombre_archivo: String, contenido: Vec<u8>, password: String) -> Result<Vec<u8>, JsValue> {
    use sevenz_rust2::encoder_options::AesEncoderOptions;
    use sevenz_rust2::{ArchiveEntry, ArchiveWriter, EncoderConfiguration, Password};
    use std::io::Cursor;

    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).map_err(err_js)?;
    let aes_conf: EncoderConfiguration = AesEncoderOptions::new(Password::new(&password)).into();
    writer.set_content_methods(vec![aes_conf]);
    writer.set_encrypt_header(true);
    let entrada = ArchiveEntry::new_file(&nombre_archivo);
    writer.push_archive_entry(entrada, Some(Cursor::new(contenido))).map_err(err_js)?;
    let salida = writer.finish().map_err(err_js)?;
    Ok(salida.into_inner())
}

/// #64 (2): las dos claves privadas de la sesión, guardadas DENTRO de la
/// memoria del WASM mientras la bóveda está desbloqueada. JS sólo tiene un
/// identificador: pide «abrí este sobre» o «firmá esto» y nunca ve los
/// bytes, salvo con `exportar_*` (re-sellar con otra passphrase, sellar el
/// material de recuperación), que el llamador pone en cero enseguida.
/// `free()` (bloqueo, cierre de sesión) pone las claves en cero: a
/// diferencia de un `Uint8Array` de JS, que el recolector puede copiar y
/// soltar sin borrar, acá el borrado es determinístico.
#[wasm_bindgen]
pub struct Llavero {
    x25519: zeroize::Zeroizing<[u8; 32]>,
    ed25519: zeroize::Zeroizing<[u8; 32]>,
}

fn arreglo_32(mut v: Vec<u8>, que: &str) -> Result<zeroize::Zeroizing<[u8; 32]>, JsValue> {
    let r = if v.len() == 32 {
        let mut a = zeroize::Zeroizing::new([0u8; 32]);
        a.copy_from_slice(&v);
        Ok(a)
    } else {
        Err(err_js(format!("{que} debe ser de 32 bytes")))
    };
    v.zeroize();
    r
}

#[wasm_bindgen]
impl Llavero {
    /// Toma las privadas (el `Vec` de entrada se pone en cero). El llamador
    /// tiene que poner en cero sus propios `Uint8Array` después.
    #[wasm_bindgen(constructor)]
    pub fn new(x25519_private: Vec<u8>, ed25519_private: Vec<u8>) -> Result<Llavero, JsValue> {
        Ok(Llavero {
            x25519: arreglo_32(x25519_private, "la clave privada X25519")?,
            ed25519: arreglo_32(ed25519_private, "la clave privada Ed25519")?,
        })
    }

    pub fn abrir_sellado(&self, sellado: Vec<u8>) -> Result<Vec<u8>, JsValue> {
        crate::llavero::abrir_sellado(&self.x25519, &sellado).map_err(|_| err_js("no se pudo abrir (clave incorrecta o datos corruptos)"))
    }

    pub fn firmar(&self, mensaje: Vec<u8>) -> Vec<u8> {
        crate::llavero::firmar(&self.ed25519, &mensaje).to_vec()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn firmar_reemplazo_clave_privada(
        &self,
        challenge: Vec<u8>,
        blob: Vec<u8>,
        nonce: Vec<u8>,
        salt: Vec<u8>,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
        auth_key: Vec<u8>,
    ) -> Vec<u8> {
        let parametros = parametros_de(m_cost_kib, t_cost, p_cost);
        let r = Reemplazo {
            blob: &blob,
            nonce: &nonce,
            salt: &salt,
            parametros: &parametros,
            auth_key: &auth_key,
        };
        crate::llavero::firmar_reemplazo(&self.ed25519, &challenge, &r).to_vec()
    }

    pub fn publica_x25519(&self) -> Vec<u8> {
        crate::llavero::publica_x25519(&self.x25519).to_vec()
    }

    pub fn publica_ed25519(&self) -> Vec<u8> {
        crate::llavero::publica_ed25519(&self.ed25519).to_vec()
    }

    /// Copia de la privada X25519 para un uso puntual. Ponerla en cero después.
    pub fn exportar_x25519(&self) -> Vec<u8> {
        self.x25519.to_vec()
    }

    /// Copia de la privada Ed25519 para un uso puntual. Ponerla en cero después.
    pub fn exportar_ed25519(&self) -> Vec<u8> {
        self.ed25519.to_vec()
    }
}
