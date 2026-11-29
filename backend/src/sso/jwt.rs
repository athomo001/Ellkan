// Autor: Athan Espinoza

//! Verificación de JWT firmados por el IdP contra su JWKS, para los tokens
//! que `openidconnect` no cubre: el `logout_token` de OIDC Back-Channel
//! Logout (spec/15 §4.2, pendiente #55) y los Security Event Tokens de SSF/
//! CAEP (#56). Sólo RS256 y ES256 (lo que publican Keycloak, Entra, Okta);
//! `none`, HS* y cualquier otro algoritmo se rechazan. Usa `ring`, que ya
//! está en el árbol por rustls.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use serde_json::Value;

fn b64(parte: &str) -> Result<Vec<u8>, String> {
    B64URL.decode(parte.trim_end_matches('=')).map_err(|_| "JWT mal codificado".to_string())
}

/// Verifica la firma de `token` con la clave del `jwks` (`{"keys": [...]}`)
/// cuyo `kid` coincide y devuelve las claims. No valida claims: eso lo hace
/// quien llama, según el tipo de token.
pub fn verificar(token: &str, jwks: &Value) -> Result<Value, String> {
    let partes: Vec<&str> = token.split('.').collect();
    let [cab, cuerpo, firma] = partes[..] else {
        return Err("JWT con forma inválida".into());
    };
    let cabecera: Value = serde_json::from_slice(&b64(cab)?).map_err(|_| "cabecera ilegible")?;
    let alg = cabecera.get("alg").and_then(Value::as_str).unwrap_or("");
    let kid = cabecera.get("kid").and_then(Value::as_str);
    let claves = jwks.get("keys").and_then(Value::as_array).ok_or("JWKS sin claves")?;
    let clave = claves
        .iter()
        .find(|k| kid.is_none_or(|kid| k.get("kid").and_then(Value::as_str) == Some(kid)))
        .ok_or("ninguna clave del JWKS coincide con el kid")?;
    let mensaje = format!("{cab}.{cuerpo}");
    let firma = b64(firma)?;
    let texto = |k: &str| clave.get(k).and_then(Value::as_str).ok_or(format!("JWK sin {k}")).and_then(b64);
    match alg {
        "RS256" => {
            let publica = ring::signature::RsaPublicKeyComponents { n: texto("n")?, e: texto("e")? };
            publica
                .verify(&ring::signature::RSA_PKCS1_2048_8192_SHA256, mensaje.as_bytes(), &firma)
                .map_err(|_| "firma inválida".to_string())?;
        }
        "ES256" => {
            let mut punto = vec![0x04];
            punto.extend(texto("x")?);
            punto.extend(texto("y")?);
            ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, punto)
                .verify(mensaje.as_bytes(), &firma)
                .map_err(|_| "firma inválida".to_string())?;
        }
        otro => return Err(format!("algoritmo no admitido: {otro}")),
    }
    serde_json::from_slice(&b64(cuerpo)?).map_err(|_| "claims ilegibles".to_string())
}

/// `aud` puede ser un texto o una lista.
pub fn audiencia_incluye(claims: &Value, esperada: &str) -> bool {
    match claims.get("aud") {
        Some(Value::String(a)) => a == esperada,
        Some(Value::Array(v)) => v.iter().any(|a| a.as_str() == Some(esperada)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    fn token_es256(claims: &Value, kid: &str) -> (String, Value) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let par = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let publica = par.public_key().as_ref();
        let jwks = serde_json::json!({ "keys": [{ "kty": "EC", "crv": "P-256", "kid": kid,
            "x": B64URL.encode(&publica[1..33]), "y": B64URL.encode(&publica[33..65]) }] });
        let cab = B64URL.encode(serde_json::to_vec(&serde_json::json!({ "alg": "ES256", "kid": kid })).unwrap());
        let cuerpo = B64URL.encode(serde_json::to_vec(claims).unwrap());
        let firma = par.sign(&rng, format!("{cab}.{cuerpo}").as_bytes()).unwrap();
        (format!("{cab}.{cuerpo}.{}", B64URL.encode(firma.as_ref())), jwks)
    }

    #[test]
    fn verifica_es256_y_rechaza_lo_alterado() {
        let (t, jwks) = token_es256(&serde_json::json!({ "sub": "u1", "aud": ["ellkan"] }), "k1");
        let c = verificar(&t, &jwks).unwrap();
        assert_eq!(c["sub"], "u1");
        assert!(audiencia_incluye(&c, "ellkan"));
        let mut alterado: Vec<&str> = t.split('.').collect();
        let otro = B64URL.encode(br#"{"sub":"admin"}"#);
        alterado[1] = &otro;
        assert!(verificar(&alterado.join("."), &jwks).is_err());
        let sin_firma = format!("{}.{}.", B64URL.encode(br#"{"alg":"none"}"#), B64URL.encode(br#"{"sub":"x"}"#));
        assert!(verificar(&sin_firma, &jwks).is_err(), "alg none");
    }
}
