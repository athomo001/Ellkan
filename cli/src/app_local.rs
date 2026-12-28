// Autor: Athan Espinoza

//! F-55 (pendiente #65): la CLI como cliente de la app de escritorio en curso.
//! `run`, `env` y `git-credential` le preguntan a la app por su canal local
//! (tubería con nombre / socket Unix sólo de este usuario, publicado en
//! `~/.ellkan/desktop.json` como `cli`), sin otro login: contesta la ventana
//! de la app con la bóveda abierta. Con la bóveda bloqueada o la integración
//! apagada (Ajustes → Escritorio), la app lo dice y no sale ningún secreto.

use std::io::{Read, Write};

use serde_json::{Value, json};
use zeroize::Zeroizing;

fn ruta_canal() -> anyhow::Result<String> {
    let dir = match std::env::var("ELLKAN_CONFIG_DIR") {
        Ok(d) => std::path::PathBuf::from(d),
        Err(_) => dirs::home_dir().ok_or_else(|| anyhow::anyhow!("no se encontró el home"))?.join(".ellkan"),
    };
    let texto = std::fs::read_to_string(dir.join("desktop.json"))
        .map_err(|_| anyhow::anyhow!("la app de escritorio de Ellkan no está abierta (no hay desktop.json)"))?;
    let v: Value = serde_json::from_str(&texto)?;
    v.get("cli")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("esta versión de la app no tiene el canal de la CLI: actualizala"))
}

#[cfg(windows)]
fn conectar(ruta: &str) -> anyhow::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(ruta)
        .map_err(|e| anyhow::anyhow!("no se pudo hablar con la app de escritorio ({e}): ¿está abierta?"))
}

#[cfg(unix)]
fn conectar(ruta: &str) -> anyhow::Result<std::os::unix::net::UnixStream> {
    std::os::unix::net::UnixStream::connect(ruta)
        .map_err(|e| anyhow::anyhow!("no se pudo hablar con la app de escritorio ({e}): ¿está abierta?"))
}

/// Un pedido a la app: `op` + `args` → `resultado`.
pub fn pedir(op: &str, args: Value) -> anyhow::Result<Value> {
    let mut canal = conectar(&ruta_canal()?)?;
    let cuerpo = serde_json::to_vec(&json!({ "op": op, "args": args }))?;
    canal.write_all(&(cuerpo.len() as u32).to_le_bytes())?;
    canal.write_all(&cuerpo)?;
    canal.flush()?;
    let mut largo = [0u8; 4];
    canal.read_exact(&mut largo)?;
    let mut bytes = vec![0u8; u32::from_le_bytes(largo) as usize];
    canal.read_exact(&mut bytes)?;
    let r: Value = serde_json::from_slice(&bytes)?;
    if let Some(e) = r.get("error").and_then(Value::as_str) {
        anyhow::bail!("{e}");
    }
    let resultado = r.get("resultado").cloned().unwrap_or(Value::Null);
    if resultado.get("bloqueada").and_then(Value::as_bool) == Some(true) {
        anyhow::bail!("Ellkan está bloqueado: desbloquealo en la app");
    }
    if let Some(e) = resultado.get("error").and_then(Value::as_str) {
        anyhow::bail!("{e}");
    }
    Ok(resultado)
}

/// Los campos de un recurso por nombre (o id): usuario, sitio, contraseña, notas.
pub struct Campos {
    pub usuario: String,
    pub uri: String,
    pub password: Zeroizing<String>,
    pub notas: Zeroizing<String>,
}

pub fn campos(nombre: &str) -> anyhow::Result<Campos> {
    let r = pedir("buscar", json!({ "nombre": nombre }))?;
    let id = r.get("id").and_then(Value::as_str).ok_or_else(|| anyhow::anyhow!("respuesta sin id"))?;
    let s = pedir("secreto", json!({ "id": id }))?;
    let texto = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    Ok(Campos {
        usuario: texto(&r, "usuario"),
        uri: texto(&r, "uri"),
        password: Zeroizing::new(texto(&s, "password")),
        notas: Zeroizing::new(texto(&s, "notes")),
    })
}

impl Campos {
    pub fn campo(&self, nombre: &str) -> anyhow::Result<&str> {
        Ok(match nombre {
            "password" | "pass" | "" => self.password.as_str(),
            "user" | "usuario" | "username" => &self.usuario,
            "uri" | "url" => &self.uri,
            "notes" | "notas" => self.notas.as_str(),
            otro => anyhow::bail!("campo desconocido: {otro} (password, user, uri, notes)"),
        })
    }
}

/// `VARIABLE=recurso[.campo]`.
pub fn parsear_env(s: &str) -> Result<(String, String, String), String> {
    let (var, resto) = s.split_once('=').ok_or("se espera VARIABLE=recurso[.campo]")?;
    if var.is_empty() || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!("nombre de variable inválido: {var}"));
    }
    let (recurso, campo) = match resto.rsplit_once('.') {
        Some((r, c)) if ["password", "pass", "user", "usuario", "username", "uri", "url", "notes", "notas"].contains(&c) => (r, c),
        _ => (resto, "password"),
    };
    if recurso.is_empty() {
        return Err("falta el recurso".into());
    }
    Ok((var.to_string(), recurso.to_string(), campo.to_string()))
}

/// Comillas para la shell: POSIX (`'…'`) o PowerShell (`'…'` con `''`).
pub fn citar(valor: &str, powershell: bool) -> String {
    if powershell {
        // PowerShell también cierra la cadena con las comillas tipográficas
        // simples (U+2018..U+201B): se escapan duplicándolas, igual que `'`.
        let mut citado = String::from("'");
        for c in valor.chars() {
            if matches!(c, '\'' | '\u{2018}'..='\u{201B}') {
                citado.push(c);
            }
            citado.push(c);
        }
        citado.push('\'');
        citado
    } else {
        format!("'{}'", valor.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsea_variable_recurso_y_campo() {
        assert_eq!(parsear_env("DB=Mi base").unwrap(), ("DB".into(), "Mi base".into(), "password".into()));
        assert_eq!(
            parsear_env("U=srv.example.com.user").unwrap(),
            ("U".into(), "srv.example.com".into(), "user".into())
        );
        assert_eq!(parsear_env("X=srv.example.com").unwrap(), ("X".into(), "srv.example.com".into(), "password".into()));
        assert!(parsear_env("MAL-VAR=x").is_err());
        assert!(parsear_env("SIN").is_err());
    }

    #[test]
    fn cita_para_cada_shell() {
        assert_eq!(citar("it's", false), "'it'\\''s'");
        assert_eq!(citar("it's", true), "'it''s'");
        assert_eq!(citar("a\u{2019}; calc; \u{2018}", true), "'a\u{2019}\u{2019}; calc; \u{2018}\u{2018}'");
    }
}
