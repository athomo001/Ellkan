// Autor: Athan Espinoza

//! «Probar conexión» y «probar un usuario»: corren con lo que está en el
//! formulario, sin guardar nada, y dicen en qué paso falla.

use std::time::Duration;

use ldap3::{Scope, SearchEntry};
use serde::Serialize;

use crate::error::DomainError;
use crate::groups::repository::{GroupMemberRepository, GroupRepository};
use crate::resources::repository::PermissionRepository;
use crate::scim::repository::ScimUserRepository;
use ellkan_crypto::aead;

use super::dto::ProbarRequest;
use super::models::DirectorySyncConfig;
use super::repository::DirectorySyncConfigRepository;
use super::service::{DirectorySyncService, abrir_ldap, escapar_filtro_ldap, filtro_de_usuarios, id_externo, validar_mapeo, validar_tls};
use super::verificacion::{EstadoEnDirectorio, estado_de_entrada};

#[derive(Debug, Default, Serialize)]
pub struct Diagnostico {
    pub ok: bool,
    /// En orden; el último es el que falló, si `ok` es `false`.
    pub steps: Vec<Paso>,
    pub users: Option<usize>,
    pub user: Option<UsuarioEncontrado>,
}

#[derive(Debug, Serialize)]
pub struct Paso {
    /// `network`, `tls`, `bind`, `base`, `users` o `user`.
    pub name: &'static str,
    pub ok: bool,
    pub detail: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct UsuarioEncontrado {
    pub dn: String,
    pub external_id: Option<String>,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub disabled: bool,
}

impl Diagnostico {
    /// Anota el paso; `false` si falló y no tiene sentido seguir.
    fn paso<T>(&mut self, name: &'static str, r: Result<T, String>) -> Option<T> {
        let (ok, detail, valor) = match r {
            Ok(v) => (true, None, Some(v)),
            Err(e) => (false, Some(e), None),
        };
        self.steps.push(Paso { name, ok, detail });
        self.ok = ok;
        valor
    }
}

fn host_y_puerto(url: &str) -> Option<String> {
    let (puerto, resto) = if let Some(r) = url.strip_prefix("ldaps://") {
        (636, r)
    } else {
        (389, url.strip_prefix("ldap://")?)
    };
    let resto = resto.trim_end_matches('/');
    if resto.is_empty() {
        return None;
    }
    // `[::1]` sin puerto también termina en `]`.
    let con_puerto = resto.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok());
    Some(if con_puerto {
        resto.to_string()
    } else {
        format!("{resto}:{puerto}")
    })
}

impl<'a, C, U, GR, GM, P> DirectorySyncService<'a, C, U, GR, GM, P>
where
    C: DirectorySyncConfigRepository,
    U: ScimUserRepository,
    GR: GroupRepository,
    GM: GroupMemberRepository,
    P: PermissionRepository,
{
    pub async fn probar(&self, req: ProbarRequest) -> Result<Diagnostico, DomainError> {
        let guardada = self.config().await?;
        let form = req.config;
        let cfg = DirectorySyncConfig {
            ldap_url: form.ldap_url,
            bind_dn: form.bind_dn,
            require_starttls: form.require_starttls,
            base_dn: form.base_dn,
            user_filter: form.user_filter,
            attribute_mapping: form.attribute_mapping,
            user_object_class: form.user_object_class,
            ca_pem: form.ca_pem.or(guardada.ca_pem.clone()).filter(|p| !p.trim().is_empty()),
            ..guardada.clone()
        };
        validar_tls(&cfg)?;
        validar_mapeo(&cfg.attribute_mapping)?;
        let falta = |campo: &str| DomainError::ValidacionInvalida(format!("falta {campo}"));
        let url = cfg.ldap_url.as_deref().ok_or_else(|| falta("la URL del servidor"))?;
        let bind_dn = cfg.bind_dn.as_deref().ok_or_else(|| falta("la cuenta de servicio"))?;
        let base_dn = cfg.base_dn.as_deref().ok_or_else(|| falta("la base de usuarios"))?;

        let clave = match form.bind_password.filter(|p| !p.is_empty()) {
            Some(p) => p,
            // La guardada sólo se manda al servidor para el que se guardó.
            None if guardada.ldap_url.as_deref() == Some(url) => {
                let (cifrado, nonce) = self.config.obtener_credencial_bind().await?.ok_or_else(|| falta("la contraseña"))?;
                let nonce = nonce.try_into().map_err(|_| falta("la contraseña"))?;
                let envoltura = aead::Envoltura { nonce, ciphertext: cifrado };
                aead::descifrar(self.secrets_key, &envoltura, b"directory_sync_bind_password")
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .ok_or_else(|| falta("la contraseña"))?
            }
            None => return Err(falta("la contraseña (cambió el servidor, hay que escribirla de nuevo)")),
        };

        let mut d = Diagnostico::default();

        let red = match host_y_puerto(url) {
            Some(destino) => match tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(destino)).await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("sin respuesta en 5 s".to_string()),
            },
            None => Err("URL inválida".to_string()),
        };
        if d.paso("network", red).is_none() {
            return Ok(d);
        }
        let abierta = abrir_ldap(url, cfg.ca_pem.as_deref()).await.map_err(|e| e.to_string());
        let Some(mut ldap) = d.paso("tls", abierta) else { return Ok(d) };

        let bind = ldap
            .with_timeout(Duration::from_secs(10))
            .simple_bind(bind_dn, &clave)
            .await
            .and_then(|r| r.success());
        if d.paso("bind", bind.map(|_| ()).map_err(|e| e.to_string())).is_none() {
            return Ok(d);
        }

        let base = ldap
            .with_timeout(Duration::from_secs(10))
            .search(base_dn, Scope::Base, "(objectClass=*)", vec!["1.1"])
            .await
            .and_then(|r| r.success());
        if d.paso("base", base.map(|_| ()).map_err(|e| e.to_string())).is_none() {
            return Ok(d);
        }

        // Paginado: AD corta en 1000 resultados.
        let adaptadores: Vec<Box<dyn ldap3::adapters::Adapter<_, _>>> =
            vec![Box::new(ldap3::adapters::EntriesOnly::new()), Box::new(ldap3::adapters::PagedResults::new(500))];
        let filtro = filtro_de_usuarios(&cfg);
        let conteo = async {
            let mut flujo = ldap.streaming_search_with(adaptadores, base_dn, Scope::Subtree, &filtro, vec!["1.1"]).await?;
            let mut n = 0usize;
            while flujo.next().await?.is_some() {
                n += 1;
            }
            flujo.finish().await.success()?;
            Ok::<_, ldap3::LdapError>(n)
        }
        .await;
        let conteo = match conteo {
            Ok(0) => Err("ninguna persona cumple el filtro".to_string()),
            otro => otro.map_err(|e| e.to_string()),
        };
        let Some(n) = d.paso("users", conteo) else { return Ok(d) };
        d.users = Some(n);

        if let Some(login) = req.login.as_deref().map(str::trim).filter(|l| !l.is_empty()) {
            let campo = |clave: &str, defecto: &str| cfg.attribute_mapping.get(clave).cloned().unwrap_or_else(|| defecto.into());
            let (id, email, nombre) = (campo("external_id", "uid"), campo("email", "mail"), campo("display_name", "cn"));
            let valor = escapar_filtro_ldap(login);
            let correo = escapar_filtro_ldap(&email);
            let filtro = format!("(&{}(|(uid={valor})(sAMAccountName={valor})({correo}={valor})))", filtro_de_usuarios(&cfg));
            let atributos = vec![
                id.as_str(),
                email.as_str(),
                nombre.as_str(),
                "userAccountControl",
                "accountExpires",
                "pwdAccountLockedTime",
            ];
            let encontrado = match ldap.search(base_dn, Scope::Subtree, &filtro, atributos).await.and_then(|r| r.success()) {
                Err(e) => Err(e.to_string()),
                Ok((filas, _)) if filas.len() != 1 => Err(format!("el filtro encontró {} personas", filas.len())),
                Ok((filas, _)) => Ok(filas.into_iter().next().map(SearchEntry::construct)),
            };
            if let Some(Some(se)) = d.paso("user", encontrado) {
                d.user = Some(UsuarioEncontrado {
                    external_id: id_externo(&se, &id),
                    email: se.attrs.get(&email).and_then(|v| v.first()).cloned(),
                    display_name: se.attrs.get(&nombre).and_then(|v| v.first()).cloned(),
                    disabled: matches!(estado_de_entrada(&se.attrs, time::OffsetDateTime::now_utc()), EstadoEnDirectorio::Baja(_)),
                    dn: se.dn,
                });
            }
        }

        let _ = ldap.unbind().await;
        Ok(d)
    }
}

#[cfg(test)]
mod tests {
    use super::host_y_puerto;

    #[test]
    fn puerto_por_defecto_segun_el_esquema() {
        assert_eq!(host_y_puerto("ldaps://dc01.x.local").as_deref(), Some("dc01.x.local:636"));
        assert_eq!(host_y_puerto("ldap://dc01:3389/").as_deref(), Some("dc01:3389"));
        assert_eq!(host_y_puerto("ldaps://[::1]").as_deref(), Some("[::1]:636"));
        assert_eq!(host_y_puerto("https://x"), None);
    }
}
