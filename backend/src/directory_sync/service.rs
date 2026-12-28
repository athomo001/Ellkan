// Autor: Athan Espinoza

//! Service de Directory Sync LDAP (F-19) — nunca importa `axum`. TLS o
//! StartTLS es obligatorio: se valida el esquema/`require_starttls` antes
//! de siquiera intentar el bind, nunca después. El mapeo de atributos
//! nunca puede exponer credenciales del directorio (`userPassword` y
//! equivalentes), verificado en código, no confiado a la configuración.

use std::sync::Arc;
use std::time::Duration;

use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use uuid::Uuid;

use crate::audit::models::{AuditEventType, EventoAuditoria};
use crate::error::DomainError;
use crate::eventos::{DomainEvent, EmisorDeEventos};
use crate::groups::models::GrupoDeUsuario;
use crate::groups::repository::{GroupMemberRepository, GroupRepository};
use crate::resources::repository::PermissionRepository;
use crate::scim::models::ResultadoCrearUsuario;
use crate::scim::repository::ScimUserRepository;
use ellkan_crypto::aead;
use ellkan_crypto::secretos::ClaveSecreta32;

use super::models::{
    ATRIBUTOS_PROHIBIDOS, CambioGrupoUsuario, DirectorySyncConfig, EntradaLdap, FuenteGrupos, GrupoExterno, ResultadoSync,
};
use super::repository::DirectorySyncConfigRepository;

/// Resuelve el nombre de grupo desde un valor crudo de `memberOf` — si
/// tiene forma de DN (`cn=RRHH,ou=groups,dc=...`), extrae el valor del
/// primer RDN; si no, lo usa tal cual (atributo plano con nombres directos).
fn nombre_de_grupo_desde_valor_ldap(valor: &str) -> String {
    match valor.split_once('=') {
        Some((_, resto)) => resto.split(',').next().unwrap_or(resto).trim().to_string(),
        None => valor.trim().to_string(),
    }
}

/// spec/15 §6.1 (#54): la OU más cercana del DN del usuario (`ou=Ventas,…`):
/// su DN y su nombre.
fn dn_de_ou(dn_usuario: &str) -> Option<(String, String)> {
    let partes: Vec<&str> = dn_usuario.split(',').collect();
    let i = partes.iter().position(|p| p.trim().to_lowercase().starts_with("ou="))?;
    let nombre = partes[i].trim()[3..].trim().to_string();
    Some((partes[i..].iter().map(|p| p.trim()).collect::<Vec<_>>().join(","), nombre))
}

/// spec/15 §8: el valor del directorio es input externo. Sin caracteres de
/// control, sin espacios de más, hasta 100 caracteres; vacío → ninguno.
fn nombre_de_grupo_valido(prefijo: &str, base: &str) -> Option<String> {
    let limpio: String = format!("{prefijo}{}", base.trim()).chars().filter(|c| !c.is_control()).collect();
    let limpio = limpio.split_whitespace().collect::<Vec<_>>().join(" ");
    if limpio.is_empty() || limpio == prefijo.trim() {
        return None;
    }
    Some(limpio.chars().take(100).collect())
}

/// spec/15 §6.1 (#54): id estable de un objeto del directorio — `entryUUID`
/// (OpenLDAP) u `objectGUID` (AD, en hexadecimal). `None` si no se puede
/// leer (sin permiso, DN que no existe): se vincula por el DN.
async fn id_estable_de_dn(ldap: &mut ldap3::Ldap, dn: &str) -> Option<String> {
    let (filas, _) = ldap
        .with_timeout(PLAZO_LDAP)
        .search(dn, Scope::Base, "(objectClass=*)", vec!["entryUUID", "objectGUID"])
        .await
        .ok()?
        .success()
        .ok()?;
    let se = SearchEntry::construct(filas.into_iter().next()?);
    if let Some(uuid) = se.attrs.get("entryUUID").and_then(|v| v.first()) {
        return Some(format!("uuid:{}", uuid.to_lowercase()));
    }
    se.bin_attrs
        .get("objectGUID")
        .and_then(|v| v.first())
        .map(|b| format!("guid:{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>()))
}

/// Plazo de cada operación LDAP: sin él, un directorio colgado deja esperando
/// al login y la política de «sin respuesta» nunca se aplica.
pub(crate) const PLAZO_LDAP: Duration = Duration::from_secs(15);

/// `objectGUID` de Active Directory es binario: se guarda en hexadecimal.
fn es_guid(campo: &str) -> bool {
    campo.eq_ignore_ascii_case("objectGUID")
}

/// Identificador de la persona según el atributo mapeado.
pub(crate) fn id_externo(se: &SearchEntry, campo: &str) -> Option<String> {
    let texto = se.attrs.get(campo).and_then(|v| v.first());
    if !es_guid(campo) {
        return texto.cloned();
    }
    // Un GUID cuyos bytes forman UTF-8 válido llega como texto.
    let bytes = se
        .bin_attrs
        .get(campo)
        .and_then(|v| v.first())
        .map(Vec::as_slice)
        .or_else(|| texto.map(|t| t.as_bytes()))?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Condición de filtro que encuentra a esa persona por su identificador.
/// `None` si el valor guardado no tiene la forma que pide el atributo.
pub(crate) fn condicion_id(campo: &str, valor: &str) -> Option<String> {
    if !es_guid(campo) {
        return Some(format!("({}={})", escapar_filtro_ldap(campo), escapar_filtro_ldap(valor)));
    }
    if valor.len() != 32 || !valor.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let bytes: String = valor.as_bytes().chunks(2).map(|p| format!("\\{}{}", p[0] as char, p[1] as char)).collect();
    Some(format!("({campo}={bytes})"))
}

/// Certificados de una CA en PEM. Falla si no hay ninguno legible.
pub(crate) fn certificados_de(pem: &str) -> Result<Vec<CertificateDer<'static>>, DirectorySyncError> {
    let certificados: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect();
    match certificados {
        Ok(c) if !c.is_empty() && pem.len() <= 64 * 1024 => Ok(c),
        _ => Err(DirectorySyncError::CaInvalida),
    }
}

/// Abre la conexión cifrada, sin bind. La CA propia se suma a las del
/// sistema, no las reemplaza.
pub(crate) async fn abrir_ldap(url: &str, ca_pem: Option<&str>) -> Result<ldap3::Ldap, DirectorySyncError> {
    let insegura = std::env::var("ELLKAN_DIRECTORY_SYNC_INSECURE_TLS").is_ok_and(|v| v == "1");
    let mut settings = LdapConnSettings::new()
        .set_starttls(url.starts_with("ldap://"))
        .set_conn_timeout(Duration::from_secs(10))
        // Sólo para el LDAP de prueba (certificado autofirmado).
        .set_no_tls_verify(insegura);

    if let Some(pem) = ca_pem.filter(|_| !insegura) {
        let mut raices = rustls::RootCertStore::empty();
        raices.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        for certificado in certificados_de(pem)? {
            raices.add(certificado).map_err(|_| DirectorySyncError::CaInvalida)?;
        }
        let tls = rustls::ClientConfig::builder().with_root_certificates(raices).with_no_client_auth();
        settings = settings.set_config(Arc::new(tls));
    }

    let (conn, ldap) = LdapConnAsync::with_settings(settings, url)
        .await
        .map_err(|e| DirectorySyncError::Ldap(e.to_string()))?;
    ldap3::drive!(conn);
    Ok(ldap)
}

#[derive(Debug, thiserror::Error)]
pub enum DirectorySyncError {
    #[error("el certificado de la CA no es un PEM válido")]
    CaInvalida,
    #[error("directory sync no está configurado")]
    NoConfigurado,
    #[error("la conexión LDAP debe usar TLS o StartTLS — configurá ldaps:// o require_starttls=true")]
    TlsRequerido,
    #[error("el mapeo de atributos no puede incluir '{0}' — es una credencial del directorio, nunca un campo de usuario")]
    AtributoProhibido(String),
    #[error("error de conexión/búsqueda LDAP: {0}")]
    Ldap(String),
}

impl From<DirectorySyncError> for DomainError {
    fn from(e: DirectorySyncError) -> Self {
        match e {
            DirectorySyncError::AtributoProhibido(_) => DomainError::ValidacionInvalida(e.to_string()),
            _ => DomainError::ValidacionInvalida(e.to_string()),
        }
    }
}

/// RFC 4515 §3 — escapa los cuatro caracteres especiales de un filtro LDAP
/// antes de concatenarlo; un admin que configura un filtro custom nunca
/// puede alterar el alcance real de la query con metacaracteres sin
/// escapar (F-19, hallazgo real Passbolt PBL-09-001).
pub fn escapar_filtro_ldap(valor: &str) -> String {
    let mut salida = String::with_capacity(valor.len());
    for c in valor.chars() {
        match c {
            '\\' => salida.push_str("\\5c"),
            '*' => salida.push_str("\\2a"),
            '(' => salida.push_str("\\28"),
            ')' => salida.push_str("\\29"),
            '\0' => salida.push_str("\\00"),
            _ => salida.push(c),
        }
    }
    salida
}

pub(crate) fn validar_mapeo(mapping: &std::collections::BTreeMap<String, String>) -> Result<(), DirectorySyncError> {
    for atributo in mapping.values() {
        if ATRIBUTOS_PROHIBIDOS.contains(&atributo.to_lowercase().as_str()) {
            return Err(DirectorySyncError::AtributoProhibido(atributo.clone()));
        }
    }
    Ok(())
}

pub(crate) fn validar_tls(cfg: &DirectorySyncConfig) -> Result<(), DirectorySyncError> {
    let url = cfg.ldap_url.as_deref().ok_or(DirectorySyncError::NoConfigurado)?;
    if url.starts_with("ldaps://") {
        return Ok(());
    }
    if url.starts_with("ldap://") && cfg.require_starttls {
        return Ok(());
    }
    Err(DirectorySyncError::TlsRequerido)
}

/// Conecta y hace el bind de servicio (TLS obligatorio, mapeo validado).
/// Compartido por el sync (`buscar_entradas`) y la verificación puntual del
/// login (`verificacion.rs`, spec/15 §3).
pub(crate) async fn conectar_ldap(
    cfg: &DirectorySyncConfig,
    credencial: (Vec<u8>, Vec<u8>),
    secrets_key: &ClaveSecreta32,
) -> Result<ldap3::Ldap, DirectorySyncError> {
    validar_tls(cfg)?;
    validar_mapeo(&cfg.attribute_mapping)?;

    let url = cfg.ldap_url.as_deref().ok_or(DirectorySyncError::NoConfigurado)?;
    let bind_dn = cfg.bind_dn.as_deref().ok_or(DirectorySyncError::NoConfigurado)?;

    let (cifrado, nonce) = credencial;
    let nonce: [u8; 24] = nonce.try_into().map_err(|_| DirectorySyncError::NoConfigurado)?;
    let envoltura = aead::Envoltura { nonce, ciphertext: cifrado };
    let bind_password_bytes = aead::descifrar(secrets_key, &envoltura, b"directory_sync_bind_password")
        .map_err(|_| DirectorySyncError::Ldap("no se pudo descifrar la credencial de bind".into()))?;
    let bind_password = String::from_utf8(bind_password_bytes).map_err(|_| DirectorySyncError::Ldap("credencial inválida".into()))?;

    let mut ldap = abrir_ldap(url, cfg.ca_pem.as_deref()).await?;

    ldap.with_timeout(PLAZO_LDAP)
        .simple_bind(bind_dn, &bind_password)
        .await
        .and_then(|r| r.success())
        .map_err(|e| DirectorySyncError::Ldap(e.to_string()))?;
    Ok(ldap)
}

/// Filtro base de usuarios (`objectClass` + filtro del admin), escapado.
pub(crate) fn filtro_de_usuarios(cfg: &DirectorySyncConfig) -> String {
    let filtro_base = format!("(objectClass={})", escapar_filtro_ldap(&cfg.user_object_class));
    match &cfg.user_filter {
        Some(custom) if !custom.is_empty() => format!("(&{filtro_base}({}))", escapar_filtro_ldap(custom)),
        _ => filtro_base,
    }
}

pub struct DirectorySyncService<'a, C, U, GR, GM, P> {
    pub config: &'a C,
    pub usuarios: &'a U,
    /// F-19: sólo se usan si `sync_groups` está activo — find-or-create de
    /// grupos raíz (`GR`) y reconciliación de membresía (`GM`); `P` resuelve
    /// qué recursos comparte un grupo al reconciliar una baja, mismo
    /// criterio que `GroupService::quitar_miembro`.
    pub grupos: &'a GR,
    pub miembros: &'a GM,
    pub permisos: &'a P,
    pub secrets_key: &'a ClaveSecreta32,
    pub eventos: EmisorDeEventos,
}

impl<'a, C, U, GR, GM, P> DirectorySyncService<'a, C, U, GR, GM, P>
where
    C: DirectorySyncConfigRepository,
    U: ScimUserRepository,
    GR: GroupRepository,
    GM: GroupMemberRepository,
    P: PermissionRepository,
{
    pub async fn config(&self) -> Result<DirectorySyncConfig, DomainError> {
        Ok(self.config.obtener().await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn actualizar_config(
        &self,
        actor_id: Uuid,
        ldap_url: Option<String>,
        bind_dn: Option<String>,
        bind_password: Option<String>,
        require_starttls: bool,
        base_dn: Option<String>,
        user_filter: Option<String>,
        attribute_mapping: std::collections::BTreeMap<String, String>,
        user_object_class: String,
        sync_groups: bool,
        group_membership_attribute: String,
    ) -> Result<DirectorySyncConfig, DomainError> {
        validar_mapeo(&attribute_mapping)?;
        if user_object_class.trim().is_empty() {
            return Err(DomainError::ValidacionInvalida("user_object_class no puede estar vacío".into()));
        }
        if group_membership_attribute.trim().is_empty() {
            return Err(DomainError::ValidacionInvalida("group_membership_attribute no puede estar vacío".into()));
        }

        let (cifrado, nonce) = match bind_password.filter(|p| !p.is_empty()) {
            Some(pw) => {
                let envoltura = aead::cifrar(self.secrets_key, pw.as_bytes(), b"directory_sync_bind_password").expect("cifrar no falla");
                (Some(envoltura.ciphertext), Some(envoltura.nonce.to_vec()))
            }
            None => (None, None),
        };

        let mapping_json = serde_json::to_value(&attribute_mapping).expect("serializar mapping no falla");
        self.config
            .actualizar(
                ldap_url.as_deref(),
                bind_dn.as_deref(),
                cifrado.as_deref(),
                nonce.as_deref(),
                require_starttls,
                base_dn.as_deref(),
                user_filter.as_deref(),
                &mapping_json,
                &user_object_class,
                sync_groups,
                &group_membership_attribute,
            )
            .await?;

        let _ = self.eventos.send(DomainEvent::Auditoria(EventoAuditoria::nuevo(
            AuditEventType::DirectorySyncConfigUpdated,
            Some(actor_id),
        )));

        self.config().await
    }

    /// Cambios que no se pueden aceptar. Va antes de guardar nada.
    pub async fn validar_cambios(
        &self,
        ldap_url: Option<&str>,
        bind_password: Option<&str>,
        attribute_mapping: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), DomainError> {
        let actual = self.config().await?;
        // La contraseña guardada no se le manda a un servidor distinto.
        let cambia_servidor = actual.ldap_url.is_some() && actual.ldap_url.as_deref() != ldap_url;
        if cambia_servidor && bind_password.is_none_or(str::is_empty) && self.config.obtener_credencial_bind().await?.is_some() {
            return Err(DomainError::ValidacionInvalida(
                "al cambiar el servidor hay que escribir de nuevo la contraseña".into(),
            ));
        }
        // Con otro atributo de identidad, las cuentas ya sincronizadas no se
        // encontrarían al entrar y se desactivarían como borradas.
        let id = |m: &std::collections::BTreeMap<String, String>| m.get("external_id").map_or("uid", String::as_str).to_lowercase();
        if id(&actual.attribute_mapping) != id(attribute_mapping) && self.config.hay_cuentas_gestionadas().await? {
            return Err(DomainError::ValidacionInvalida(
                "no se puede cambiar el atributo de ID externo: ya hay cuentas sincronizadas que dejarían de reconocerse".into(),
            ));
        }
        Ok(())
    }

    /// `None` = sin cambio; vacío = quitar la CA.
    pub async fn actualizar_ca(&self, ca_pem: Option<String>) -> Result<(), DomainError> {
        let Some(pem) = ca_pem else { return Ok(()) };
        let pem = pem.trim();
        if !pem.is_empty() {
            certificados_de(pem)?;
        }
        self.config.actualizar_ca((!pem.is_empty()).then_some(pem)).await?;
        Ok(())
    }

    /// spec/15 §3.2 (#52): política de verificación. Lo que no viene queda
    /// como estaba.
    pub async fn actualizar_verificacion(
        &self,
        politica: Option<String>,
        grace_seconds: Option<i32>,
        session_revalidate_seconds: Option<i32>,
    ) -> Result<(), DomainError> {
        let actual = self.config().await?;
        let politica = politica.unwrap_or(actual.directory_unreachable_policy);
        if politica != "grace" && politica != "deny" {
            return Err(DomainError::ValidacionInvalida("directory_unreachable_policy debe ser 'grace' o 'deny'".into()));
        }
        let grace = grace_seconds.unwrap_or(actual.grace_seconds);
        if !(0..=86_400).contains(&grace) {
            return Err(DomainError::ValidacionInvalida("grace_seconds debe estar entre 0 y 86400".into()));
        }
        let revalidar = session_revalidate_seconds.unwrap_or(actual.session_revalidate_seconds);
        if !(30..=86_400).contains(&revalidar) {
            return Err(DomainError::ValidacionInvalida("session_revalidate_seconds debe estar entre 30 y 86400".into()));
        }
        self.config.actualizar_verificacion(&politica, grace, revalidar).await?;
        Ok(())
    }

    /// spec/15 §6 (#54): valida y guarda las fuentes de grupos.
    pub async fn actualizar_fuentes_grupos(&self, fuentes: Vec<FuenteGrupos>) -> Result<(), DomainError> {
        if fuentes.len() > 10 {
            return Err(DomainError::ValidacionInvalida("como mucho 10 fuentes de grupos".into()));
        }
        for f in &fuentes {
            match f.kind.as_str() {
                "member_of" | "ou" => {}
                "attribute" if f.attribute.as_deref().is_some_and(|a| !a.trim().is_empty()) => {}
                "attribute" => return Err(DomainError::ValidacionInvalida("una fuente `attribute` necesita el atributo".into())),
                otro => return Err(DomainError::ValidacionInvalida(format!("tipo de fuente desconocido: {otro}"))),
            }
            if let Some(a) = &f.attribute
                && ATRIBUTOS_PROHIBIDOS.contains(&a.to_lowercase().as_str())
            {
                return Err(DirectorySyncError::AtributoProhibido(a.clone()).into());
            }
            if f.prefix.as_deref().is_some_and(|p| p.chars().count() > 30 || p.chars().any(char::is_control)) {
                return Err(DomainError::ValidacionInvalida(
                    "el prefijo lleva hasta 30 caracteres, sin caracteres de control".into(),
                ));
            }
        }
        let json = serde_json::to_value(&fuentes).expect("serializar fuentes no falla");
        self.config.actualizar_fuentes_grupos(&json).await?;
        Ok(())
    }

    /// #53: sincronización automática y tope de bajas.
    pub async fn actualizar_sync_automatico(
        &self,
        habilitado: Option<bool>,
        intervalo: Option<i32>,
        tope: Option<Option<i32>>,
    ) -> Result<(), DomainError> {
        let actual = self.config().await?;
        let habilitado = habilitado.unwrap_or(actual.auto_sync_enabled);
        let intervalo = intervalo.unwrap_or(actual.poll_interval_seconds);
        if !(30..=86_400).contains(&intervalo) {
            return Err(DomainError::ValidacionInvalida("poll_interval_seconds debe estar entre 30 y 86400".into()));
        }
        let tope = tope.unwrap_or(actual.max_deactivations_per_run);
        if tope.is_some_and(|t| t < 1) {
            return Err(DomainError::ValidacionInvalida("max_deactivations_per_run debe ser al menos 1".into()));
        }
        self.config.actualizar_sync_automatico(habilitado, intervalo, tope).await?;
        Ok(())
    }

    /// `desde`: sólo las entradas cambiadas desde esa marca (corrida
    /// incremental, #53); `None` = todas.
    async fn buscar_entradas(&self, cfg: &DirectorySyncConfig, desde: Option<&str>) -> Result<Vec<EntradaLdap>, DomainError> {
        // TLS y mapeo antes que cualquier otra cosa (F-19).
        validar_tls(cfg)?;
        validar_mapeo(&cfg.attribute_mapping)?;
        let base_dn = cfg.base_dn.as_deref().ok_or(DirectorySyncError::NoConfigurado)?;
        let credencial = self.config.obtener_credencial_bind().await?.ok_or(DirectorySyncError::NoConfigurado)?;
        let mut ldap = conectar_ldap(cfg, credencial, self.secrets_key).await?;
        let filtro = match desde {
            // `modifyTimestamp` (OpenLDAP, AD lo construye) o `whenChanged` (AD).
            Some(marca) => {
                let m = escapar_filtro_ldap(marca);
                format!("(&{}(|(modifyTimestamp>={m})(whenChanged>={m})))", filtro_de_usuarios(cfg))
            }
            None => filtro_de_usuarios(cfg),
        };

        let campo_external_id = cfg.attribute_mapping.get("external_id").cloned().unwrap_or_else(|| "uid".into());
        let campo_email = cfg.attribute_mapping.get("email").cloned().unwrap_or_else(|| "mail".into());
        let campo_nombre = cfg.attribute_mapping.get("display_name").cloned().unwrap_or_else(|| "cn".into());

        // spec/15 §6 (#54): fuentes de grupos. Sin fuentes configuradas, la
        // de antes: un atributo multivaluado, todos los valores, por nombre.
        let fuentes: Vec<FuenteGrupos> = if !cfg.sync_groups {
            Vec::new()
        } else if cfg.group_sources.is_empty() {
            vec![FuenteGrupos {
                kind: "legado".into(),
                attribute: Some(cfg.group_membership_attribute.clone()),
                allow: vec!["*".into()],
                ..Default::default()
            }]
        } else {
            cfg.group_sources.clone()
        };
        let atributo_de = |f: &FuenteGrupos| -> Option<String> {
            match f.kind.as_str() {
                "member_of" => Some(f.attribute.clone().unwrap_or_else(|| "memberOf".into())),
                "attribute" | "legado" => f.attribute.clone(),
                _ => None,
            }
        };
        let mut nombres_atributos = vec![campo_external_id.clone(), campo_email.clone(), campo_nombre.clone()];
        for f in &fuentes {
            if let Some(a) = atributo_de(f)
                && !nombres_atributos.contains(&a)
            {
                nombres_atributos.push(a);
            }
        }
        // #53: estado de la cuenta (deshabilitada / vencida / bloqueada).
        for a in ["userAccountControl", "accountExpires", "pwdAccountLockedTime"] {
            nombres_atributos.push(a.to_string());
        }
        let atributos: Vec<&str> = nombres_atributos.iter().map(String::as_str).collect();

        // #53: búsqueda paginada (RFC 2696): AD corta en 1000 resultados.
        let adaptadores: Vec<Box<dyn ldap3::adapters::Adapter<_, _>>> =
            vec![Box::new(ldap3::adapters::EntriesOnly::new()), Box::new(ldap3::adapters::PagedResults::new(500))];
        let mut flujo = ldap
            .with_timeout(PLAZO_LDAP)
            .streaming_search_with(adaptadores, base_dn, Scope::Subtree, &filtro, atributos)
            .await
            .map_err(|e| DirectorySyncError::Ldap(e.to_string()))?;
        let mut resultados = Vec::new();
        while let Some(r) = flujo.next().await.map_err(|e| DirectorySyncError::Ldap(e.to_string()))? {
            resultados.push(r);
        }
        flujo.finish().await.success().map_err(|e| DirectorySyncError::Ldap(e.to_string()))?;

        // Id estable de cada DN de grupo u OU (una búsqueda por DN distinto).
        let mut ids_estables: std::collections::HashMap<String, Option<String>> = std::collections::HashMap::new();
        let mut entradas = Vec::new();
        for r in resultados {
            let se = SearchEntry::construct(r);
            let external_id = id_externo(&se, &campo_external_id);
            let email = se.attrs.get(&campo_email).and_then(|v| v.first()).cloned();
            let nombre = se.attrs.get(&campo_nombre).and_then(|v| v.first()).cloned();
            let mut grupos: Vec<GrupoExterno> = Vec::new();
            for f in &fuentes {
                // (valor crudo, nombre base, DN a resolver si corresponde)
                let candidatos: Vec<(String, String, Option<String>)> = match f.kind.as_str() {
                    "member_of" | "legado" => atributo_de(f)
                        .and_then(|a| se.attrs.get(&a).cloned())
                        .unwrap_or_default()
                        .into_iter()
                        .map(|v| {
                            let base = nombre_de_grupo_desde_valor_ldap(&v);
                            let dn = (f.kind == "member_of" && v.contains('=')).then(|| v.clone());
                            (v, base, dn)
                        })
                        .collect(),
                    "attribute" => atributo_de(f)
                        .and_then(|a| se.attrs.get(&a).cloned())
                        .unwrap_or_default()
                        .into_iter()
                        .map(|v| (v.clone(), v, None))
                        .collect(),
                    "ou" => dn_de_ou(&se.dn)
                        .map(|(dn_ou, nombre_ou)| (dn_ou.clone(), nombre_ou, Some(dn_ou)))
                        .into_iter()
                        .collect(),
                    _ => Vec::new(),
                };
                for (crudo, base, dn) in candidatos {
                    if !f.admite(&crudo) {
                        continue;
                    }
                    let Some(nombre_grupo) = nombre_de_grupo_valido(f.prefix.as_deref().unwrap_or(""), &base) else {
                        continue;
                    };
                    let external_id = match dn {
                        Some(dn) => {
                            if !ids_estables.contains_key(&dn) {
                                let id = id_estable_de_dn(&mut ldap, &dn).await;
                                ids_estables.insert(dn.clone(), id);
                            }
                            ids_estables[&dn].clone().unwrap_or_else(|| format!("dn:{}", dn.to_lowercase()))
                        }
                        None if f.kind == "legado" => format!("nombre:{}", nombre_grupo.to_lowercase()),
                        None => format!("valor:{}", crudo.trim().to_lowercase()),
                    };
                    let g = GrupoExterno {
                        fuente: if f.kind == "legado" { "legado".into() } else { f.clave() },
                        external_id,
                        nombre: nombre_grupo,
                    };
                    if !grupos.contains(&g) {
                        grupos.push(g);
                    }
                }
            }
            if let (Some(external_id), Some(email)) = (external_id, email) {
                let baja = match super::verificacion::estado_de_entrada(&se.attrs, time::OffsetDateTime::now_utc()) {
                    super::verificacion::EstadoEnDirectorio::Baja(m) => Some(m),
                    super::verificacion::EstadoEnDirectorio::Vigente => None,
                };
                entradas.push(EntradaLdap { external_id, email, display_name: nombre.unwrap_or_default(), grupos, baja });
            }
        }

        let _ = ldap.unbind().await;
        Ok(entradas)
    }

    /// Calcula el diff sin aplicar nada — usado tanto por dry-run (persiste
    /// el resultado, no toca `users`) como por `apply` (mismo cálculo,
    /// después sí muta).
    async fn calcular_diff(
        &self,
        cfg: &DirectorySyncConfig,
        entradas: &[EntradaLdap],
        incremental: bool,
    ) -> Result<ResultadoSync, DomainError> {
        let mut resultado = ResultadoSync::default();

        for entrada in entradas {
            let existente = self.usuarios.buscar_por_external_id(&entrada.external_id).await?;
            // #53: deshabilitada/vencida/bloqueada en el directorio → baja
            // (si estaba activa); nunca se crea ni se reactiva.
            if entrada.baja.is_some() {
                if existente.as_ref().is_some_and(|u| u.active) {
                    resultado.would_deactivate.push(entrada.external_id.clone());
                }
                continue;
            }
            match &existente {
                Some(u) if u.active => resultado.unchanged += 1,
                Some(_) => resultado.would_reactivate.push(entrada.external_id.clone()),
                None => match self.usuarios.buscar_por_email(&entrada.email).await? {
                    Some(otro) if otro.external_id.as_deref() != Some(entrada.external_id.as_str()) => {
                        resultado.conflicts.push(entrada.email.clone())
                    }
                    _ => resultado.would_create.push(entrada.external_id.clone()),
                },
            }

            if cfg.sync_groups {
                let deseados: std::collections::HashSet<&str> = entrada.grupos.iter().map(|g| g.nombre.as_str()).collect();
                let actuales: Vec<GrupoDeUsuario> = match &existente {
                    Some(u) => self.miembros.grupos_gestionados_de(u.id).await?,
                    None => Vec::new(),
                };
                let nombres_actuales: std::collections::HashSet<&str> = actuales.iter().map(|g| g.name.as_str()).collect();

                let nuevos: Vec<String> = deseados.difference(&nombres_actuales).map(|s| s.to_string()).collect();
                let removidos: Vec<String> = nombres_actuales.difference(&deseados).map(|s| s.to_string()).collect();
                if !nuevos.is_empty() || !removidos.is_empty() {
                    resultado.group_changes.push(CambioGrupoUsuario {
                        external_id: entrada.external_id.clone(),
                        grupos_nuevos: nuevos,
                        grupos_removidos: removidos,
                    });
                }
            }
        }

        // Usuarios gestionados por directory sync que ya no aparecen en el
        // LDAP — se desactivan, nunca se borran (F-19, mismo criterio que
        // SCIM F-18).
        // Sólo en la reconciliación completa: una corrida incremental no ve a
        // los que no cambiaron (#53).
        let (gestionados, _total) = self.usuarios.listar(0, 10_000).await?;
        let ids_ldap: std::collections::HashSet<&str> = entradas.iter().map(|e| e.external_id.as_str()).collect();
        let gestionadas_activas = gestionados.iter().filter(|u| u.active && u.external_id.is_some()).count();
        for u in gestionados.into_iter().filter(|_| !incremental) {
            if u.active
                && let Some(ext) = &u.external_id
                && !ids_ldap.contains(ext.as_str())
            {
                resultado.would_deactivate.push(ext.clone());
            }
        }

        // spec/15 §2.5 (#53): freno de bajas masivas. Un base DN mal escrito
        // o un directorio que devuelve 0 resultados no puede desactivar a
        // toda la organización.
        let directorio_vacio = !incremental && entradas.is_empty() && gestionadas_activas > 0;
        resultado.requires_confirmation = directorio_vacio || resultado.would_deactivate.len() > cfg.tope_de_bajas(gestionadas_activas);

        Ok(resultado)
    }

    pub async fn dry_run(&self, actor_id: Uuid) -> Result<ResultadoSync, DomainError> {
        let cfg = self.config().await?;
        let entradas = self.buscar_entradas(&cfg, None).await?;
        let resultado = self.calcular_diff(&cfg, &entradas, false).await?;

        let json = serde_json::to_value(&resultado).expect("serializar resultado no falla");
        self.config.guardar_resultado_dry_run(&json).await?;

        let _ = self
            .eventos
            .send(DomainEvent::Auditoria(EventoAuditoria::nuevo(AuditEventType::DirectorySyncDryRun, Some(actor_id))));

        Ok(resultado)
    }

    /// `actor_id = None`: corrida automática (#53). `confirmar_bajas_masivas`:
    /// el admin vio el dry-run y acepta aplicar más bajas que el tope (§2.5);
    /// la corrida automática nunca confirma.
    /// `incremental` (#53): sólo lo que cambió desde `sync_cursor`, sin
    /// detectar borrados (eso queda para la reconciliación completa).
    pub async fn aplicar(&self, actor_id: Option<Uuid>, confirmar_bajas_masivas: bool) -> Result<ResultadoSync, DomainError> {
        self.aplicar_con(actor_id, confirmar_bajas_masivas, false).await
    }

    pub async fn aplicar_con(
        &self,
        actor_id: Option<Uuid>,
        confirmar_bajas_masivas: bool,
        incremental: bool,
    ) -> Result<ResultadoSync, DomainError> {
        let cfg = self.config().await?;
        let incremental = incremental && cfg.sync_cursor.is_some();
        // Marca de esta corrida, con 5 minutos de margen por relojes de DC desfasados.
        let t = time::OffsetDateTime::now_utc() - time::Duration::minutes(5);
        let marca = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        );
        let entradas = self.buscar_entradas(&cfg, if incremental { cfg.sync_cursor.as_deref() } else { None }).await?;
        let mut resultado = self.calcular_diff(&cfg, &entradas, incremental).await?;

        if resultado.requires_confirmation && !confirmar_bajas_masivas {
            resultado.aborted = true;
            tracing::warn!(
                bajas = resultado.would_deactivate.len(),
                entradas = entradas.len(),
                "directory sync: corrida abortada por bajas masivas, no se aplicó nada"
            );
            let _ = self.eventos.send(DomainEvent::Auditoria(
                EventoAuditoria::nuevo(AuditEventType::DirectorySyncAbortedMassDeactivation, actor_id).con_metadata(serde_json::json!({
                    "would_deactivate": resultado.would_deactivate.len(),
                    "directory_entries": entradas.len(),
                    "automatic": actor_id.is_none(),
                })),
            ));
            return Ok(resultado);
        }

        for entrada in entradas.iter().filter(|e| e.baja.is_none()) {
            match self.usuarios.buscar_por_external_id(&entrada.external_id).await? {
                Some(existente) if !existente.active => {
                    self.usuarios.actualizar_activo(existente.id, true).await?;
                }
                Some(_) => {}
                None => {
                    let scim = crate::scim::service::ScimService { usuarios: self.usuarios, eventos: self.eventos.clone() };
                    // QA-45: una entrada del directorio con email o nombre
                    // inválidos se salta (y queda en el log); no frena el
                    // alta del resto.
                    let resultado_alta = match scim.crear_usuario(&entrada.external_id, &entrada.email, &entrada.display_name).await {
                        Err(DomainError::ValidacionInvalida(motivo)) => {
                            tracing::warn!(external_id = %entrada.external_id, %motivo, "directory sync: entrada inválida, se saltea");
                            continue;
                        }
                        otro => otro?,
                    };
                    // `ConflictoDeEmail` ya quedó contabilizado en
                    // `resultado.conflicts` por `calcular_diff` — no se
                    // toca esa cuenta acá.
                    let _ = matches!(resultado_alta, ResultadoCrearUsuario::ConflictoDeEmail);
                }
            }
        }

        for external_id in &resultado.would_deactivate {
            if let Some(u) = self.usuarios.buscar_por_external_id(external_id).await? {
                // QA-38: el último admin activo no se desactiva (lo frena la
                // base); se avisa y se sigue con el resto.
                if let Err(e) = self.usuarios.actualizar_activo(u.id, false).await {
                    if crate::error::es_ultimo_admin_repo(&e) {
                        tracing::warn!(user_id = %u.id, "directory sync: no se desactiva al último administrador activo");
                        continue;
                    }
                    return Err(e.into());
                }
                // Un evento por usuario (antes sólo el resumen `directory_sync.applied`):
                // queda auditado quién se desactivó, y dispara la revocación
                // remota en sus apps de escritorio vinculadas (`revocacion`).
                let _ = self.eventos.send(DomainEvent::Auditoria(
                    EventoAuditoria::nuevo(AuditEventType::UserDeactivated, actor_id)
                        .con_sujeto("user", u.id)
                        .con_metadata(serde_json::json!({ "origen": "directory_sync" })),
                ));
            }
        }

        // F-19: reconciliación de grupos — corre después de alta/reactivación
        // (todo usuario de `entradas` ya existe en este punto). Alta: cada
        // nombre de `entrada.grupos` se resuelve a un grupo raíz gestionado
        // (find-or-create) y se agrega la membresía (idempotente, un
        // `Conflict` significa que ya era miembro). Baja: cualquier grupo
        // gestionado al que el usuario pertenecía y ya no aparece en su
        // `memberOf` actual se revoca, junto con el acceso a los recursos
        // que ese grupo comparte (mismo criterio que `GroupService::quitar_miembro`).
        if cfg.sync_groups {
            for entrada in entradas.iter().filter(|e| e.baja.is_none()) {
                let Some(usuario) = self.usuarios.buscar_por_external_id(&entrada.external_id).await? else {
                    continue;
                };

                // #54: cada grupo se resuelve por su vínculo estable (fuente +
                // id del directorio); un renombre en el directorio renombra el
                // mismo grupo. Alta como pendiente si el grupo ya comparte
                // recursos (los sobres los completa un manager, §6.2).
                let mut deseados: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
                for g in &entrada.grupos {
                    let group_id = self.grupos.resolver_vinculado(&g.fuente, &g.external_id, &g.nombre).await?;
                    self.grupos.agregar_desde_directorio(group_id, usuario.id).await?;
                    deseados.insert(group_id);
                }

                // Las bajas sí se aplican en el acto (Principio 2).
                for actual in self.miembros.grupos_gestionados_de(usuario.id).await? {
                    if !deseados.contains(&actual.group_id) {
                        let recursos_compartidos = self.permisos.recursos_por_grantee("group", actual.group_id).await?;
                        self.miembros.quitar(actual.group_id, usuario.id, &recursos_compartidos).await?;
                    }
                }
            }
        }

        // #52: lo que el directorio acaba de mostrar queda gestionado por él
        // (se verifica en cada login) y verificado ahora.
        let vistos: Vec<String> = entradas.iter().map(|e| e.external_id.clone()).collect();
        self.config.marcar_gestionados(&vistos).await?;

        self.config.marcar_sync_aplicado().await?;
        // #53: la próxima corrida incremental trae lo cambiado desde acá.
        self.config.guardar_cursor(&marca, !incremental).await?;

        let _ = self
            .eventos
            .send(DomainEvent::Auditoria(EventoAuditoria::nuevo(AuditEventType::DirectorySyncApplied, actor_id)));

        Ok(resultado)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapa_los_cuatro_metacaracteres_de_rfc_4515() {
        assert_eq!(escapar_filtro_ldap("a*b"), "a\\2ab");
        assert_eq!(escapar_filtro_ldap("(uid=x)"), "\\28uid=x\\29");
        assert_eq!(escapar_filtro_ldap("back\\slash"), "back\\5cslash");
        assert_eq!(escapar_filtro_ldap("normal"), "normal");
    }

    #[test]
    fn filtro_con_metacaracteres_no_altera_el_alcance_de_la_query() {
        // Un intento de "escapar" el filtro base concatenando `)(uid=*` no
        // debe cerrar el grupo del filtro real — queda como texto literal
        // dentro del valor buscado.
        let intento_de_inyeccion = ")(uid=*";
        let escapado = escapar_filtro_ldap(intento_de_inyeccion);
        assert!(!escapado.contains(')'), "el paréntesis de cierre debe quedar escapado, no crudo");
        assert!(!escapado.contains('('), "el paréntesis de apertura debe quedar escapado, no crudo");
    }

    #[test]
    fn object_guid_binario_va_y_vuelve() {
        let bytes: Vec<u8> = vec![0x28, 0x2a, 0xff, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let se = SearchEntry {
            dn: "cn=ana".into(),
            attrs: Default::default(),
            bin_attrs: [("objectGUID".to_string(), vec![bytes])].into(),
        };
        let id = id_externo(&se, "objectGUID").unwrap();
        assert_eq!(id, "282aff000102030405060708090a0b0c");
        assert_eq!(
            condicion_id("objectGUID", &id).unwrap(),
            "(objectGUID=\\28\\2a\\ff\\00\\01\\02\\03\\04\\05\\06\\07\\08\\09\\0a\\0b\\0c)"
        );
        assert_eq!(condicion_id("objectGUID", "ana"), None);
        assert_eq!(condicion_id("uid", "a*)").unwrap(), "(uid=a\\2a\\29)");
    }

    #[test]
    fn ca_que_no_es_pem_se_rechaza() {
        assert!(certificados_de("no soy un certificado").is_err());
        assert!(certificados_de("").is_err());
    }

    #[test]
    fn mapear_userpassword_falla_explicito() {
        let mut mapping = std::collections::BTreeMap::new();
        mapping.insert("external_id".to_string(), "uid".to_string());
        mapping.insert("email".to_string(), "userPassword".to_string());
        assert!(validar_mapeo(&mapping).is_err(), "mapear userPassword debe fallar aunque venga de un admin");
    }
}
