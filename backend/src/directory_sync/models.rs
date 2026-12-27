// Autor: Athan Espinoza

use time::OffsetDateTime;

#[derive(Debug, Clone)]
pub struct DirectorySyncConfig {
    pub ldap_url: Option<String>,
    pub bind_dn: Option<String>,
    /// Sólo se acepta al guardar (`PUT`) — nunca se devuelve en la
    /// respuesta (mismo criterio que cualquier credencial de servicio).
    pub bind_password: Option<String>,
    pub require_starttls: bool,
    pub base_dn: Option<String>,
    pub user_filter: Option<String>,
    pub attribute_mapping: std::collections::BTreeMap<String, String>,
    pub last_sync_at: Option<OffsetDateTime>,
    /// Reemplaza el `objectClass` hardcodeado del filtro base — default
    /// `inetOrgPerson` (OpenLDAP); Active Directory usa `user`.
    pub user_object_class: String,
    /// `false` por default — instalaciones ya configuradas no empiezan a
    /// crear grupos de golpe sin que un admin lo prenda a propósito.
    pub sync_groups: bool,
    /// Atributo multivaluado en la propia entrada de usuario (default
    /// `memberOf`, estilo Active Directory — funciona igual en OpenLDAP con
    /// el overlay `memberof` activado).
    pub group_membership_attribute: String,
    /// spec/15 §3.2 (#52): `grace` o `deny` si el directorio no responde.
    pub directory_unreachable_policy: String,
    pub grace_seconds: i32,
    /// spec/15 §3.1: cada cuánto se re-verifica una sesión abierta.
    pub session_revalidate_seconds: i32,
    /// spec/15 §2 (#53): el servidor corre el «aplicar» solo cada
    /// `poll_interval_seconds`.
    pub auto_sync_enabled: bool,
    pub poll_interval_seconds: i32,
    /// §2.5: tope de bajas por corrida; `None` = 10 % de las gestionadas
    /// activas, mínimo 5.
    pub max_deactivations_per_run: Option<i32>,
    pub last_auto_sync_error: Option<String>,
    /// spec/15 §6 (#54): fuentes de grupos. Vacía = la de antes
    /// (`group_membership_attribute`, todos los grupos).
    pub group_sources: Vec<FuenteGrupos>,
    /// spec/15 §2.1 (#53): marca del directorio desde la que trae cambios la
    /// próxima corrida incremental (GeneralizedTime UTC).
    pub sync_cursor: Option<String>,
    pub last_full_sync_at: Option<OffsetDateTime>,
    pub full_reconcile_interval_hours: i32,
    /// CA propia del directorio en PEM, además de las del sistema.
    pub ca_pem: Option<String>,
}

impl DirectorySyncConfig {
    /// ¿Le toca a la próxima corrida automática ser completa?
    pub fn toca_completa(&self) -> bool {
        self.sync_cursor.is_none()
            || self
                .last_full_sync_at
                .is_none_or(|t| OffsetDateTime::now_utc() - t >= time::Duration::hours(self.full_reconcile_interval_hours.into()))
    }
}

/// spec/15 §6.1 (#54): una fuente de grupos del directorio.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct FuenteGrupos {
    /// `member_of` (grupos de seguridad, por DN), `attribute` (cualquier
    /// atributo plano: department, company…) u `ou` (la OU del usuario).
    pub kind: String,
    /// Atributo a leer (`member_of`: default `memberOf`; `attribute`: obligatorio).
    #[serde(default)]
    pub attribute: Option<String>,
    /// Prefijo del nombre del grupo en Ellkan (ej. `Depto - `).
    #[serde(default)]
    pub prefix: Option<String>,
    /// §6.3: patrones (sin distinguir mayúsculas, `*` = todo) que tiene que
    /// contener el valor. Para `member_of`, vacío = no traer nada.
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

impl FuenteGrupos {
    /// Nombre estable de la fuente para `group_external_links.source`.
    pub fn clave(&self) -> String {
        match self.kind.as_str() {
            "attribute" => format!("attribute:{}", self.attribute.as_deref().unwrap_or("").to_lowercase()),
            otro => otro.to_string(),
        }
    }

    pub fn admite(&self, valor: &str) -> bool {
        let v = valor.to_lowercase();
        let coincide = |p: &String| p == "*" || v.contains(&p.to_lowercase());
        if self.deny.iter().any(coincide) {
            return false;
        }
        if self.allow.is_empty() {
            return self.kind != "member_of";
        }
        self.allow.iter().any(coincide)
    }
}

impl DirectorySyncConfig {
    /// §2.5: cuántas bajas se aceptan en una corrida sin confirmación.
    pub fn tope_de_bajas(&self, gestionadas_activas: usize) -> usize {
        match self.max_deactivations_per_run {
            Some(n) => n.max(1) as usize,
            None => (gestionadas_activas / 10).max(5),
        }
    }
}

impl Default for DirectorySyncConfig {
    fn default() -> Self {
        Self {
            ldap_url: None,
            bind_dn: None,
            bind_password: None,
            require_starttls: false,
            base_dn: None,
            user_filter: None,
            attribute_mapping: Default::default(),
            last_sync_at: None,
            user_object_class: "inetOrgPerson".to_string(),
            sync_groups: false,
            group_membership_attribute: "memberOf".to_string(),
            directory_unreachable_policy: "grace".to_string(),
            grace_seconds: 900,
            session_revalidate_seconds: 300,
            auto_sync_enabled: false,
            poll_interval_seconds: 60,
            max_deactivations_per_run: None,
            last_auto_sync_error: None,
            group_sources: Vec::new(),
            sync_cursor: None,
            last_full_sync_at: None,
            full_reconcile_interval_hours: 6,
            ca_pem: None,
        }
    }
}

/// Atributos LDAP que ningún mapeo puede exponer — ni siquiera configurado
/// explícitamente por un admin (F-19, hallazgo real Passbolt PBL-09-002).
pub const ATRIBUTOS_PROHIBIDOS: &[&str] = &["userpassword", "unicodepwd", "sambantpassword", "krbprincipalkey"];

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ResultadoSync {
    pub would_create: Vec<String>,
    pub would_reactivate: Vec<String>,
    pub would_deactivate: Vec<String>,
    pub unchanged: usize,
    pub conflicts: Vec<String>,
    /// Vacío si `sync_groups=false` — un ítem por usuario con al menos un
    /// cambio de membresía (alta o baja) en un grupo gestionado.
    pub group_changes: Vec<CambioGrupoUsuario>,
    /// spec/15 §2.5 (#53): la corrida desactivaría más de lo permitido (o
    /// el directorio devolvió 0 usuarios con cuentas gestionadas): `aplicar`
    /// no hace nada salvo que un admin lo confirme.
    pub requires_confirmation: bool,
    /// `true` si `aplicar` se abortó por eso.
    pub aborted: bool,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct CambioGrupoUsuario {
    pub external_id: String,
    pub grupos_nuevos: Vec<String>,
    pub grupos_removidos: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct EntradaLdap {
    pub external_id: String,
    pub email: String,
    pub display_name: String,
    /// Grupos ya resueltos de todas las fuentes — vacío si `sync_groups=false`.
    pub grupos: Vec<GrupoExterno>,
    /// #53: la cuenta está deshabilitada, vencida o bloqueada en el
    /// directorio (motivo de spec/15 §2.3); `None` = vigente.
    pub baja: Option<&'static str>,
}

/// spec/15 §6 (#54): un grupo del directorio para un usuario.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GrupoExterno {
    /// `FuenteGrupos::clave()`.
    pub fuente: String,
    /// Id estable (entryUUID/objectGUID, o el valor normalizado).
    pub external_id: String,
    /// Nombre en Ellkan (prefijo + nombre del directorio, validado).
    pub nombre: String,
}
