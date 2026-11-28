// Autor: Athan Espinoza

//! Linux (pendientes #67, #68, #69): lo que en Windows resuelven APIs propias.
//!
//! - **Bloqueo de pantalla** (F-52): logind avisa `Lock` por D-Bus del
//!   sistema y los salvapantallas de GNOME/KDE `ActiveChanged(true)` por el de
//!   la sesión. Cualquiera de los dos bloquea la bóveda.
//! - **Capacidades del escritorio** (#67): qué hay en este escritorio (bandeja
//!   SNI, atajo global, llavero, terminal, tema, Wayland/X11), para que
//!   Ajustes diga qué funciona y qué no, en vez de fallar en silencio.
//! - **«Conectar»** (F-49): abre el cliente en el emulador de terminal que
//!   elige el usuario entre los instalados (cada uno con su sintaxis; con
//!   Flatpak, los del sistema por `flatpak-spawn --host`). El
//!   secreto va por `SSH_ASKPASS` (ssh), por una variable de entorno del hijo
//!   (psql/mysql) o por stdin (`xfreerdp /from-stdin`); nunca en `argv`.

use std::path::PathBuf;

use futures_util::StreamExt;
use zeroize::Zeroizing;

/// Busca un ejecutable en `$PATH`, ignorando entradas relativas (que se
/// resolverían contra el directorio actual: secuestro de PATH).
pub fn buscar_en_path(nombre: &str) -> Option<PathBuf> {
  let path = std::env::var_os("PATH")?;
  std::env::split_paths(&path)
    .filter(|d| d.is_absolute())
    .map(|d| d.join(nombre))
    .find(|c| c.is_file())
}

/// Vigila el bloqueo de pantalla y llama `al_bloquear` en cada uno.
pub fn vigilar_bloqueo(al_bloquear: impl Fn() + Send + Sync + Clone + 'static) {
  tauri::async_runtime::spawn(async move {
    if let Ok(sistema) = zbus::Connection::system().await {
      let f = al_bloquear.clone();
      tokio::spawn(async move {
        let Ok(regla) = zbus::MatchRule::builder()
          .msg_type(zbus::message::Type::Signal)
          .interface("org.freedesktop.login1.Session")
          .and_then(|b| b.member("Lock"))
          .map(|b| b.build())
        else {
          return;
        };
        let Ok(mut flujo) = zbus::MessageStream::for_match_rule(regla, &sistema, None).await else {
          return;
        };
        while let Some(Ok(_)) = flujo.next().await {
          log::info!("[bloqueo] logind: sesión bloqueada");
          f();
        }
      });
    } else {
      log::warn!("[bloqueo] sin D-Bus del sistema: no se detecta el bloqueo de logind");
    }
    if let Ok(sesion) = zbus::Connection::session().await {
      for interfaz in ["org.freedesktop.ScreenSaver", "org.gnome.ScreenSaver"] {
        let f = al_bloquear.clone();
        let sesion = sesion.clone();
        tokio::spawn(async move {
          let Ok(regla) = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .interface(interfaz)
            .and_then(|b| b.member("ActiveChanged"))
            .map(|b| b.build())
          else {
            return;
          };
          let Ok(mut flujo) = zbus::MessageStream::for_match_rule(regla, &sesion, None).await else {
            return;
          };
          while let Some(Ok(m)) = flujo.next().await {
            if m.body().deserialize::<bool>().unwrap_or(false) {
              log::info!("[bloqueo] {interfaz}: salvapantallas activo");
              f();
            }
          }
        });
      }
    }
  });
}

static HAY_BANDEJA: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// #68: ¿hay un host de StatusNotifier? Mientras no se sepa, se asume que sí.
pub fn hay_bandeja() -> bool {
  HAY_BANDEJA.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn detectar_bandeja() {
  tauri::async_runtime::spawn(async {
    if let Ok(c) = zbus::Connection::session().await {
      let hay = nombre_en_bus(&c, "org.kde.StatusNotifierWatcher").await;
      if !hay {
        log::warn!("[bandeja] este escritorio no tiene bandeja (StatusNotifier): la ventana se minimiza en vez de esconderse");
      }
      HAY_BANDEJA.store(hay, std::sync::atomic::Ordering::Relaxed);
    }
  });
}

/// #67: qué ofrece este escritorio.
#[derive(serde::Serialize)]
pub struct Capacidades {
  /// `wayland`, `x11` u otro.
  pub sesion: String,
  pub escritorio: String,
  /// Hay un host de StatusNotifier (bandeja estilo AppIndicator).
  pub bandeja: bool,
  /// Atajo global: X11 sí; en Wayland, sólo con el portal GlobalShortcuts.
  pub atajo_global: bool,
  /// Secret Service (GNOME Keyring, KWallet) disponible.
  pub llavero: bool,
  /// Emulador de terminal para «Conectar».
  pub terminal: Option<String>,
  pub tema_oscuro: Option<bool>,
}

async fn nombre_en_bus(conn: &zbus::Connection, nombre: &str) -> bool {
  let Ok(proxy) = zbus::fdo::DBusProxy::new(conn).await else {
    return false;
  };
  let Ok(nombre) = zbus::names::BusName::try_from(nombre) else {
    return false;
  };
  proxy.name_has_owner(nombre).await.unwrap_or(false)
}

pub async fn capacidades() -> Capacidades {
  let sesion = std::env::var("XDG_SESSION_TYPE").unwrap_or_else(|_| "desconocida".into());
  let escritorio = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
  let (mut bandeja, mut llavero, mut portal_atajos) = (false, false, false);
  if let Ok(c) = zbus::Connection::session().await {
    bandeja = nombre_en_bus(&c, "org.kde.StatusNotifierWatcher").await;
    llavero = nombre_en_bus(&c, "org.freedesktop.secrets").await;
    portal_atajos = nombre_en_bus(&c, "org.freedesktop.portal.Desktop").await;
  }
  let tema_oscuro = std::process::Command::new("gsettings")
    .args(["get", "org.gnome.desktop.interface", "color-scheme"])
    .output()
    .ok()
    .filter(|o| o.status.success())
    .map(|o| String::from_utf8_lossy(&o.stdout).contains("dark"));
  Capacidades {
    atajo_global: sesion != "wayland" || portal_atajos,
    sesion,
    escritorio,
    bandeja,
    llavero,
    terminal: terminal(None).map(|(p, _)| p.nombre.to_string()),
    tema_oscuro,
  }
}

/// Un emulador de terminal conocido y cómo pedirle «abrí una ventana con este
/// título y corré este programa»: cada uno tiene su propia sintaxis.
pub struct PerfilTerminal {
  pub id: &'static str,
  pub nombre: &'static str,
  ejecutables: &'static [&'static str],
  /// Arma los argumentos: (título, programa y sus argumentos).
  armar: fn(&str, &[String]) -> Vec<String>,
}

fn con(prefijo: &[&str], titulo_flag: Option<&str>, titulo: &str, sep: &[&str], comando: &[String]) -> Vec<String> {
  let mut v: Vec<String> = prefijo.iter().map(|s| s.to_string()).collect();
  if let Some(f) = titulo_flag {
    v.push(f.to_string());
    v.push(titulo.to_string());
  }
  v.extend(sep.iter().map(|s| s.to_string()));
  v.extend(comando.iter().cloned());
  v
}

/// Tilix toma el comando como un solo texto: se cita para `sh`.
fn como_un_texto(comando: &[String]) -> String {
  comando.iter().map(|a| format!("'{}'", a.replace('\'', "'\\''"))).collect::<Vec<_>>().join(" ")
}

/// Todos los que se reconocen. El orden es el de preferencia cuando el
/// usuario no eligió ninguno (primero los que heredan el entorno de quien los
/// lanza; GNOME Terminal y Console reenvían a un servidor que no lo hereda).
pub const TERMINALES: &[PerfilTerminal] = &[
  PerfilTerminal {
    id: "kitty",
    nombre: "kitty",
    ejecutables: &["kitty"],
    armar: |t, c| con(&[], Some("--title"), t, &["--"], c),
  },
  PerfilTerminal {
    id: "alacritty",
    nombre: "Alacritty",
    ejecutables: &["alacritty"],
    armar: |t, c| con(&[], Some("--title"), t, &["-e"], c),
  },
  PerfilTerminal {
    id: "foot",
    nombre: "foot",
    ejecutables: &["foot"],
    armar: |t, c| con(&[], Some("--title"), t, &[], c),
  },
  PerfilTerminal {
    id: "wezterm",
    nombre: "WezTerm",
    ejecutables: &["wezterm"],
    armar: |_, c| con(&["start"], None, "", &["--"], c),
  },
  PerfilTerminal {
    id: "konsole",
    nombre: "Konsole (KDE)",
    ejecutables: &["konsole"],
    armar: |_, c| con(&["--new-tab"], None, "", &["-e"], c),
  },
  PerfilTerminal {
    id: "xfce4-terminal",
    nombre: "Terminal de XFCE",
    ejecutables: &["xfce4-terminal"],
    armar: |t, c| con(&[], Some("--title"), t, &["-x"], c),
  },
  PerfilTerminal {
    id: "terminator",
    nombre: "Terminator",
    ejecutables: &["terminator"],
    armar: |t, c| con(&[], Some("-T"), t, &["-x"], c),
  },
  PerfilTerminal {
    id: "tilix",
    nombre: "Tilix",
    ejecutables: &["tilix"],
    armar: |t, c| vec!["-t".into(), t.into(), "-e".into(), como_un_texto(c)],
  },
  PerfilTerminal {
    id: "mate-terminal",
    nombre: "Terminal de MATE",
    ejecutables: &["mate-terminal"],
    armar: |t, c| con(&[], Some("--title"), t, &["--"], c),
  },
  PerfilTerminal {
    id: "lxterminal",
    nombre: "LXTerminal",
    ejecutables: &["lxterminal"],
    armar: |t, c| con(&[], Some("-t"), t, &["-e"], c),
  },
  PerfilTerminal {
    id: "ptyxis",
    nombre: "Ptyxis",
    ejecutables: &["ptyxis"],
    armar: |_, c| con(&["--new-window"], None, "", &["--"], c),
  },
  PerfilTerminal {
    id: "gnome-terminal",
    nombre: "Terminal de GNOME",
    ejecutables: &["gnome-terminal"],
    armar: |t, c| con(&[], Some("--title"), t, &["--"], c),
  },
  PerfilTerminal {
    id: "kgx",
    nombre: "Consola de GNOME",
    ejecutables: &["kgx"],
    armar: |t, c| con(&[], Some("--title"), t, &["--"], c),
  },
  PerfilTerminal {
    id: "xterm",
    nombre: "xterm",
    ejecutables: &["xterm"],
    armar: |t, c| con(&[], Some("-T"), t, &["-e"], c),
  },
  PerfilTerminal {
    id: "x-terminal-emulator",
    nombre: "Terminal predeterminada del sistema",
    ejecutables: &["x-terminal-emulator"],
    armar: |_, c| con(&[], None, "", &["-e"], c),
  },
];

/// ¿Corre como Flatpak? Ahí las terminales del sistema están fuera del
/// sandbox: se buscan en `/run/host` y se lanzan con `flatpak-spawn --host`.
pub fn en_flatpak() -> bool {
  std::env::var_os("FLATPAK_ID").is_some()
}

fn ubicar(nombre: &str) -> Option<PathBuf> {
  if en_flatpak() {
    ["/run/host/usr/bin", "/run/host/bin", "/run/host/usr/local/bin"]
      .iter()
      .map(|d| PathBuf::from(d).join(nombre))
      .find(|c| c.is_file())
      .map(|_| PathBuf::from(nombre)) // en el host se llama por nombre
  } else {
    buscar_en_path(nombre)
  }
}

/// Una terminal instalada en este equipo.
#[derive(serde::Serialize)]
pub struct TerminalInstalada {
  pub id: &'static str,
  pub nombre: &'static str,
  pub ruta: String,
}

/// Todas las terminales reconocidas que están instaladas, en orden de preferencia.
pub fn terminales_instaladas() -> Vec<TerminalInstalada> {
  TERMINALES
    .iter()
    .filter_map(|p| {
      p.ejecutables
        .iter()
        .find_map(|e| ubicar(e))
        .map(|r| TerminalInstalada { id: p.id, nombre: p.nombre, ruta: r.display().to_string() })
    })
    .collect()
}

/// La elegida por el usuario si está instalada; si no, la primera que haya.
pub fn terminal(preferida: Option<&str>) -> Option<(&'static PerfilTerminal, PathBuf)> {
  let instalada = |p: &'static PerfilTerminal| p.ejecutables.iter().find_map(|e| ubicar(e)).map(|r| (p, r));
  preferida
    .and_then(|id| TERMINALES.iter().find(|p| p.id == id))
    .and_then(instalada)
    .or_else(|| TERMINALES.iter().find_map(instalada))
}

fn ruta_askpass() -> Result<PathBuf, String> {
  let exe = std::env::current_exe().map_err(|e| e.to_string())?;
  let c = exe.parent().ok_or("sin carpeta del ejecutable")?.join("ellkan_askpass");
  if c.is_file() {
    Ok(c)
  } else {
    Err(format!("no se encontró ellkan_askpass junto a {}", exe.display()))
  }
}

/// Nombres en Linux de los clientes que el plan nombra para Windows.
fn equivalentes(programa: &str) -> Vec<&'static str> {
  match programa {
    "mstsc.exe" => vec!["xfreerdp3", "xfreerdp", "wlfreerdp"],
    "vncviewer.exe" | "tvnviewer.exe" => vec!["vncviewer", "gvncviewer", "remmina"],
    "ssh.exe" => vec!["ssh"],
    "ftp.exe" => vec!["ftp", "lftp"],
    "telnet.exe" => vec!["telnet"],
    "psql.exe" => vec!["psql"],
    "mysql.exe" => vec!["mysql"],
    "mariadb.exe" => vec!["mariadb"],
    "mongosh.exe" => vec!["mongosh"],
    _ => vec![],
  }
}

/// «Conectar» en Linux. Mismo plan que en Windows (`planificar`).
pub fn conectar(
  tipo: &str,
  usuario: Option<&str>,
  host: &str,
  puerto: u16,
  secreto: Zeroizing<String>,
  titulo: &str,
  terminal_preferida: Option<&str>,
) -> Result<(), String> {
  use ellkan_backend::desktop::conectar::{Inyeccion, Ventana, planificar};
  let plan = planificar(tipo, usuario, host, puerto)?;
  let nombres: Vec<&str> = plan.programas.iter().flat_map(|p| equivalentes(p)).collect();
  let (programa, nombre) = nombres
    .iter()
    .find_map(|n| ubicar(n).map(|r| (r, *n)))
    .ok_or_else(|| format!("no se encontró {} en el PATH", nombres.first().copied().unwrap_or(tipo)))?;
  let es_rdp = matches!(plan.inyeccion, Inyeccion::CredencialRdp);

  let mut comando = match plan.ventana {
    Ventana::Terminal => {
      let (perfil, ruta) = terminal(terminal_preferida)
        .ok_or("no se encontró ningún emulador de terminal: instalá uno (Konsole, Terminal de GNOME, xterm…)")?;
      let mut comando_hijo = vec![programa.display().to_string()];
      comando_hijo.extend(plan.args.iter().cloned());
      let argv = (perfil.armar)(titulo, &comando_hijo);
      if en_flatpak() {
        let mut c = std::process::Command::new("flatpak-spawn");
        c.arg("--host").arg(&ruta).args(&argv);
        c
      } else {
        let mut c = std::process::Command::new(&ruta);
        c.args(&argv);
        c
      }
    }
    Ventana::Propia => {
      let mut c = std::process::Command::new(&programa);
      if es_rdp && nombre.contains("freerdp") {
        // `mstsc` usa `/v:host:puerto`, igual que FreeRDP; el usuario va con `/u:`.
        c.args(&plan.args);
        if let Some(u) = usuario.filter(|u| !u.is_empty()) {
          c.arg(format!("/u:{u}"));
        }
        c.arg("/from-stdin").stdin(std::process::Stdio::piped());
      } else {
        c.args(&plan.args);
      }
      c
    }
  };
  // En Flatpak el entorno no cruza al host sin pasarlo por la línea de
  // comandos (visible en `ps`): no se inyecta, el cliente pide la contraseña.
  let inyectar = !en_flatpak();
  match plan.inyeccion {
    _ if !inyectar => log::info!("[conectar] Flatpak: el cliente va a pedir la contraseña (está en el portapapeles)"),
    // Sin el helper (paquete que no lo trae), `ssh` pide la contraseña en la
    // terminal: el usuario la pega (el frontend la deja en el portapapeles).
    Inyeccion::Askpass => match ruta_askpass() {
      Ok(askpass) => {
        comando.env("SSH_ASKPASS_REQUIRE", "force");
        comando.env("SSH_ASKPASS", askpass);
        comando.env("ELLKAN_ASKPASS_SECRET", secreto.as_str());
      }
      Err(e) => log::warn!("[conectar] {e}: ssh va a pedir la contraseña"),
    },
    Inyeccion::Entorno(variable) => {
      comando.env(variable, secreto.as_str());
    }
    Inyeccion::CredencialRdp | Inyeccion::Portapapeles => {}
  }
  let mut hijo = comando.spawn().map_err(|e| format!("no se pudo lanzar {}: {e}", programa.display()))?;
  if es_rdp && let Some(mut entrada) = hijo.stdin.take() {
    use std::io::Write;
    let _ = writeln!(entrada, "{}", secreto.as_str());
  }
  Ok(())
}

#[cfg(test)]
mod pruebas {
  use super::*;

  fn armar(id: &str) -> Vec<String> {
    let p = TERMINALES.iter().find(|p| p.id == id).unwrap();
    (p.armar)("srv", &["ssh".into(), "ana@srv".into(), "-p".into(), "22".into()])
  }

  #[test]
  fn cada_terminal_recibe_el_comando_en_su_sintaxis() {
    assert_eq!(armar("kitty"), ["--title", "srv", "--", "ssh", "ana@srv", "-p", "22"]);
    assert_eq!(armar("konsole"), ["--new-tab", "-e", "ssh", "ana@srv", "-p", "22"]);
    assert_eq!(armar("xterm"), ["-T", "srv", "-e", "ssh", "ana@srv", "-p", "22"]);
    assert_eq!(armar("tilix"), ["-t", "srv", "-e", "'ssh' 'ana@srv' '-p' '22'"]);
  }

  #[test]
  fn tilix_cita_comillas_simples() {
    assert_eq!(como_un_texto(&["echo".into(), "it's".into()]), "'echo' 'it'\\''s'");
  }
}
