// Autor: Athan Espinoza

//! Sistema de eventos de dominio: enum cerrado, `tokio::sync::broadcast`,
//! consumidores desacoplados del service que emite. Mínimo necesario para
//! `POST /auth/verify-device` (F-02); se extiende sin tocar lo ya escrito
//! cuando haga falta un consumidor nuevo (auditoría, rotación de metadata key).

use std::sync::{Arc, OnceLock};

use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

use crate::audit::models::EventoAuditoria;

/// El campo `codigo` viaja en claro (es lo que efectivamente se manda por
/// email) sólo mientras el evento vive en memoria — el único consumidor hoy
/// lo usa para escribir `outbound_emails.body` y lo suelta ahí mismo, nunca
/// se loguea.
#[derive(Clone)]
pub enum DomainEvent {
    DispositivoNoReconocido {
        user_id: Uuid,
        email: String,
        codigo: String,
    },
    /// F-24: auto-registro (no bootstrap) recién creado, código de
    /// verificación de email — mismo criterio de `codigo` en claro sólo
    /// mientras vive en memoria que `DispositivoNoReconocido`.
    RegistroPendienteVerificacion {
        user_id: Uuid,
        email: String,
        codigo: String,
    },
    /// F-14/2026-08-11: login pendiente de MFA cuando la política tiene
    /// `email` como método activo — a diferencia de `totp` (el código nunca
    /// pasa por el servidor), acá el código lo genera el servidor y no hay
    /// otro momento en el que se pueda mandar.
    MfaCodigoPorCorreo {
        user_id: Uuid,
        email: String,
        codigo: String,
    },
    /// F-33: dispara el consumidor de `metadata::rotacion`, que vigila
    /// `saliente_id` hasta que ningún recurso lo referencie más y recién
    /// entonces la expira — nunca antes.
    MetadataKeyRotationStarted {
        saliente_id: Uuid,
        entrante_id: Uuid,
    },
    /// Recovery kit: link de reset — a diferencia de `codigo` en los otros
    /// variantes, `token` viaja en claro sólo mientras el evento vive en
    /// memoria, igual criterio (se usa para armar la URL del email y se
    /// suelta ahí mismo).
    RecoveryKitResetRequested {
        user_id: Uuid,
        email: String,
        token: String,
    },
    /// Recovery kit: fallback de segundo factor cuando el usuario no tiene
    /// TOTP confirmado — mismo criterio de `codigo` en claro que `MfaCodigoPorCorreo`.
    RecoveryKitResetEmailCode {
        user_id: Uuid,
        email: String,
        codigo: String,
    },
    /// Recovery kit: aviso al dueño de la cuenta de que se acaba de
    /// recuperar — si no fue él, tiene que enterarse.
    RecoveryKitResetCompleted {
        user_id: Uuid,
        email: String,
    },
    /// F-16, 2026-08-11: notificación de una solicitud pendiente acotada a
    /// los admins del/los grupo(s) del solicitante (fallback a admins de
    /// organización si no tiene grupo) — antes esta acción no mandaba
    /// ningún email a nadie.
    AccountRecoveryAdminNotify {
        request_id: Uuid,
        target_email: String,
        recipient_emails: Vec<String>,
    },
    /// F-16 (QA-10): código que confirma que quien pide recuperar la cuenta
    /// controla su email — sin él la solicitud nunca llega a los admins.
    /// Mismo criterio de `codigo` en claro sólo en memoria que los demás.
    AccountRecoveryCodigoConfirmacion {
        email: String,
        codigo: String,
    },
    /// QA-22: un contacto pidió acceso de emergencia — aviso al titular al
    /// crearse la solicitud y, con `recordatorio`, a mitad del plazo si
    /// todavía no respondió. Sin esto el job lo concedía en silencio.
    EmergencyAccessRequested {
        granter_email: String,
        grantee_nombre: String,
        grantee_email: String,
        concede_el: time::OffsetDateTime,
        recordatorio: bool,
    },
    /// F-13: dispara el consumidor de `audit::consumidor`, que persiste la
    /// entrada de forma asíncrona — nunca dentro de la transacción de la
    /// acción que audita.
    Auditoria(EventoAuditoria),
}

/// Bus de eventos. La auditoría tiene además un canal propio sin límite: el
/// `broadcast` descarta los eventos más viejos cuando un consumidor se atrasa
/// (ráfagas, purgas grandes) y un registro de auditoría no se puede perder.
#[derive(Clone)]
pub struct EmisorDeEventos {
    bus: broadcast::Sender<DomainEvent>,
    auditoria: Arc<OnceLock<mpsc::UnboundedSender<EventoAuditoria>>>,
}

impl EmisorDeEventos {
    pub fn send(&self, evento: DomainEvent) -> Result<usize, broadcast::error::SendError<DomainEvent>> {
        if let DomainEvent::Auditoria(entrada) = &evento
            && let Some(canal) = self.auditoria.get()
        {
            let _ = canal.send(entrada.clone());
        }
        self.bus.send(evento)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DomainEvent> {
        self.bus.subscribe()
    }

    /// Canal sin descarte de la auditoría; lo toma un único consumidor. Antes
    /// de llamarlo no se encola nada (así no crece si nadie lo consume).
    pub fn suscribir_auditoria(&self) -> mpsc::UnboundedReceiver<EventoAuditoria> {
        let (tx, rx) = mpsc::unbounded_channel();
        assert!(self.auditoria.set(tx).is_ok(), "la auditoría ya tiene consumidor");
        rx
    }
}

pub fn nuevo_canal() -> EmisorDeEventos {
    let (bus, _rx) = broadcast::channel(256);
    EmisorDeEventos { bus, auditoria: Arc::default() }
}

/// Hallazgo de seguridad (auditoría 2026-08-12, H-03): `broadcast::Receiver::recv()`
/// devuelve `Err(RecvError::Lagged(n))` —no sólo `Closed`— cuando el
/// consumidor se atrasa más que la capacidad del canal. Los tres
/// consumidores (`audit::consumidor`, `notificaciones`, `metadata::rotacion`)
/// usaban `while let Ok(evento) = receptor.recv().await`, que trataba
/// `Lagged` igual que `Closed` y terminaba la tarea para siempre ante
/// cualquier ráfaga de más de 256 eventos — sin log, sin reintento. Este
/// helper es el único punto por el que los tres consumidores reciben
/// eventos, así que el fix aplica a los tres a la vez.
pub async fn recibir_tolerando_lag(receptor: &mut tokio::sync::broadcast::Receiver<DomainEvent>, consumidor: &str) -> Option<DomainEvent> {
    use tokio::sync::broadcast::error::RecvError;
    loop {
        match receptor.recv().await {
            Ok(evento) => return Some(evento),
            Err(RecvError::Lagged(eventos_perdidos)) => {
                tracing::error!(
                    consumidor,
                    eventos_perdidos,
                    "consumidor de eventos de dominio se atrasó, se perdieron eventos del bus"
                );
            }
            Err(RecvError::Closed) => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::models::AuditEventType;

    #[test]
    fn la_auditoria_no_se_pierde_aunque_supere_la_capacidad_del_bus() {
        let emisor = nuevo_canal();
        let mut auditoria = emisor.suscribir_auditoria();
        for _ in 0..1000 {
            let _ = emisor.send(DomainEvent::Auditoria(EventoAuditoria::nuevo(AuditEventType::UserPurged, None)));
        }
        let mut recibidas = 0;
        while auditoria.try_recv().is_ok() {
            recibidas += 1;
        }
        assert_eq!(recibidas, 1000);
    }
}
