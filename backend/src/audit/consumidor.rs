// Autor: Athan Espinoza

//! Consumidor dedicado de `DomainEvent::Auditoria` (F-13) — corre en su
//! propia tarea `tokio`, con un canal propio sin descarte (ver
//! `eventos::EmisorDeEventos`). El service que emite el evento sigue de inmediato;
//! si esta escritura fallara, nunca tumba la operación real que audita
//! (mismo criterio ya aplicado a la cola de emails).

use crate::eventos::EmisorDeEventos;

use super::repository::AuditLogRepository;

pub fn spawn_consumidor<A>(eventos: &EmisorDeEventos, audit_log: A)
where
    A: AuditLogRepository + Send + Sync + 'static,
{
    let mut receptor = eventos.suscribir_auditoria();
    tokio::spawn(async move {
        while let Some(entrada) = receptor.recv().await {
            if let Err(e) = audit_log.insertar(entrada).await {
                tracing::error!(error = %e, "no se pudo persistir una entrada de audit_log_entries");
            }
        }
    });
}
