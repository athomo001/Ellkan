-- Autor: Athan Espinoza

-- spec/15 §2.1 (pendiente #53): sincronización incremental. Entre
-- reconciliaciones completas (cada `full_reconcile_interval_hours`), la
-- corrida automática trae sólo lo que cambió desde `sync_cursor` (marca de
-- tiempo del directorio, `modifyTimestamp`/`whenChanged`, con margen). La
-- reconciliación completa sigue siendo la única que detecta borrados y salidas
-- del alcance.
alter table directory_sync_config
    add column sync_cursor text,
    add column last_full_sync_at timestamptz,
    add column full_reconcile_interval_hours integer not null default 6 check (full_reconcile_interval_hours between 1 and 168);
