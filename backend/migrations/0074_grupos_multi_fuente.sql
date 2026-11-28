-- Autor: Athan Espinoza

-- spec/15 §6 (pendiente #54): grupos desde varias fuentes del directorio a la
-- vez, vinculados por un identificador estable, y miembros pendientes.

-- Fuentes de grupos del sync de LDAP: lista de
-- { kind: member_of | attribute | ou, attribute?, prefix?, allow[], deny[] }.
-- Vacía = el comportamiento anterior (`sync_groups` + un solo atributo).
alter table directory_sync_config
    add column group_sources jsonb not null default '[]';

-- Vínculo grupo de Ellkan ↔ objeto del directorio por su id estable
-- (`entryUUID`/`objectGUID` del grupo o de la OU, o el valor normalizado de
-- un atributo). Si en el directorio se renombra, en Ellkan se renombra el
-- mismo grupo: no se crea otro ni se pierden permisos.
create table group_external_links (
    source text not null,
    external_id text not null,
    group_id uuid not null references groups(id) on delete cascade,
    last_seen_at timestamptz not null default now(),
    primary key (source, external_id)
);
create index group_external_links_group_idx on group_external_links(group_id);

-- Quien entra por el sync a un grupo que ya comparte secretos queda
-- `pending_envelopes`: el servidor no puede cifrarle las claves (no las
-- conoce). Las completa el navegador de un manager del grupo
-- (`POST /groups/{id}/members/{user_id}/envelopes`).
alter table group_members
    add column status text not null default 'active' check (status in ('active', 'pending_envelopes'));
