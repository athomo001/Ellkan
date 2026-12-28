-- Autor: Athan Espinoza

-- `GET /sync` necesita saber a quién se le quitó acceso desde el último pull
-- para avisarle que borre su copia local. Las revocaciones ocurren por muchos
-- caminos (compartir, grupos, directorio, SCIM), así que se registran en la
-- base: toda pérdida de acceso termina borrando el `secret_envelope`.
-- Sin FK: la fila debe sobrevivir a la purga física del recurso.
create table resource_revocations (
    user_id uuid not null,
    resource_id uuid not null,
    revoked_at timestamptz not null default now(),
    primary key (user_id, resource_id)
);

-- Accesos ya revocados de los que quedó rastro (una posición en carpeta sin
-- permiso): se informan en el próximo sync y se borra la posición.
insert into resource_revocations (user_id, resource_id)
select fi.user_id, fi.resource_id
from folder_items fi
where fi.resource_id is not null
  and not exists (
    select 1 from permissions p
    where p.subject_type = 'resource' and p.subject_id = fi.resource_id
      and ((p.grantee_type = 'user' and p.grantee_id = fi.user_id)
        or (p.grantee_type = 'group' and p.grantee_id in (select group_id from group_members where user_id = fi.user_id)))
  );

delete from folder_items fi
using resource_revocations v
where fi.user_id = v.user_id and fi.resource_id = v.resource_id;

-- Diferido: se evalúa al confirmar, así una edición (que borra y reinserta
-- todos los sobres) no cuenta como revocación.
create function registrar_revocacion_de_recurso() returns trigger
language plpgsql as $$
begin
    if exists (select 1 from secret_envelopes where resource_id = old.resource_id and user_id = old.user_id) then
        return null;
    end if;
    -- Si el recurso sigue vivo y conserva un permiso, no perdió el acceso.
    if exists (select 1 from resources where id = old.resource_id and deleted_at is null)
       and exists (
           select 1 from permissions p
           where p.subject_type = 'resource' and p.subject_id = old.resource_id
             and ((p.grantee_type = 'user' and p.grantee_id = old.user_id)
               or (p.grantee_type = 'group' and p.grantee_id in (select group_id from group_members where user_id = old.user_id)))
       ) then
        return null;
    end if;

    insert into resource_revocations (user_id, resource_id) values (old.user_id, old.resource_id)
    on conflict (user_id, resource_id) do update set revoked_at = now();
    delete from folder_items where user_id = old.user_id and resource_id = old.resource_id;
    return null;
end
$$;

create constraint trigger secret_envelopes_revocacion
    after delete on secret_envelopes
    deferrable initially deferred
    for each row execute function registrar_revocacion_de_recurso();

-- Las búsquedas y borrados por recurso recorrían la tabla entera (el único
-- índice empieza por `user_id`).
create index folder_items_resource_id_idx on folder_items(resource_id) where resource_id is not null;
