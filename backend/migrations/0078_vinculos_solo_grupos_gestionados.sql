-- Autor: Athan Espinoza

-- Los grupos armados a mano ya no se adoptan por nombre desde SSO, SCIM ni el
-- directorio. Se cortan los vínculos que hubiera hacia ellos; el proveedor
-- crea su propio grupo en la próxima corrida. Los miembros ya agregados no se
-- tocan: los revisa un administrador.
delete from group_external_links l
 using groups g
 where g.id = l.group_id and not g.managed_by_directory_sync;
