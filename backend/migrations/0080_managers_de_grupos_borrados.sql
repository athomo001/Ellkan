-- Autor: Athan Espinoza

-- Los grupos borrados dejaban a sus managers con los privilegios de manager.
update group_members gm set is_admin = false
  from groups g
 where g.id = gm.group_id and g.deleted_at is not null and gm.is_admin;
