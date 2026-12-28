-- Autor: Athan Espinoza

-- Purgar a quien creó un enlace externo fallaba siempre por esta clave
-- foránea. Sus enlaces se borran con la cuenta.
alter table external_shares drop constraint external_shares_created_by_fkey,
    add constraint external_shares_created_by_fkey foreign key (created_by) references users(id) on delete cascade;
