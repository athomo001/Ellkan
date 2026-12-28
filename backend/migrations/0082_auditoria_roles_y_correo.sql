-- Autor: Athan Espinoza

-- La auditoría guarda el correo del actor en cada entrada: al purgar a un
-- usuario `actor_user_id` queda en null y el historial se volvía anónimo.
-- Sólo aplica a las entradas nuevas: las anteriores son de sólo agregar y no
-- se reescriben.
alter table audit_log_entries add column actor_email text;

create function audit_log_entries_guardar_correo() returns trigger
language plpgsql as $$
begin
    if new.actor_user_id is not null then
        select email into new.actor_email from users where id = new.actor_user_id;
    end if;
    return new;
end
$$;

create trigger audit_log_entries_correo
    before insert on audit_log_entries
    for each row execute function audit_log_entries_guardar_correo();

-- Misma regla de sólo agregar, ahora protegiendo también `actor_email`.
create or replace function audit_log_entries_bloquear_mutacion() returns trigger as $$
declare
    retencion_dias integer;
begin
    if tg_op = 'DELETE' then
        select audit_log_retention_days into retencion_dias from organizations where id = 1;
        if old.created_at > now() - (retencion_dias || ' days')::interval then
            raise exception 'audit_log_entries es append-only: DELETE no está permitido antes de audit_log_retention_days (% días)', retencion_dias;
        end if;
        return old;
    end if;

    if tg_op = 'UPDATE'
        and new.actor_user_id is null and old.actor_user_id is not null
        and new.actor_email is not distinct from old.actor_email
        and new.event_type = old.event_type
        and new.subject_type is not distinct from old.subject_type
        and new.subject_id is not distinct from old.subject_id
        and new.metadata = old.metadata
        and new.created_at = old.created_at
    then
        return new;
    end if;

    raise exception 'audit_log_entries es append-only: % no está permitido', tg_op;
end;
$$ language plpgsql;

-- Quitar el permiso `*` de un rol tampoco puede dejar la instancia sin
-- administradores activos (complementa el trigger sobre `users`). Diferido:
-- reemplazar los permisos borra y reinserta en la misma transacción.
create function asegurar_admin_al_quitar_permiso() returns trigger
language plpgsql as $$
begin
    if old.permission <> '*'
       or not exists (select 1 from users u where u.role_id = old.role_id and u.active and u.deleted_at is null) then
        return null;
    end if;

    perform pg_advisory_xact_lock(hashtext('ellkan:un-admin-activo'));

    if not exists (
        select 1 from users u
        join role_permissions rp on rp.role_id = u.role_id
        where rp.permission = '*' and u.active and u.deleted_at is null
    ) then
        raise exception 'debe quedar al menos un administrador activo'
            using errcode = 'EK001';
    end if;
    return null;
end
$$;

create constraint trigger role_permissions_un_admin_activo
    after update or delete on role_permissions
    deferrable initially deferred
    for each row execute function asegurar_admin_al_quitar_permiso();

-- Reintentos de correo con espera creciente: sin esto los 5 intentos se
-- gastaban en segundos y una caída corta del SMTP descartaba el correo.
alter table outbound_emails add column next_attempt_at timestamptz not null default now();

-- Evento de auditoría nuevo: `group.moved`.
alter table audit_log_entries drop constraint audit_log_entries_event_type_check;
alter table audit_log_entries add constraint audit_log_entries_event_type_check check (event_type in (
    'auth.login_succeeded',
    'auth.login_failed',
    'auth.device_unrecognized',
    'auth.device_verified',
    'auth.device_verification_failed',
    'auth.device_auto_verified_no_smtp',
    'auth.logout',
    'auth.mfa_failed',
    'auth.mfa_locked',
    'permission.granted',
    'group.member_added',
    'group.member_removed',
    'group.manager_changed',
    'group.moved',
    'group.share_exempt_changed',
    'resource.created',
    'resource.updated',
    'resource.deleted',
    'resource.ownership_transferred',
    'device.trusted',
    'device.revoked',
    'device.approval_granted',
    'device_approval_policy.updated',
    'passkey.revoked',
    'metadata_key.created',
    'metadata_key.rotation_started',
    'metadata_key.member_added',
    'role.created',
    'role.permissions_updated',
    'mfa.enrolled',
    'mfa_policy.updated',
    'account_recovery_policy.updated',
    'account_recovery.enrolled',
    'account_recovery.requested',
    'account_recovery.approved',
    'account_recovery.rejected',
    'account_recovery.completed',
    'account_recovery.org_key_created',
    'account_recovery.custodian_added',
    'account_recovery.executed',
    'account_recovery.server_key_purged',
    'recovery_kit.generated',
    'recovery_kit.reset_requested',
    'recovery_kit.reset_completed',
    'recovery_kit.reset_mfa_failed',
    'password_policy.updated',
    'retention_policy.updated',
    'retention.purge_ran',
    'emergency_access.designated',
    'emergency_access.requested',
    'emergency_access.approved',
    'emergency_access.rejected',
    'emergency_access.accepted',
    'emergency_access.revoked',
    'emergency_access.granted_by_timeout',
    'emergency_access.vault_viewed',
    'emergency_access.takeover',
    'emergency_access_policy.updated',
    'user.deactivated',
    'user.activated',
    'user.purged',
    'user.passphrase_changed',
    'user.email_verified',
    'user.remote_wipe_signaled',
    'user.keys_enrolled',
    'sso.config_updated',
    'sso.login_succeeded',
    'sso.jit_provisioned',
    'sso.account_linked',
    'sso.link_rejected_unverified_email',
    'sso.backchannel_logout',
    'ssf.event_received',
    'scim.token_created',
    'scim.token_revoked',
    'scim.user_created',
    'scim.user_updated',
    'scim.user_deactivated',
    'scim.group_changed',
    'directory_sync.config_updated',
    'directory_sync.dry_run',
    'directory_sync.applied',
    'directory_sync.aborted_mass_deactivation',
    'offline_policy.updated',
    'external_share.created',
    'external_share.accessed',
    'external_share.revoked',
    'external_share.burned',
    'external_share_policy.updated',
    'export_policy.updated',
    'export.performed',
    'import.performed',
    'users.exported',
    'groups.exported',
    'backup.created',
    'backup.failed',
    'backup.restored',
    'restore.failed',
    'cli.cleanup_ran',
    'cli.user_promoted',
    'cli.recovery_setup_issued',
    'smtp_config.updated',
    'self_registration_policy.updated',
    'sharing_policy.updated',
    'update_check.updated',
    'legal_links.updated'
));
