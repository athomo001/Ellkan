<!-- Autor: Athan Espinoza -->
<script lang="ts">
	import { onMount } from 'svelte';
	import Card from '#lib/components/Card.svelte';
	import Button from '#lib/components/Button.svelte';
	import TextField from '#lib/components/TextField.svelte';
	import {
		directorySyncApi,
		type DiagnosticoDirectorio,
		type DirectorySyncConfigUpdate,
		type ResultadoSync,
		type FuenteGrupos
	} from '#lib/api/admin';
	import { t } from '#lib/i18n';
	import { ApiError } from '#lib/api/client';

	let cargando = $state(true);
	let guardando = $state(false);
	let error = $state<string | undefined>();
	let guardado = $state(false);

	let ldapUrl = $state('');
	let bindDn = $state('');
	let bindPassword = $state('');
	let requireStarttls = $state(true);
	let baseDn = $state('');
	let userFilter = $state('');
	let ultimaSync = $state<string | null>(null);

	// Bug real encontrado (2026-08-11): este form no tenía ningún input para
	// `attribute_mapping` y `guardar()` mandaba `{}` fijo — cada guardado
	// pisaba en silencio el mapeo ya configurado (el repository no hace
	// `coalesce()` en esa columna). Ahora sí se lee/escribe de verdad.
	let mapeoExternalId = $state('');
	let mapeoEmail = $state('');
	let mapeoDisplayName = $state('');

	// Punto 6: filtro base configurable (antes fijo a inetOrgPerson, no
	// servía contra Active Directory) + sync de grupos vía un atributo
	// multivaluado en la propia entrada de usuario (memberOf, estilo AD —
	// funciona igual en OpenLDAP con el overlay memberof activado).
	let userObjectClass = $state('inetOrgPerson');
	let syncGroups = $state(false);
	let groupMembershipAttribute = $state('memberOf');
	// spec/15 §3.2 (#52)
	let politicaSinRespuesta = $state<'grace' | 'deny'>('grace');
	let graciaMinutos = $state(15);
	let revalidarMinutos = $state(5);
	// spec/15 §2 (#53)
	let autoSync = $state(false);
	let intervaloMinutos = $state(1);
	let topeBajas = $state(0);
	let errorAutomatico = $state<string | null>(null);
	// spec/15 §6 (#54): fuentes de grupos. `allow`/`deny` se editan como texto separado por comas.
	interface FuenteEditable {
		kind: FuenteGrupos['kind'];
		attribute: string;
		prefix: string;
		allow: string;
		deny: string;
	}
	let fuentes = $state<FuenteEditable[]>([]);
	const lista = (t: string) =>
		t
			.split(',')
			.map((x) => x.trim())
			.filter(Boolean);
	function agregarFuente() {
		fuentes = [...fuentes, { kind: 'member_of', attribute: '', prefix: '', allow: '', deny: '' }];
	}
	function quitarFuente(i: number) {
		fuentes = fuentes.filter((_, j) => j !== i);
	}

	// Valores por defecto de cada tipo de directorio: rellenan el formulario al elegirlo,
	// nunca solos, para no cambiar una configuración ya guardada.
	const PREAJUSTES = {
		ad: { clase: 'user', filtro: 'objectCategory=person', id: 'objectGUID', email: 'mail', nombre: 'displayName' },
		openldap: { clase: 'inetOrgPerson', filtro: '', id: 'entryUUID', email: 'mail', nombre: 'cn' },
		otro: { clase: 'inetOrgPerson', filtro: '', id: 'uid', email: 'mail', nombre: 'cn' }
	};
	type Tipo = keyof typeof PREAJUSTES;
	const tipo = $derived<Tipo>(
		userObjectClass === 'user' ? 'ad' : mapeoExternalId === 'entryUUID' ? 'openldap' : 'otro'
	);
	function elegirTipo(t: Tipo) {
		const p = PREAJUSTES[t];
		userObjectClass = p.clase;
		userFilter = p.filtro;
		mapeoExternalId = p.id;
		mapeoEmail = p.email;
		mapeoDisplayName = p.nombre;
		groupMembershipAttribute = 'memberOf';
	}

	let caPem = $state('');
	async function leerCa(e: Event) {
		const archivo = (e.currentTarget as HTMLInputElement).files?.[0];
		if (archivo) caPem = await archivo.text();
	}

	let login = $state('');
	let probando = $state(false);
	let diagnostico = $state<DiagnosticoDirectorio | undefined>();
	let errorPrueba = $state<string | undefined>();

	function formulario(): DirectorySyncConfigUpdate {
		const attributeMapping: Record<string, string> = {};
		if (mapeoExternalId.trim()) attributeMapping.external_id = mapeoExternalId.trim();
		if (mapeoEmail.trim()) attributeMapping.email = mapeoEmail.trim();
		if (mapeoDisplayName.trim()) attributeMapping.display_name = mapeoDisplayName.trim();
		return {
			ldap_url: ldapUrl.trim() || undefined,
			bind_dn: bindDn || undefined,
			bind_password: bindPassword || undefined,
			require_starttls: requireStarttls,
			base_dn: baseDn || undefined,
			user_filter: userFilter || undefined,
			attribute_mapping: attributeMapping,
			user_object_class: userObjectClass.trim() || 'inetOrgPerson',
			sync_groups: syncGroups,
			group_membership_attribute: groupMembershipAttribute.trim() || 'memberOf',
			ca_pem: caPem
		};
	}

	// Prueba lo que está en pantalla, sin guardarlo.
	async function probar(usuario?: string) {
		errorPrueba = undefined;
		diagnostico = undefined;
		probando = true;
		try {
			diagnostico = await directorySyncApi.probar({ ...formulario(), login: usuario });
		} catch (err) {
			errorPrueba = err instanceof ApiError ? err.message : $t.admin.comun.error;
		} finally {
			probando = false;
		}
	}

	onMount(cargar);

	async function cargar() {
		cargando = true;
		try {
			const c = await directorySyncApi.obtenerConfig();
			ldapUrl = c.ldap_url ?? '';
			bindDn = c.bind_dn ?? '';
			caPem = c.ca_pem ?? '';
			requireStarttls = c.require_starttls;
			baseDn = c.base_dn ?? '';
			userFilter = c.user_filter ?? '';
			ultimaSync = c.last_sync_at;
			mapeoExternalId = c.attribute_mapping.external_id ?? '';
			mapeoEmail = c.attribute_mapping.email ?? '';
			mapeoDisplayName = c.attribute_mapping.display_name ?? '';
			userObjectClass = c.user_object_class || 'inetOrgPerson';
			syncGroups = c.sync_groups;
			groupMembershipAttribute = c.group_membership_attribute || 'memberOf';
			politicaSinRespuesta = c.directory_unreachable_policy ?? 'grace';
			graciaMinutos = Math.round((c.grace_seconds ?? 900) / 60);
			revalidarMinutos = Math.max(1, Math.round((c.session_revalidate_seconds ?? 300) / 60));
			autoSync = c.auto_sync_enabled ?? false;
			intervaloMinutos = Math.max(1, Math.round((c.poll_interval_seconds ?? 60) / 60));
			topeBajas = c.max_deactivations_per_run ?? 0;
			errorAutomatico = c.last_auto_sync_error ?? null;
			fuentes = (c.group_sources ?? []).map((f) => ({
				kind: f.kind,
				attribute: f.attribute ?? '',
				prefix: f.prefix ?? '',
				allow: f.allow.join(', '),
				deny: f.deny.join(', ')
			}));
		} catch (err) {
			error = err instanceof ApiError ? err.message : $t.admin.comun.error;
		} finally {
			cargando = false;
		}
	}

	async function guardar(e: SubmitEvent) {
		e.preventDefault();
		error = undefined;
		guardado = false;
		guardando = true;
		try {
			await directorySyncApi.actualizarConfig({
				...formulario(),
				directory_unreachable_policy: politicaSinRespuesta,
				grace_seconds: Math.max(0, Math.round(graciaMinutos * 60)),
				session_revalidate_seconds: Math.max(60, Math.round(revalidarMinutos * 60)),
				auto_sync_enabled: autoSync,
				poll_interval_seconds: Math.max(60, Math.round(intervaloMinutos * 60)),
				max_deactivations_per_run: Math.max(0, Math.round(topeBajas)),
				group_sources: fuentes.map((f) => ({
					kind: f.kind,
					attribute: f.attribute.trim() || null,
					prefix: f.prefix || null,
					allow: lista(f.allow),
					deny: lista(f.deny)
				}))
			});
			bindPassword = '';
			guardado = true;
			await cargar();
		} catch (err) {
			error = err instanceof ApiError ? err.message : $t.admin.comun.error;
		} finally {
			guardando = false;
		}
	}

	let corriendo = $state(false);
	let resultado = $state<ResultadoSync | undefined>();
	let errorSync = $state<string | undefined>();

	async function correr(fn: () => Promise<ResultadoSync>) {
		errorSync = undefined;
		corriendo = true;
		resultado = undefined;
		try {
			resultado = await fn();
		} catch (err) {
			errorSync = err instanceof ApiError ? err.message : $t.admin.comun.error;
		} finally {
			corriendo = false;
		}
	}
</script>

<h1>{$t.admin.directorySync.titulo}</h1>
<Card>
	{#if cargando}
		<p>{$t.admin.comun.cargando}</p>
	{:else}
		<form onsubmit={guardar}>
			<fieldset class="tipo">
				<legend>{$t.admin.directorySync.tipo}</legend>
				{#each ['ad', 'openldap', 'otro'] as const as op (op)}
					<label class="check">
						<input type="radio" name="tipo" checked={tipo === op} onchange={() => elegirTipo(op)} />
						{$t.admin.directorySync.tipos[op]}
					</label>
				{/each}
			</fieldset>
			{#if ultimaSync}<p class="hint">{$t.admin.directorySync.tipoAviso}</p>{/if}

			<TextField label={$t.admin.directorySync.ldapUrl} bind:value={ldapUrl} placeholder="ldaps://dc01.empresa.local:636" />
			<div class="field">
				<label for="ca">{$t.admin.directorySync.ca}</label>
				<input id="ca" type="file" accept=".pem,.crt,.cer" onchange={leerCa} />
				<span class="hint">{caPem ? $t.admin.directorySync.caCargada : $t.admin.directorySync.caHint}</span>
				{#if caPem}<Button variant="ghost" onclick={() => (caPem = '')}>{$t.admin.directorySync.caQuitar}</Button>{/if}
			</div>
			<TextField label={$t.admin.directorySync.bindDn} bind:value={bindDn} />
			<TextField label={$t.admin.directorySync.bindPassword} type="password" bind:value={bindPassword} />
			<TextField label={$t.admin.directorySync.baseDn} bind:value={baseDn} />

			<details>
				<summary>{$t.admin.directorySync.avanzado}</summary>
				<label class="check">
					<input type="checkbox" bind:checked={requireStarttls} /> {$t.admin.directorySync.requireStarttls}
				</label>
				<TextField label={$t.admin.directorySync.userFilter} bind:value={userFilter} />
				<TextField
					label={$t.admin.directorySync.userObjectClass}
					bind:value={userObjectClass}
					hint={$t.admin.directorySync.userObjectClassHint}
				/>
				<h3>{$t.admin.directorySync.mapeoTitulo}</h3>
				<p class="hint">{$t.admin.directorySync.mapeoHint}</p>
				<TextField label={$t.admin.directorySync.mapeoExternalId} bind:value={mapeoExternalId} placeholder="uid" />
				<TextField label={$t.admin.directorySync.mapeoEmail} bind:value={mapeoEmail} placeholder="mail" />
				<TextField label={$t.admin.directorySync.mapeoDisplayName} bind:value={mapeoDisplayName} placeholder="cn" />
			</details>

			<div class="botones">
				<Button variant="secondary" loading={probando} onclick={() => probar()}>{$t.admin.directorySync.probar}</Button>
			</div>
			<TextField label={$t.admin.directorySync.probarUsuario} bind:value={login} />
			<div class="botones">
				<Button variant="secondary" disabled={!login.trim()} loading={probando} onclick={() => probar(login)}
					>{$t.admin.directorySync.buscar}</Button
				>
			</div>
			<div role="status">
				{#if errorPrueba}<p class="error">{errorPrueba}</p>{/if}
				{#if diagnostico}
					<ul class="pasos">
						{#each diagnostico.steps as paso (paso.name)}
							<li class={paso.ok ? 'ok' : 'error'}>
								{paso.ok ? '✓' : '✗'} {$t.admin.directorySync.pasos[paso.name]}
								{#if paso.name === 'users' && paso.ok}({diagnostico.users}){/if}
								{#if !paso.ok}<br />{$t.admin.directorySync.ayudas[paso.name]} <small>{paso.detail}</small>{/if}
							</li>
						{/each}
					</ul>
					{#if diagnostico.user}
						<p class="hint">
							{diagnostico.user.display_name ?? '—'} · {diagnostico.user.email ?? '—'} · {diagnostico.user.dn}
						</p>
						{#if diagnostico.user.disabled}<p class="error">{$t.admin.directorySync.deshabilitado}</p>{/if}
						{#if !diagnostico.user.email || !diagnostico.user.external_id}
							<p class="error">{$t.admin.directorySync.sinAtributos}</p>
						{/if}
					{/if}
				{/if}
			</div>

			<h3>{$t.admin.directorySync.gruposTitulo}</h3>
			<label class="check">
				<input type="checkbox" bind:checked={syncGroups} /> {$t.admin.directorySync.syncGroups}
			</label>
			{#if syncGroups}
				{#if fuentes.length === 0}
					<TextField
						label={$t.admin.directorySync.groupMembershipAttribute}
						bind:value={groupMembershipAttribute}
						hint={$t.admin.directorySync.groupMembershipAttributeHint}
					/>
				{/if}
				<p class="hint">{$t.admin.directorySync.fuentesHint}</p>
				{#each fuentes as f, i (i)}
					<fieldset class="fuente">
						<legend>{$t.admin.directorySync.fuente} {i + 1}</legend>
						<div class="field">
							<label for={`fuente-tipo-${i}`}>{$t.admin.directorySync.fuenteTipo}</label>
							<select id={`fuente-tipo-${i}`} bind:value={f.kind}>
								<option value="member_of">{$t.admin.directorySync.fuenteMemberOf}</option>
								<option value="attribute">{$t.admin.directorySync.fuenteAtributo}</option>
								<option value="ou">{$t.admin.directorySync.fuenteOu}</option>
							</select>
						</div>
						{#if f.kind !== 'ou'}
							<TextField
								label={$t.admin.directorySync.fuenteAtributoNombre}
								bind:value={f.attribute}
								placeholder={f.kind === 'member_of' ? 'memberOf' : 'department'}
							/>
						{/if}
						<TextField label={$t.admin.directorySync.fuentePrefijo} bind:value={f.prefix} placeholder="Depto - " />
						<TextField
							label={$t.admin.directorySync.fuentePermitir}
							bind:value={f.allow}
							hint={f.kind === 'member_of' ? $t.admin.directorySync.fuentePermitirMemberOf : $t.admin.directorySync.fuentePermitirHint}
						/>
						<TextField label={$t.admin.directorySync.fuenteExcluir} bind:value={f.deny} />
						<Button variant="ghost" onclick={() => quitarFuente(i)}>{$t.admin.directorySync.fuenteQuitar}</Button>
					</fieldset>
				{/each}
				<Button variant="secondary" onclick={agregarFuente}>{$t.admin.directorySync.fuenteAgregar}</Button>
			{/if}

			<h3>{$t.admin.directorySync.autoTitulo}</h3>
			<label class="check">
				<input type="checkbox" bind:checked={autoSync} /> {$t.admin.directorySync.autoSync}
			</label>
			{#if autoSync}
				<div class="field">
					<label for="intervalo">{$t.admin.directorySync.intervaloMinutos}</label>
					<input id="intervalo" type="number" min="1" max="1440" bind:value={intervaloMinutos} />
				</div>
			{/if}
			<div class="field">
				<label for="tope">{$t.admin.directorySync.topeBajas}</label>
				<input id="tope" type="number" min="0" bind:value={topeBajas} />
			</div>
			<p class="hint">{$t.admin.directorySync.topeBajasHint}</p>
			{#if errorAutomatico}<p class="error">{$t.admin.directorySync.ultimoErrorAuto}: {errorAutomatico}</p>{/if}

			<h3>{$t.admin.directorySync.verificacionTitulo}</h3>
			<p class="hint">{$t.admin.directorySync.verificacionHint}</p>
			<div class="field">
				<label for="politica-sin-respuesta">{$t.admin.directorySync.sinRespuesta}</label>
				<select id="politica-sin-respuesta" bind:value={politicaSinRespuesta}>
					<option value="grace">{$t.admin.directorySync.sinRespuestaGrace}</option>
					<option value="deny">{$t.admin.directorySync.sinRespuestaDeny}</option>
				</select>
			</div>
			{#if politicaSinRespuesta === 'grace'}
				<div class="field">
					<label for="gracia">{$t.admin.directorySync.graciaMinutos}</label>
					<input id="gracia" type="number" min="0" max="1440" bind:value={graciaMinutos} />
				</div>
			{/if}
			<div class="field">
				<label for="revalidar">{$t.admin.directorySync.revalidarMinutos}</label>
				<input id="revalidar" type="number" min="1" max="1440" bind:value={revalidarMinutos} />
			</div>

			<p class="hint">
				{$t.admin.directorySync.ultimaSync}: {ultimaSync ?? $t.admin.directorySync.nunca}
			</p>
			{#if error}<p class="error">{error}</p>{/if}
			{#if guardado}<p class="ok">{$t.admin.comun.guardado}</p>{/if}
			<Button type="submit" variant="primary" loading={guardando}>{$t.admin.comun.guardar}</Button>
		</form>
	{/if}
</Card>

<Card>
	<div class="botones">
		<Button variant="secondary" onclick={() => correr(directorySyncApi.dryRun)} loading={corriendo}
			>{$t.admin.directorySync.dryRun}</Button
		>
		<Button variant="primary" onclick={() => correr(directorySyncApi.aplicar)} loading={corriendo}
			>{$t.admin.directorySync.aplicar}</Button
		>
	</div>
	{#if errorSync}<p class="error">{errorSync}</p>{/if}
	{#if resultado}
		{#if resultado.requires_confirmation}
			<p class="error">
				{resultado.aborted ? $t.admin.directorySync.abortadoBajasMasivas : $t.admin.directorySync.requiereConfirmacion}
			</p>
			<Button variant="danger" onclick={() => correr(directorySyncApi.aplicarConfirmando)} loading={corriendo}
				>{$t.admin.directorySync.aplicarIgual}</Button
			>
		{/if}
		<div class="resultado">
			<p><strong>{$t.admin.directorySync.crear}:</strong> {resultado.would_create.join(', ') || '—'}</p>
			<p><strong>{$t.admin.directorySync.reactivar}:</strong> {resultado.would_reactivate.join(', ') || '—'}</p>
			<p><strong>{$t.admin.directorySync.desactivar}:</strong> {resultado.would_deactivate.join(', ') || '—'}</p>
			<p><strong>{$t.admin.directorySync.sinCambios}:</strong> {resultado.unchanged}</p>
			<p><strong>{$t.admin.directorySync.conflictos}:</strong> {resultado.conflicts.join(', ') || '—'}</p>
			{#if resultado.group_changes.length > 0}
				<p><strong>{$t.admin.directorySync.cambiosGrupos}:</strong></p>
				<ul>
					{#each resultado.group_changes as cambio (cambio.external_id)}
						<li>
							{cambio.external_id}:
							{#if cambio.grupos_nuevos.length}
								<span class="grupos-nuevos">+{cambio.grupos_nuevos.join(', +')}</span>
							{/if}
							{#if cambio.grupos_removidos.length}
								<span class="grupos-removidos">−{cambio.grupos_removidos.join(', −')}</span>
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	{/if}
</Card>

<style>
	.fuente {
		border: 1px solid var(--border-color);
		border-radius: var(--radius-md);
		padding: var(--space-3);
		margin: 0 0 var(--space-3) 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	h1 {
		margin: 0 0 var(--space-6) 0;
		font-size: var(--text-2xl);
		color: var(--text-primary);
	}
	form {
		display: flex;
		flex-direction: column;
		max-width: 28rem;
	}
	.tipo {
		border: 0;
		padding: 0;
		margin: 0;
	}
	summary {
		cursor: pointer;
		margin-bottom: var(--space-4);
	}
	.pasos {
		list-style: none;
		padding: 0;
		font-size: var(--text-sm);
	}
	.check {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		margin-bottom: var(--space-4);
	}
	.hint {
		color: var(--text-muted);
		font-size: var(--text-sm);
		margin: 0 0 var(--space-4) 0;
	}
	.error {
		color: var(--danger);
		font-size: var(--text-sm);
	}
	.ok {
		color: var(--success);
		font-size: var(--text-sm);
	}
	.botones {
		display: flex;
		gap: var(--space-2);
		margin-bottom: var(--space-4);
	}
	.resultado p {
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0 0 var(--space-2) 0;
	}
	.resultado ul {
		margin: 0 0 var(--space-2) 0;
		padding-left: var(--space-4);
		font-size: var(--text-sm);
		color: var(--text-secondary);
	}
	.grupos-nuevos {
		color: var(--success);
		margin-right: var(--space-2);
	}
	.grupos-removidos {
		color: var(--danger);
	}
	h3 {
		margin: var(--space-4) 0 var(--space-1) 0;
		font-size: var(--text-sm);
		font-weight: 600;
		color: var(--text-primary);
	}
	:global(.card) + :global(.card) {
		margin-top: var(--space-4);
	}
</style>
