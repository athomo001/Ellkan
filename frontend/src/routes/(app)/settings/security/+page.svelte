<!-- Autor: Athan Espinoza -->
<script lang="ts">
	// F-03: registrar una passkey nueva para este dispositivo/cuenta. Sin
	// PRF (ver nota en `#lib/crypto/passkeys.ts`) — reemplaza el paso HTTP
	// de login, la passphrase sigue haciendo falta para operaciones
	// criptográficas. Las ya registradas se listan y revocan más abajo en
	// esta misma página (`GET`/`DELETE /me/passkeys`).
	//
	// F-38: desbloqueo rápido local con TOTP — la passphrase que se tipea
	// acá para activar NUNCA se manda al servidor, sólo se usa localmente
	// para (a) confirmar que es la correcta (vía el mismo `/auth/key-material`
	// + `abrir_clave_privada` que usa el login real) y (b) envolverla con la
	// clave derivada del secreto TOTP local (`totp_envolver_passphrase`).
	import { onMount } from 'svelte';
	import { get } from 'svelte/store';
	import QRCode from 'qrcode';
	import Card from '#lib/components/Card.svelte';
	import Button from '#lib/components/Button.svelte';
	import TextField from '#lib/components/TextField.svelte';
	import { registrarPasskey, listarPasskeys, revocarPasskey, type Passkey } from '#lib/crypto/passkeys';
	import { verificarPassphrase } from '#lib/crypto/identity';
	import { authKeyDe } from '#lib/crypto/desbloqueo';
	import { generarSetup, confirmarYActivar, estaActivo, desactivar, disponible as totpLocalDisponible } from '#lib/crypto/totp-local';
	import {
		estaActivo as llaveroEstaActivo,
		activar as activarLlavero,
		desactivar as desactivarLlavero,
		disponible as helloDisponible
	} from '#lib/crypto/llavero-local';
	import { enModoEscritorio } from '#lib/tauri/conectar';
	import { accountRecoveryApi, type ClaveOrg } from '#lib/api/accountRecovery';
	import { enrolarConClaveVigente } from '#lib/crypto/accountRecovery';
	import { huellaDeClave } from '#lib/crypto/emergencia';
	import { recoveryKitApi } from '#lib/api/recoveryKit';
	import GenerarRecoveryKit from '#lib/components/GenerarRecoveryKit.svelte';
	import { sesionesApi, type SesionAbierta } from '#lib/api/sesiones';
	import { ssoApi } from '#lib/api/sso';
	import { sesion, clavesDesbloqueadas } from '#lib/state/session';
	import { t } from '#lib/i18n';
	import { api, ApiError } from '#lib/api/client';

	let label = $state('');
	let passphrasePasskey = $state('');
	let registrando = $state(false);
	let error = $state<string | undefined>();
	let exito = $state(false);
	let passkeys = $state<Passkey[]>([]);

	async function cargarPasskeys() {
		try {
			passkeys = await listarPasskeys();
		} catch {
			/* la sección de arriba (alta) sigue funcionando igual si esto falla */
		}
	}
	onMount(cargarPasskeys);

	// F-16: estado de enrolamiento en Account Recovery — sin esto no hay
	// forma de saber si "Habilitar" ya se hizo antes en otro dispositivo.
	let recoveryEnrolada = $state(false);
	// QA-09: el escrow propio sellado contra una clave que ya no es la
	// vigente (la organización rotó) — hay que re-sellarlo.
	let recoveryDesactualizada = $state(false);
	let claveOrg = $state<ClaveOrg | undefined>();
	let huellaOrg = $state('');
	let cargandoRecovery = $state(true);
	let habilitandoRecovery = $state(false);
	let errorRecovery = $state<string | undefined>();
	onMount(async () => {
		try {
			const estado = await accountRecoveryApi.miEstado();
			recoveryEnrolada = estado.enrolled;
			recoveryDesactualizada =
				estado.enrolled && estado.current_org_recovery_key_id !== null && estado.org_recovery_key_id !== estado.current_org_recovery_key_id;
			if (estado.current_org_recovery_key_id !== null) {
				claveOrg = await accountRecoveryApi.orgPublicKey();
				huellaOrg = await huellaDeClave(claveOrg.public_key_x25519_b64);
			}
		} catch {
			/* la sección simplemente no ofrece el botón si esto falla */
		} finally {
			cargandoRecovery = false;
		}
	});

	async function habilitarRecovery() {
		errorRecovery = undefined;
		const claves = get(clavesDesbloqueadas);
		if (!claves) {
			errorRecovery = get(t).settingsSecurity.recoveryClavesBloqueadas;
			return;
		}
		habilitandoRecovery = true;
		try {
			await enrolarConClaveVigente(claves, claveOrg);
			recoveryEnrolada = true;
			recoveryDesactualizada = false;
		} catch (err) {
			errorRecovery = err instanceof ApiError ? err.message : get(t).settingsSecurity.recoveryErrorHabilitar;
		} finally {
			habilitandoRecovery = false;
		}
	}

	// Recovery kit: sólo status acá — nunca re-muestra un kit ya generado
	// antes (ver `GenerarRecoveryKit.svelte`), regenerar siempre produce uno
	// nuevo y genuinamente distinto.
	let kitConfigurado = $state(false);
	let kitCreatedAt = $state<string | null>(null);
	let cargandoKit = $state(true);
	let regenerandoKit = $state(false);

	async function cargarEstadoKit() {
		cargandoKit = true;
		try {
			const estado = await recoveryKitApi.estado();
			kitConfigurado = estado.configured;
			kitCreatedAt = estado.created_at;
		} catch {
			/* la card simplemente no ofrece el botón de regenerar si esto falla */
		} finally {
			cargandoKit = false;
		}
	}
	onMount(cargarEstadoKit);

	function alRegenerarKit() {
		regenerandoKit = false;
		cargarEstadoKit();
	}

	async function agregar(e: SubmitEvent) {
		e.preventDefault();
		error = undefined;
		exito = false;
		registrando = true;
		try {
			await registrarPasskey($sesion.email ?? '', passphrasePasskey, label || undefined);
			exito = true;
			label = '';
			passphrasePasskey = '';
			await cargarPasskeys();
		} catch (err) {
			error = err instanceof ApiError ? err.message : get(t).settingsSecurity.errorPasskey;
		} finally {
			registrando = false;
		}
	}

	let revocandoId = $state<string | undefined>();
	async function revocarPasskeyPropia(id: string) {
		revocandoId = id;
		try {
			await revocarPasskey(id);
			await cargarPasskeys();
		} catch {
			/* sin feedback dedicado — la fila simplemente no desaparece, el usuario reintenta */
		} finally {
			revocandoId = undefined;
		}
	}

	const email = $derived($sesion.email ?? '');
	let activo = $state(false);
	$effect(() => {
		activo = email ? estaActivo(email) : false;
	});

	let pasoSetup = $state<'inicial' | 'passphrase' | 'qr'>('inicial');
	let passphraseSetup = $state('');
	let secretoPendiente: Uint8Array | undefined;
	let otpauthUri = $state<string | undefined>();
	let qrDataUrl = $state<string | undefined>();
	let secretoBase32Mostrado = $state<string | undefined>();
	let codigoSetup = $state('');
	let cargandoSetup = $state(false);
	let errorSetup = $state<string | undefined>();

	function empezarSetup() {
		pasoSetup = 'passphrase';
		errorSetup = undefined;
	}

	async function confirmarPassphrase(e: SubmitEvent) {
		e.preventDefault();
		errorSetup = undefined;
		cargandoSetup = true;
		try {
			await verificarPassphrase(email, passphraseSetup);
			const { secreto, otpauthUri: uri } = await generarSetup(email);
			secretoPendiente = secreto;
			otpauthUri = uri;
			qrDataUrl = await QRCode.toDataURL(uri);
			const params = new URLSearchParams(uri.split('?')[1]);
			secretoBase32Mostrado = params.get('secret') ?? undefined;
			pasoSetup = 'qr';
		} catch (err) {
			errorSetup =
				err instanceof ApiError || err instanceof Error ? err.message : get(t).settingsSecurity.errorPassphraseIncorrecta;
		} finally {
			cargandoSetup = false;
		}
	}

	async function confirmarCodigoSetup(e: SubmitEvent) {
		e.preventDefault();
		if (!secretoPendiente) return;
		errorSetup = undefined;
		cargandoSetup = true;
		try {
			await confirmarYActivar(email, secretoPendiente, codigoSetup, passphraseSetup);
			activo = true;
			pasoSetup = 'inicial';
			passphraseSetup = '';
			codigoSetup = '';
			secretoPendiente = undefined;
		} catch (err) {
			errorSetup = err instanceof Error ? err.message : get(t).settingsSecurity.errorCodigoIncorrecto;
		} finally {
			cargandoSetup = false;
		}
	}

	async function revocar() {
		await desactivar(email);
		activo = false;
		pasoSetup = 'inicial';
	}

	// F-50: llavero/biometría del SO — mismo criterio que F-38 arriba
	// (`verificarPassphrase` antes de envolver nada), pero sin QR/código:
	// la clave de envoltura vive en el almacén nativo de credenciales, no
	// en algo que el usuario tipea después. Sólo tiene sentido en modo
	// escritorio (Tauri) — la Card entera se oculta en la web.
	let llaveroActivo = $state(false);
	let hayHello = $state(false);
	onMount(async () => {
		hayHello = await helloDisponible();
	});
	$effect(() => {
		llaveroActivo = email ? llaveroEstaActivo(email) : false;
	});
	let activandoLlaveroPaso = $state<'inicial' | 'passphrase'>('inicial');
	let passphraseLlavero = $state('');
	let activandoLlavero = $state(false);
	let errorLlavero = $state<string | undefined>();

	async function confirmarActivarLlavero(e: SubmitEvent) {
		e.preventDefault();
		errorLlavero = undefined;
		activandoLlavero = true;
		try {
			await verificarPassphrase(email, passphraseLlavero);
			await activarLlavero(email, passphraseLlavero);
			llaveroActivo = true;
			activandoLlaveroPaso = 'inicial';
			passphraseLlavero = '';
		} catch (err) {
			errorLlavero =
				err instanceof ApiError || err instanceof Error ? err.message : get(t).settingsSecurity.errorPassphraseIncorrecta;
		} finally {
			activandoLlavero = false;
		}
	}

	async function revocarLlavero() {
		await desactivarLlavero(email);
		llaveroActivo = false;
		activandoLlaveroPaso = 'inicial';
	}

	// QA-21: sesiones abiertas (como los dispositivos vinculados de WhatsApp):
	// se ve dónde está abierta la cuenta y se cierran las otras. En el
	// escritorio no aplica — la sesión es local.
	let sesiones = $state<SesionAbierta[]>([]);
	let cargandoSesiones = $state(true);
	let errorSesiones = $state<string | undefined>();
	let cerrandoSesionId = $state<string | undefined>();
	let cerrandoOtras = $state(false);

	function errorDeSesiones(err: unknown) {
		errorSesiones = err instanceof ApiError ? err.message : get(t).settingsSecurity.sesionesError;
	}

	async function cargarSesiones() {
		cargandoSesiones = true;
		errorSesiones = undefined;
		try {
			sesiones = await sesionesApi.listar();
		} catch (err) {
			errorDeSesiones(err);
		} finally {
			cargandoSesiones = false;
		}
	}
	onMount(() => {
		if (!enModoEscritorio()) cargarSesiones();
	});

	async function cerrarSesion(id: string) {
		cerrandoSesionId = id;
		try {
			await sesionesApi.cerrar(id);
			await cargarSesiones();
		} catch (err) {
			errorDeSesiones(err);
		} finally {
			cerrandoSesionId = undefined;
		}
	}

	// F-17 / QA-31 (pendiente #133): vincular esta cuenta al proveedor de la
	// organización. Sólo se ofrece si la instancia tiene uno configurado.
	let ssoHabilitado = $state(false);
	let vinculandoSso = $state(false);
	let passphraseSso = $state('');
	let errorSso = $state<string | undefined>();
	onMount(() => {
		if (enModoEscritorio()) return;
		ssoApi
			.habilitado()
			.then((si) => (ssoHabilitado = si))
			.catch(() => {});
	});

	async function vincularSso() {
		vinculandoSso = true;
		errorSso = undefined;
		try {
			// Navegación completa: el proveedor vuelve a `/sso/callback`.
			window.location.assign((await ssoApi.vincular(await authKeyDe(api.post, email, passphraseSso))).authorization_url);
		} catch (err) {
			errorSso = err instanceof ApiError ? err.message : get(t).sso.errorGenerico;
			vinculandoSso = false;
		}
	}

	let ssoDesvinculado = $state(false);
	async function desvincularSso() {
		vinculandoSso = true;
		errorSso = undefined;
		ssoDesvinculado = false;
		try {
			await ssoApi.desvincular(await authKeyDe(api.post, email, passphraseSso));
			ssoDesvinculado = true;
			passphraseSso = '';
		} catch (err) {
			errorSso = err instanceof ApiError ? err.message : get(t).sso.errorGenerico;
		} finally {
			vinculandoSso = false;
		}
	}

	async function cerrarOtrasSesiones() {
		cerrandoOtras = true;
		try {
			await sesionesApi.cerrarOtras();
			await cargarSesiones();
		} catch (err) {
			errorDeSesiones(err);
		} finally {
			cerrandoOtras = false;
		}
	}

	const hayOtrasSesiones = $derived(sesiones.some((s) => !s.actual));
</script>

<svelte:head>
	<title>{$t.settingsSecurity.titulo} — Ellkan</title>
</svelte:head>

<h1>{$t.settingsSecurity.titulo}</h1>

<Card>
	<h2>{$t.settingsSecurity.passkeysTitulo}</h2>
	<p class="hint">{$t.settingsSecurity.passkeysHint}</p>
	<form onsubmit={agregar}>
		<TextField label={$t.settingsSecurity.nombreOpcional} bind:value={label} hint={$t.settingsSecurity.nombreHint} />
		<TextField
			label={$t.settingsSecurity.passphraseActual}
			type="password"
			bind:value={passphrasePasskey}
			autocomplete="current-password"
			hint={$t.settingsSecurity.passphrasePrfHint}
			required
		/>
		{#if error}<p class="error">{error}</p>{/if}
		{#if exito}<p class="ok">{$t.settingsSecurity.passkeyRegistrada}</p>{/if}
		<Button type="submit" variant="primary" loading={registrando}>{$t.settingsSecurity.agregarPasskey}</Button>
	</form>

	{#if passkeys.length > 0}
		<ul class="lista-passkeys">
			{#each passkeys as passkey (passkey.id)}
				<li class="item-passkey">
					<div class="info">
						<strong>{passkey.label || $t.settingsSecurity.sinNombre}</strong>
						{#if passkey.tienePrf}<span class="badge-prf">{$t.settingsSecurity.desbloqueoAutomatico}</span>{/if}
					</div>
					<Button variant="danger" onclick={() => revocarPasskeyPropia(passkey.id)} loading={revocandoId === passkey.id}>
						{$t.settingsSecurity.revocarPasskey}
					</Button>
				</li>
			{/each}
		</ul>
	{/if}
</Card>

<!-- QA-08: F-38 sólo en el escritorio (la clave vive en el llavero del SO). -->
{#if totpLocalDisponible()}
<Card>
	<h2>{$t.settingsSecurity.desbloqueoTitulo}</h2>
	<p class="hint">{$t.settingsSecurity.desbloqueoHint}</p>

	{#if activo}
		<p class="ok">{$t.settingsSecurity.activoEnDispositivo}</p>
		<Button variant="danger" onclick={revocar}>{$t.settingsSecurity.desactivar}</Button>
	{:else if pasoSetup === 'inicial'}
		<Button variant="secondary" onclick={empezarSetup}>{$t.settingsSecurity.activarEnDispositivo}</Button>
	{:else if pasoSetup === 'passphrase'}
		<form onsubmit={confirmarPassphrase}>
			<TextField
				label={$t.settingsSecurity.passphraseActual}
				type="password"
				bind:value={passphraseSetup}
				autocomplete="current-password"
				required
			/>
			{#if errorSetup}<p class="error">{errorSetup}</p>{/if}
			<Button type="submit" variant="primary" loading={cargandoSetup}>{$t.settingsSecurity.continuar}</Button>
		</form>
	{:else if pasoSetup === 'qr'}
		{#if qrDataUrl}
			<img class="qr" src={qrDataUrl} alt={$t.settingsSecurity.qrAlt} width="200" height="200" />
		{/if}
		{#if secretoBase32Mostrado}
			<p class="secreto">
				{$t.settingsSecurity.sinCamaraHint} <code>{secretoBase32Mostrado}</code>
			</p>
		{/if}
		<form onsubmit={confirmarCodigoSetup}>
			<TextField
				label={$t.settingsSecurity.codigoApp}
				bind:value={codigoSetup}
				autocomplete="one-time-code"
				required
			/>
			{#if errorSetup}<p class="error">{errorSetup}</p>{/if}
			<Button type="submit" variant="primary" loading={cargandoSetup}>{$t.settingsSecurity.activar}</Button>
		</form>
	{/if}
</Card>
{/if}

{#if enModoEscritorio()}
<Card>
	<h2>{$t.settingsSecurity.llaveroTitulo}</h2>
	<p class="hint">{$t.settingsSecurity.llaveroHint}</p>

	{#if llaveroActivo}
		<p class="ok">{$t.settingsSecurity.activoEnDispositivo}</p>
		<Button variant="danger" onclick={revocarLlavero}>{$t.settingsSecurity.desactivar}</Button>
	{:else if !hayHello}
		<p class="hint">{$t.settingsSecurity.llaveroNoDisponible}</p>
	{:else if activandoLlaveroPaso === 'inicial'}
		<Button variant="secondary" onclick={() => (activandoLlaveroPaso = 'passphrase')}>
			{$t.settingsSecurity.activarEnDispositivo}
		</Button>
	{:else}
		<form onsubmit={confirmarActivarLlavero}>
			<TextField
				label={$t.settingsSecurity.passphraseActual}
				type="password"
				bind:value={passphraseLlavero}
				autocomplete="current-password"
				required
			/>
			{#if errorLlavero}<p class="error">{errorLlavero}</p>{/if}
			<Button type="submit" variant="primary" loading={activandoLlavero}>{$t.settingsSecurity.activar}</Button>
		</form>
	{/if}
</Card>
{/if}

<Card>
	<h2>{$t.settingsSecurity.recoveryTitulo}</h2>
	<p class="hint">{$t.settingsSecurity.recoveryHint}</p>
	{#if cargandoRecovery}
		<p class="hint">{$t.settingsSecurity.cargando}</p>
	{:else if !claveOrg}
		<p class="hint">{$t.settingsSecurity.recoverySinClaveOrg}</p>
	{:else}
		<!-- QA-09: quién custodia la clave de la organización, antes de habilitar. -->
		<p class="hint">
			{claveOrg.custody === 'client' ? $t.settingsSecurity.recoveryCustodiaAdmins : $t.settingsSecurity.recoveryAdvertencia}
		</p>
		<p class="hint">{$t.settingsSecurity.recoveryHuella.replace('{huella}', huellaOrg)}</p>
	{/if}

	{#if cargandoRecovery || !claveOrg}
		<!-- nada que ofrecer -->
	{:else if recoveryEnrolada && recoveryDesactualizada}
		<p class="hint">{$t.settingsSecurity.recoveryDesactualizada}</p>
		{#if errorRecovery}<p class="error">{errorRecovery}</p>{/if}
		<Button variant="primary" onclick={habilitarRecovery} loading={habilitandoRecovery}>
			{$t.settingsSecurity.recoveryActualizar}
		</Button>
	{:else if recoveryEnrolada}
		<p class="ok">{$t.settingsSecurity.recoveryHabilitada}</p>
	{:else}
		{#if errorRecovery}<p class="error">{errorRecovery}</p>{/if}
		<Button variant="secondary" onclick={habilitarRecovery} loading={habilitandoRecovery}>
			{$t.settingsSecurity.recoveryHabilitar}
		</Button>
	{/if}
</Card>

<Card>
	<h2>{$t.recoveryKit.ajustesTitulo}</h2>
	<p class="hint">{$t.recoveryKit.ajustesHint}</p>

	{#if cargandoKit}
		<p class="hint">{$t.settingsSecurity.cargando}</p>
	{:else if regenerandoKit}
		<GenerarRecoveryKit
			mensaje={kitConfigurado ? $t.recoveryKit.introRotacion : $t.recoveryKit.introOnboarding}
			onGenerado={alRegenerarKit}
		/>
	{:else}
		{#if kitConfigurado}
			<p class="ok">{$t.recoveryKit.ajustesConfigurado.replace('{fecha}', new Date(kitCreatedAt ?? '').toLocaleString())}</p>
		{:else}
			<p class="hint">{$t.recoveryKit.ajustesNoConfigurado}</p>
		{/if}
		<Button variant="secondary" onclick={() => (regenerandoKit = true)}>
			{kitConfigurado ? $t.recoveryKit.ajustesGenerarNuevo : $t.recoveryKit.finalizar}
		</Button>
	{/if}
</Card>

{#if ssoHabilitado}
	<Card>
		<h2>{$t.sso.vincularTitulo}</h2>
		<p class="hint">{$t.sso.vincularHint}</p>
		<TextField label={$t.sso.passphraseActual} type="password" bind:value={passphraseSso} autocomplete="current-password" />
		<Button variant="secondary" onclick={vincularSso} loading={vinculandoSso} disabled={!passphraseSso}>{$t.sso.vincular}</Button>
		<Button variant="danger" onclick={desvincularSso} loading={vinculandoSso} disabled={!passphraseSso}>{$t.sso.desvincular}</Button>
		{#if ssoDesvinculado}<p class="ok">{$t.sso.desvinculado}</p>{/if}
		{#if errorSso}<p class="error" role="alert">{errorSso}</p>{/if}
	</Card>
{/if}

{#if !enModoEscritorio()}
	<Card>
		<h2>{$t.settingsSecurity.sesionesTitulo}</h2>
		<p class="hint">{$t.settingsSecurity.sesionesHint}</p>

		{#if cargandoSesiones}
			<p class="hint">{$t.settingsSecurity.cargando}</p>
		{:else if errorSesiones}
			<p class="error">{errorSesiones}</p>
		{:else}
			<ul class="lista-passkeys">
				{#each sesiones as s (s.id)}
					<li class="item-passkey">
						<div class="info">
							<strong>{s.dispositivo ?? $t.settingsSecurity.sesionDesconocida}</strong>
							<span class="secundario-dispositivo">
								{s.actual
									? $t.settingsSecurity.sesionActual
									: $t.settingsSecurity.sesionUltimoUso.replace('{fecha}', new Date(s.ultimo_uso ?? s.creada).toLocaleString())}
							</span>
						</div>
						{#if !s.actual}
							<Button variant="danger" onclick={() => cerrarSesion(s.id)} loading={cerrandoSesionId === s.id}>
								{$t.settingsSecurity.sesionCerrar}
							</Button>
						{/if}
					</li>
				{/each}
			</ul>
			{#if hayOtrasSesiones}
				<Button variant="secondary" onclick={cerrarOtrasSesiones} loading={cerrandoOtras}>
					{$t.settingsSecurity.sesionesCerrarOtras}
				</Button>
			{/if}
		{/if}
	</Card>
{/if}

<style>
	h1 {
		margin: 0 0 var(--space-6) 0;
		font-size: var(--text-2xl);
		color: var(--text-primary);
	}
	h2 {
		margin: 0 0 var(--space-2) 0;
		font-size: var(--text-lg);
		color: var(--text-primary);
	}
	form {
		display: flex;
		flex-direction: column;
		max-width: 24rem;
	}
	.hint {
		color: var(--text-secondary);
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
		margin: 0 0 var(--space-4) 0;
	}
	:global(.card) + :global(.card) {
		margin-top: var(--space-4);
	}
	.lista-passkeys {
		list-style: none;
		margin: var(--space-4) 0 0 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
	}
	.item-passkey {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		border: 1px solid var(--border-color);
		border-radius: var(--radius-sm);
		padding: var(--space-2) var(--space-3);
	}
	.info {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.badge-prf {
		font-size: var(--text-xs);
		color: var(--success);
		border: 1px solid var(--success);
		border-radius: var(--radius-sm);
		padding: 0 var(--space-2);
	}
	.secundario-dispositivo {
		font-size: var(--text-xs);
		color: var(--text-muted);
	}
	.qr {
		display: block;
		margin: var(--space-4) auto;
		border-radius: var(--radius-sm);
		background: #fff;
		padding: var(--space-2);
	}
	.secreto {
		color: var(--text-secondary);
		font-size: var(--text-sm);
		text-align: center;
		margin: 0 0 var(--space-4) 0;
	}
	.secreto code {
		font-family: var(--font-mono);
		color: var(--text-primary);
		word-break: break-all;
	}
</style>
