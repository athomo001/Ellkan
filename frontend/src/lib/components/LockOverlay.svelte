<!-- Autor: Athan Espinoza -->
<script lang="ts">
	import { atraparFoco } from '#lib/a11y/foco';
	// F-39: overlay de auto-bloqueo — cubre el contenido sin desmontarlo y
	// sin tocar la sesión HTTP (`sesion` store nunca se limpia acá, sólo
	// `clavesDesbloqueadas` ya se limpió antes de mostrar esto). Reanuda con
	// passphrase o con el código local de F-38 si está activo en este
	// dispositivo.
	import { get } from 'svelte/store';
	import TextField from './TextField.svelte';
	import Button from './Button.svelte';
	import { desbloquearConPassphrase } from '#lib/crypto/identity';
	import { desbloquear as desbloquearLocal, estaActivo } from '#lib/crypto/totp-local';
	import { clavesDesbloqueadas } from '#lib/state/session';
	import { bloqueoSinConexion } from '#lib/sync/sinConexion';
	import { obtenerTokenSeguridad, COLOR_HEX } from '#lib/state/securityToken';
	import { t } from '#lib/i18n';
	import { ApiError } from '#lib/api/client';

	let { email, onDesbloqueado }: { email: string; onDesbloqueado: () => void } = $props();
	const tokenSeguridad = $derived(email ? obtenerTokenSeguridad(email) : null);

	let conCodigoLocal = $state(false);
	let passphrase = $state('');
	let codigo = $state('');
	let cargando = $state(false);
	let error = $state<string | undefined>();

	const codigoLocalDisponible = $derived(email ? estaActivo(email) : false);

	async function conPassphrase(e: SubmitEvent) {
		e.preventDefault();
		error = undefined;
		cargando = true;
		try {
			clavesDesbloqueadas.set(await desbloquearConPassphrase(email, passphrase));
			passphrase = '';
			onDesbloqueado();
		} catch (err) {
			// Hallazgo real de uso: esto mostraba "contraseña incorrecta" para
			// CUALQUIER falla — incluido un `429` de rate limit tras varios F5
			// seguidos, que no tiene nada que ver con la contraseña. `ApiError`
			// (falló la llamada a `/auth/key-material`) muestra el mensaje real
			// del servidor; sólo la falla de `wasm.abrir_clave_privada` (la
			// passphrase en sí no abre el blob) sigue siendo el genérico.
			error = err instanceof ApiError ? err.message : get(t).lockOverlay.errorPassphrase;
		} finally {
			cargando = false;
		}
	}

	async function conCodigo(e: SubmitEvent) {
		e.preventDefault();
		error = undefined;
		cargando = true;
		try {
			const passphraseRecuperada = await desbloquearLocal(email, codigo);
			clavesDesbloqueadas.set(await desbloquearConPassphrase(email, passphraseRecuperada));
			codigo = '';
			onDesbloqueado();
		} catch (err) {
			error = err instanceof ApiError || err instanceof Error ? err.message : get(t).lockOverlay.errorCodigo;
		} finally {
			cargando = false;
		}
	}
</script>

<div class="overlay" role="alertdialog" aria-modal="true" aria-labelledby="bloqueo-titulo">
	<div class="panel" use:atraparFoco>
		<h2 id="bloqueo-titulo">{$t.lockOverlay.titulo}</h2>
		<p class="hint">{email} {$t.lockOverlay.hint}</p>
		{#if $bloqueoSinConexion}
			<p class="error" role="alert">{$t.lockOverlay.sinConexion.replace('{horas}', String($bloqueoSinConexion.horas))}</p>
		{/if}

		{#if conCodigoLocal}
			<form onsubmit={conCodigo}>
				<TextField label={$t.lockOverlay.codigoLocal} bind:value={codigo} autocomplete="one-time-code" required />
				{#if error}<p class="error">{error}</p>{/if}
				<Button type="submit" variant="primary" loading={cargando}>{$t.lockOverlay.desbloquear}</Button>
			</form>
			<p class="hint">
				<button type="button" class="link" onclick={() => (conCodigoLocal = false)}
					>{$t.lockOverlay.usarPassphrase}</button
				>
			</p>
		{:else}
			{#if tokenSeguridad}
				<p class="token-seguridad">
					<span class="punto-token" style:background={COLOR_HEX[tokenSeguridad.color]}></span>
					{$t.lockOverlay.tokenSeguridadHint} <strong>{tokenSeguridad.palabra}</strong>
				</p>
			{/if}
			<form onsubmit={conPassphrase}>
				<TextField
					label={$t.lockOverlay.passphrase}
					type="password"
					bind:value={passphrase}
					autocomplete="current-password"
					required
				/>
				{#if error}<p class="error">{error}</p>{/if}
				<Button type="submit" variant="primary" loading={cargando}>{$t.lockOverlay.desbloquear}</Button>
			</form>
			{#if codigoLocalDisponible}
				<p class="hint">
					<button type="button" class="link" onclick={() => (conCodigoLocal = true)}
						>{$t.lockOverlay.usarCodigoLocal}</button
					>
				</p>
			{/if}
		{/if}
	</div>
</div>

<style>
	.overlay {
		position: fixed;
		inset: 0;
		z-index: 100;
		display: flex;
		align-items: center;
		justify-content: center;
		background: color-mix(in srgb, var(--bg-base) 92%, transparent);
		backdrop-filter: blur(4px);
	}
	.panel {
		width: 100%;
		max-width: 22rem;
		background: var(--bg-raised);
		border: 1px solid var(--border-color);
		border-radius: var(--radius-md);
		padding: var(--space-6);
	}
	h2 {
		margin: 0 0 var(--space-2) 0;
		font-size: var(--text-lg);
		color: var(--text-primary);
	}
	form {
		display: flex;
		flex-direction: column;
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
	.token-seguridad {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		font-size: var(--text-sm);
		color: var(--text-secondary);
		margin: 0 0 var(--space-2) 0;
	}
	.punto-token {
		display: inline-block;
		width: 0.9rem;
		height: 0.9rem;
		border-radius: 50%;
		border: 1px solid var(--border-color);
		flex: 0 0 auto;
	}
	.link {
		background: none;
		border: none;
		padding: 0;
		font: inherit;
		color: var(--accent-text);
		cursor: pointer;
	}
</style>
