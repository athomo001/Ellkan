<!-- Autor: Athan Espinoza -->
<script lang="ts">
	// spec/15 §7 (pendiente #56): TTL sin conexión de las apps de escritorio
	// vinculadas. Lo aplica cada app (`#lib/sync/sinConexion.ts`).
	import { onMount } from 'svelte';
	import Card from '#lib/components/Card.svelte';
	import Button from '#lib/components/Button.svelte';
	import TextField from '#lib/components/TextField.svelte';
	import { api, ApiError } from '#lib/api/client';
	import { t } from '#lib/i18n';

	let cargando = $state(true);
	let guardando = $state(false);
	let error = $state<string | undefined>();
	let guardado = $state(false);
	let horas = $state('');

	onMount(async () => {
		try {
			const p = await api.get<{ offline_max_hours: number | null }>('/admin/offline-policy');
			horas = p.offline_max_hours ? String(p.offline_max_hours) : '';
		} catch (err) {
			error = err instanceof ApiError ? err.message : $t.admin.comun.error;
		} finally {
			cargando = false;
		}
	});

	async function guardar(e: SubmitEvent) {
		e.preventDefault();
		error = undefined;
		guardado = false;
		guardando = true;
		try {
			const valor = horas.trim() === '' ? null : Number(horas);
			await api.put('/admin/offline-policy', { offline_max_hours: valor });
			guardado = true;
		} catch (err) {
			error = err instanceof ApiError ? err.message : $t.admin.comun.error;
		} finally {
			guardando = false;
		}
	}
</script>

<h1>{$t.admin.politicaSinConexion.titulo}</h1>
<Card>
	{#if cargando}
		<p>{$t.admin.comun.cargando}</p>
	{:else}
		<p class="hint">{$t.admin.politicaSinConexion.hint}</p>
		<form onsubmit={guardar}>
			<TextField label={$t.admin.politicaSinConexion.horas} type="number" bind:value={horas} placeholder={$t.admin.politicaSinConexion.sinLimite} />
			{#if error}<p class="error">{error}</p>{/if}
			{#if guardado}<p class="ok">{$t.admin.comun.guardado}</p>{/if}
			<Button type="submit" variant="primary" loading={guardando}>{$t.admin.comun.guardar}</Button>
		</form>
	{/if}
</Card>

<style>
	h1 {
		margin: 0 0 var(--space-6) 0;
		font-size: var(--text-2xl);
		color: var(--text-primary);
	}
	form {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
		max-width: 24rem;
	}
	.hint {
		color: var(--text-secondary);
		font-size: var(--text-sm);
	}
	.error {
		color: var(--danger);
	}
	.ok {
		color: var(--success, var(--text-primary));
	}
</style>
