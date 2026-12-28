<!-- Autor: Athan Espinoza -->
<script lang="ts">
	// AppShell (07-frontend-web.md §3): guard de sesión válida + nav lateral
	// + contenido a ancho completo — layout compartido por todas las rutas
	// autenticadas (`/vault`, `/settings/*`). El guard es client-side puro
	// (el id de sesión vive en `sessionStorage`, F-04 — sobrevive un F5 de
	// la misma pestaña, se pierde al cerrarla; la clave privada en sí sigue
	// sólo en memoria, nunca sobrevive un reload).
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { page } from '$app/state';
	import type { Snippet } from 'svelte';
	import { sesion, preferencias, esAdmin, permisos, externalSharePolicy } from '#lib/state/session';
	import { externalSharePolicyApi } from '#lib/api/externalShares';
	import { cargarPreferencias, alternarTema as alternarTemaLocal, guardarPreferencias } from '#lib/api/preferences';
	import { preferenciasLectura, alternarFuenteLectura, normalizarLectura } from '#lib/state/lectura';
	// Normalizado: lo guardado por la versión anterior no tenía `activa`.
	const lecturaActiva = $derived(normalizarLectura($preferenciasLectura).activa);
	import { cerrarSesion } from '#lib/crypto/identity';
	import { limpiarStoresEn } from '#lib/state/declarative-store';
	import { perfilApi, permisosApi, obtenerAvatarUrl, type Perfil } from '#lib/api/profile';
	import { ApiError } from '#lib/api/client';
	import { enModoEscritorio } from '#lib/tauri/conectar';
	import { clavesDesbloqueadas } from '#lib/state/session';
	import { obtenerVinculacion } from '#lib/sync/vinculacion';
	import { iniciarSyncAutomatico } from '#lib/sync/automatico';
	import { escucharAvisosEnWeb } from '#lib/sync/avisosWeb';
	import { progresoSync } from '#lib/sync/motor';
	import { vigilarEstados } from '#lib/tauri/vigilancia';
	import { vigilarSinConexion } from '#lib/sync/sinConexion';
	import { vigilarMiembrosPendientes } from '#lib/sync/miembrosPendientes';
	import BarraProgreso from '#lib/components/BarraProgreso.svelte';
	import { avatarCambiado } from '#lib/sync/avatar';
	import { cuentaRevocada } from '#lib/sync/revocacion';
	import CuentaRevocada from '#lib/components/CuentaRevocada.svelte';
	import RecuperacionDesactualizada from '#lib/components/RecuperacionDesactualizada.svelte';

	// F-47: bóveda de escritorio vinculada y desbloqueada → trae lo nuevo del
	// servidor sola (al entrar, cada pocos minutos y al volver a la ventana).
	// Se apaga al bloquear (sin claves no hay con qué descifrar lo que llega).
	$effect(() => {
		const email = $sesion.email;
		if (!enModoEscritorio() || !$clavesDesbloqueadas || !email || !obtenerVinculacion(email)) return;
		return iniciarSyncAutomatico();
	});

	// Web: el Vault se recarga solo cuando otro dispositivo del usuario cambia
	// algo (app de escritorio, extensión, otra pestaña), sin F5.
	$effect(() => {
		if (enModoEscritorio() || !$sesion.sessionId || !$clavesDesbloqueadas) return;
		return escucharAvisosEnWeb();
	});
	import Button from '#lib/components/Button.svelte';
	import LockOverlay from '#lib/components/LockOverlay.svelte';
	import FolderTree from '#lib/components/FolderTree.svelte';
	import { carpetasSidebar } from '#lib/state/carpetasSidebar';
	import { t } from '#lib/i18n';
	import CodigoFuente from '#lib/components/CodigoFuente.svelte';

	let { children }: { children: Snippet } = $props();

	// Escritorio: cambios de estado (sesión, bloqueo, servidor) al `Ellkan.log`.
	vigilarEstados();
	// spec/15 §7 (#56): TTL sin conexión de la organización.
	vigilarSinConexion();
	// spec/15 §6.2 (#54): sobres de miembros que entraron por el directorio.
	vigilarMiembrosPendientes();

	let verificando = $state(true);

	$effect(() => {
		if (!$sesion.sessionId) {
			goto('/login');
			return;
		}
		verificando = false;
	});

	// Las preferencias reales del servidor pisan el default local apenas
	// hay sesión — evita que un cambio hecho desde otro cliente (u otra
	// pestaña) quede desactualizado en esta.
	$effect(() => {
		if ($sesion.sessionId) {
			cargarPreferencias().catch(() => {
				/* si falla, el default local ya declarado en session.ts sigue sirviendo */
			});
		}
	});

	// Se resuelve una sola vez por sesión — ver comentario de `esAdmin`/`permisos`
	// en `#lib/state/session.ts`. Antes esto probaba `GET /admin/roles` y miraba
	// si daba 403 (hack); `GET /me/permissions` da el conjunto real y `esAdmin`
	// queda como un derivado (`'*'` presente) en vez de una llamada aparte.
	$effect(() => {
		if ($sesion.sessionId && $esAdmin === null) {
			permisosApi
				.mias()
				.then((lista) => {
					const conjunto = new Set(lista);
					permisos.set(conjunto);
					esAdmin.set(conjunto.has('*'));
				})
				.catch((err) => {
					// Hallazgo real de uso: esto degradaba a "no admin, sin
					// permisos" ante CUALQUIER falla — incluido un `429` de
					// rate limit tras F5 seguidos, que no significa que el
					// usuario haya perdido sus permisos. Sólo un `401` real
					// (la sesión efectivamente ya no vale) es una respuesta
					// con la que vale la pena quedarse; cualquier otra causa
					// deja `esAdmin` en `null` — sigue sin mostrar nav de
					// admin en esta carga puntual, pero la próxima recarga
					// vuelve a intentarlo en vez de quedar mal-cacheado en
					// "false" para siempre.
					if (err instanceof ApiError && err.status === 401) esAdmin.set(false);
				});
		}
	});

	// F-26: mismo criterio que el `$effect` de arriba — se resuelve una sola
	// vez por sesión (ver comentario de `externalSharePolicy` en session.ts).
	$effect(() => {
		if ($sesion.sessionId && $externalSharePolicy === null) {
			externalSharePolicyApi
				.obtener()
				.then((p) => externalSharePolicy.set(p))
				.catch(() => {
					/* sin política legible, el nav/Vault quedan sin mostrar el
					 * link — más seguro que asumir habilitado por default. */
				});
		}
	});

	// Nombre/avatar para el pie del nav — antes sólo mostraba el email.
	// `perfil`/`avatarUrl` viven sólo en memoria de este layout (nunca en
	// un store persistente): un dato de refresco barato, no vale la pena
	// declararlo como store compartido para un solo consumidor.
	let perfil = $state<Perfil | undefined>();
	let avatarUrl = $state<string | null>(null);
	onMount(() => {
		perfilApi.obtener().then((p) => (perfil = p)).catch(() => {});
	});
	// Se vuelve a pedir cuando cambia (subida en Ajustes o traída por el sync).
	$effect(() => {
		void $avatarCambiado;
		obtenerAvatarUrl().then((u) => (avatarUrl = u)).catch(() => {});
	});

	// F-39: auto-bloqueo por inactividad. `bloqueado` sólo tapa el
	// contenido — `limpiarStoresEn('lock')` limpia `clavesDesbloqueadas`
	// (crypto ya desenvuelto), nunca `sesion` (`clearOn` de ese store ya no
	// incluye 'lock', ver comentario en `state/session.ts`), así que la
	// sesión HTTP sigue viva mientras está bloqueado.
	let bloqueado = $state(false);
	let ultimaActividadMs = Date.now();

	function marcarActividad() {
		ultimaActividadMs = Date.now();
	}

	$effect(() => {
		const eventos = ['mousemove', 'keydown', 'click', 'scroll', 'touchstart'] as const;
		for (const evento of eventos) window.addEventListener(evento, marcarActividad, { passive: true });

		const intervalo = setInterval(() => {
			const minutos = $preferencias.autoLockMinutes;
			if (minutos === null || bloqueado) return;
			if (Date.now() - ultimaActividadMs >= minutos * 60_000) {
				bloqueado = true;
				limpiarStoresEn('lock');
			}
		}, 15_000);

		return () => {
			for (const evento of eventos) window.removeEventListener(evento, marcarActividad);
			clearInterval(intervalo);
		};
	});

	function alDesbloquear() {
		bloqueado = false;
		marcarActividad();
	}

	// Cualquier bloqueo (inactividad, bandeja, Win+L, Ctrl+L) deja las claves en
	// `null`: la pantalla de bloqueo sale de ahí, no de quién lo pidió.
	let habiaClaves = false;
	$effect(() => {
		if ($clavesDesbloqueadas) {
			habiaClaves = true;
			if (bloqueado) alDesbloquear();
		} else if (habiaClaves) {
			habiaClaves = false;
			bloqueado = true;
		}
	});

	// Los toggles rápidos (acá y en el nav) sólo aplican local al toque —
	// para que el cambio no se pierda al loguearse en otro dispositivo,
	// una vez logueado también se sincroniza a `/me/preferences` (fire and
	// forget: si falla, el default de la próxima sesión sigue siendo el
	// local, no rompe nada).
	function sincronizarPreferencias() {
		guardarPreferencias($preferencias).catch(() => {
			/* el cambio local ya se aplicó — la sync es best-effort */
		});
	}

	function alternarTema(e: MouseEvent) {
		// `onAplicado`, no código después del llamado — con la View Transition
		// API el cambio de store no es sincrónico, ver comentario en
		// `#lib/api/preferences.ts::alternarTema`.
		alternarTemaLocal($preferencias.theme, e, sincronizarPreferencias);
	}

	function alternarIdioma() {
		preferencias.update((p) => ({ ...p, locale: p.locale === 'es' ? 'en' : 'es' }));
		sincronizarPreferencias();
	}

	async function salir() {
		await cerrarSesion();
		goto('/login');
	}

	// Íconos por sección — sin esto, un nav colapsado no tendría nada que
	// mostrar salvo texto cortado ilegible.
	const ICONOS = {
		vault: 'M16.5 10.5V6.75a4.5 4.5 0 1 0-9 0v3.75m-.75 11.25h10.5a2.25 2.25 0 0 0 2.25-2.25v-6.75a2.25 2.25 0 0 0-2.25-2.25H6.75a2.25 2.25 0 0 0-2.25 2.25v6.75a2.25 2.25 0 0 0 2.25 2.25Z',
		salud:
			'M9 12.75 11.25 15 15 9.75m-3-7.036A11.959 11.959 0 0 1 3.598 6 11.99 11.99 0 0 0 3 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285Z',
		perfil:
			'M17.982 18.725A7.488 7.488 0 0 0 12 15.75a7.488 7.488 0 0 0-5.982 2.975m11.963 0a9 9 0 1 0-11.963 0m11.963 0A8.966 8.966 0 0 1 12 21a8.966 8.966 0 0 1-5.982-2.275M15 9.75a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z',
		compartir:
			'M7.217 10.907a2.25 2.25 0 1 0 0 2.186m0-2.186c.18.324.283.696.283 1.093s-.103.77-.283 1.093m0-2.186 9.566-5.314m-9.566 7.5 9.566 5.314m0 0a2.25 2.25 0 1 0 3.935 2.186 2.25 2.25 0 0 0-3.935-2.186Zm0-12.814a2.25 2.25 0 1 0 3.933-2.185 2.25 2.25 0 0 0-3.933 2.185Z',
		admin:
			'M15 19.128a9.38 9.38 0 0 0 2.625.372 9.337 9.337 0 0 0 4.121-.952 4.125 4.125 0 0 0-7.533-2.493M15 19.128v-.003c0-1.113-.285-2.16-.786-3.07M15 19.128v.106A12.318 12.318 0 0 1 8.624 21c-2.331 0-4.512-.645-6.374-1.766l-.001-.109a6.375 6.375 0 0 1 11.964-3.07M12 6.375a3.375 3.375 0 1 1-6.75 0 3.375 3.375 0 0 1 6.75 0Zm8.25 2.25a2.625 2.625 0 1 1-5.25 0 2.625 2.625 0 0 1 5.25 0Z'
	};

	// "Mi cuenta" agrupa Perfil/Avatar/Claves/Contraseña/Token/Preferencias/
	// Seguridad — antes eran 3 entradas de nav separadas (Mi perfil,
	// Preferencias, Seguridad) para configuración que es, en el fondo, de
	// la misma persona (`(app)/settings/+layout.svelte` tiene la nav
	// secundaria real). Exportar/Importar se sacó del todo de acá — ahora
	// vive dentro de Vault, donde están los recursos que exporta.
	const RUTAS_MI_CUENTA = [
		'/settings/profile',
		'/settings/avatar',
		'/settings/keys',
		'/settings/passphrase',
		'/settings/token',
		'/settings/preferences',
		'/settings/security'
	];
	function esRutaActiva(enlace: { href: string }, pathname: string): boolean {
		if (enlace.href === '/settings/profile') return RUTAS_MI_CUENTA.some((r) => pathname.startsWith(r));
		return pathname.startsWith(enlace.href);
	}

	const enlaces = $derived([
		{ href: '/vault', label: $t.appShell.vault, icono: ICONOS.vault },
		{ href: '/health', label: $t.appShell.salud, icono: ICONOS.salud },
		{ href: '/settings/profile', label: $t.appShell.miCuenta, icono: ICONOS.perfil },
		...($externalSharePolicy?.enabled
			? [{ href: '/settings/external-shares', label: $t.settingsExternalShares.titulo, icono: ICONOS.compartir }]
			: []),
		// F-46: modo escritorio es de 1 solo usuario (el backend ya rechaza
		// un segundo registro y no expone /admin/users) — el panel entero de
		// administración de equipo no tiene sentido ahí, mostrarlo era
		// navegar a secciones que en el mejor caso no hacen nada.
		...($esAdmin && !enModoEscritorio() ? [{ href: '/admin', label: $t.appShell.administracion, icono: ICONOS.admin }] : [])
	]);

	// Colapsable (ahorra espacio horizontal) — persiste en localStorage
	// directo, no en `preferencias`/`/me/preferences`: es puramente de
	// layout de esta pantalla, no una preferencia de cuenta que tenga
	// sentido sincronizar entre dispositivos (un monitor angosto en un
	// dispositivo no implica nada sobre otro).
	let colapsado = $state(typeof localStorage !== 'undefined' && localStorage.getItem('ellkan-nav-colapsado') === '1');
	function toggleColapsado() {
		colapsado = !colapsado;
		localStorage.setItem('ellkan-nav-colapsado', colapsado ? '1' : '0');
	}

	// Atajo de teclado estándar de escritorio (Ctrl+B / Cmd+B) para colapsar/expandir el Panel 1
	$effect(() => {
		function alPresionarTecla(e: KeyboardEvent) {
			if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'b') {
				const tag = (e.target as HTMLElement)?.tagName;
				if (tag === 'INPUT' || tag === 'TEXTAREA') return;
				e.preventDefault();
				toggleColapsado();
			}
		}
		window.addEventListener('keydown', alPresionarTecla);
		return () => window.removeEventListener('keydown', alPresionarTecla);
	});
</script>

{#if !verificando}
	<div class="shell" class:colapsado>
		<nav>
			<div class="marca-fila">
				<div class="marca">
					<img src="/ellkan-icon-mark.png" alt="" width="24" height="24" />
					{#if !colapsado}<span>Ellkan</span>{/if}
				</div>
				<button
					type="button"
					class="toggle-colapso"
					onclick={toggleColapsado}
					title={colapsado ? $t.appShell.expandirNav : $t.appShell.colapsarNav}
					aria-label={colapsado ? $t.appShell.expandirNav : $t.appShell.colapsarNav}
					aria-expanded={!colapsado}
				>
					<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor" width="16" height="16">
						{#if colapsado}
							<path stroke-linecap="round" stroke-linejoin="round" d="M8.25 4.5l7.5 7.5-7.5 7.5" />
						{:else}
							<path stroke-linecap="round" stroke-linejoin="round" d="M15.75 19.5L8.25 12l7.5-7.5" />
						{/if}
					</svg>
				</button>
			</div>
			<ul>
				{#each enlaces as enlace (enlace.href)}
					<li>
						<a href={enlace.href} class:activo={esRutaActiva(enlace, page.url.pathname)} title={colapsado ? enlace.label : ''}>
							<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor" width="18" height="18">
								<path stroke-linecap="round" stroke-linejoin="round" d={enlace.icono} />
							</svg>
							{#if !colapsado}<span>{enlace.label}</span>{/if}
						</a>
					</li>
				{/each}
			</ul>
			{#if $carpetasSidebar && !colapsado}
				<div class="carpetas-sidebar">
					<FolderTree
						nodos={$carpetasSidebar.nodos}
						cargando={$carpetasSidebar.cargando}
						filtroActivo={$carpetasSidebar.filtroActivo}
						onCrear={$carpetasSidebar.onCrear}
						onMover={$carpetasSidebar.onMover}
						onFiltrar={$carpetasSidebar.onFiltrar}
						onCompartir={$carpetasSidebar.onCompartir}
					/>
				</div>
			{/if}
			<div class="pie">
				<div class="controles-topbar">
					<button type="button" class="toggle-tema" onclick={(e) => alternarTema(e)} title={$t.appShell.cambiarTema} aria-label={$t.appShell.cambiarTema}>
						{#if $preferencias.theme === 'light'}
							<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor" width="18" height="18">
								<path stroke-linecap="round" stroke-linejoin="round" d="M12 3v2.25m6.364.386-1.591 1.591M21 12h-2.25m-.386 6.364-1.591-1.591M12 18.75V21m-4.773-4.227-1.591 1.591M3 12h2.25m-.386-6.364 1.591 1.591M12 7.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9Z" />
							</svg>
						{:else}
							<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor" width="18" height="18">
								<path stroke-linecap="round" stroke-linejoin="round" d="M21.752 15.002A9.72 9.72 0 0 1 18 15.75c-5.385 0-9.75-4.365-9.75-9.75 0-1.33.266-2.597.748-3.752A9.753 9.753 0 0 0 3 11.25C3 16.635 7.365 21 12.75 21a9.753 9.753 0 0 0 9.002-5.998Z" />
							</svg>
						{/if}
					</button>
					<button
						type="button"
						class="toggle-idioma"
						onclick={alternarIdioma}
						title={$preferencias.locale === 'es' ? 'Switch to English' : 'Cambiar a Español'}
					>
						{$preferencias.locale}
					</button>
					<button
						type="button"
						class="toggle-idioma toggle-lectura"
						class:activo={lecturaActiva}
						onclick={alternarFuenteLectura}
						aria-pressed={lecturaActiva}
						title={$t.appShell.fuenteLectura}
					>
						Aa
					</button>
				</div>
				<a class="cuenta" href="/settings/profile" title={$sesion.email ?? ''}>
					{#if avatarUrl}
						<img class="avatar" src={avatarUrl} alt="" />
					{:else}
						<span class="avatar avatar-vacio">{(perfil?.display_name ?? $sesion.email ?? '?').charAt(0).toUpperCase()}</span>
					{/if}
					{#if !colapsado}
						<span class="cuenta-texto">
							<span class="nombre">{perfil?.display_name ?? $sesion.email}</span>
							{#if perfil}<span class="correo">{perfil.email}</span>{/if}
						</span>
					{/if}
				</a>
				<Button variant="ghost" onclick={salir} ariaLabel={$t.appShell.cerrarSesion}>{colapsado ? '⏻' : $t.appShell.cerrarSesion}</Button>
				<CodigoFuente compacto={colapsado} />
			</div>
		</nav>
		<main>
			<!-- Sync grande en curso (automático o "Sincronizar ahora"): se ve
			     desde cualquier pantalla, no sólo desde Ajustes. -->
			{#if $progresoSync}
				<div class="aviso-sync">
					<BarraProgreso
						titulo={$progresoSync.fase === 'bajando' ? $t.settingsSync.progresoBajando : $t.settingsSync.progresoSubiendo}
						hechos={$progresoSync.hechos}
						total={$progresoSync.total}
					/>
				</div>
			{/if}
			<!-- QA-09: la organización rotó su clave de recuperación. -->
			<RecuperacionDesactualizada />
			{@render children()}
		</main>
	</div>
	<!-- El Vault ya muestra la suya cuando no hay claves: una sola a la vez. -->
	{#if bloqueado && $sesion.sessionId && page.url.pathname !== '/vault'}
		<LockOverlay email={$sesion.email ?? ''} onDesbloqueado={alDesbloquear} />
	{/if}
{/if}
{#if $cuentaRevocada}
	<CuentaRevocada servidor={$cuentaRevocada.servidor} motivo={$cuentaRevocada.motivo} />
{/if}

<style>
	.shell {
		display: grid;
		grid-template-columns: var(--nav-width) 1fr;
		min-height: calc(100vh - var(--titlebar-h));
		background: var(--bg-base);
		transition: grid-template-columns 0.15s;
	}
	.shell.colapsado {
		grid-template-columns: 4rem 1fr;
	}
	nav {
		display: flex;
		flex-direction: column;
		border-right: 1px solid var(--border-color);
		background: var(--bg-raised);
		padding: var(--space-6) var(--space-4);
		overflow-x: hidden;
		overflow-y: auto;
		/* Hallazgo real de uso, 2026-08-12: sin `position: sticky` + altura
		   fija, este nav es una celda de grid que se estira para igualar la
		   altura de `main` (`.shell` no fija `height`, sólo `min-height`) —
		   en una página larga (ej. la nav secundaria de /admin, bastante más
		   alta que los 4 links de este nav) el pie con el botón de "cerrar
		   sesión" terminaba muy por debajo del viewport, a mitad de la lista
		   de la nav secundaria vecina en vez de pegado abajo del todo. */
		position: sticky;
		/* Debajo de la barra de título propia (0 en la web). */
		top: var(--titlebar-h);
		height: calc(100vh - var(--titlebar-h));
	}
	.marca-fila {
		display: flex;
		align-items: center;
		justify-content: space-between;
		margin-bottom: var(--space-8);
	}
	.colapsado .marca-fila {
		justify-content: center;
		flex-direction: column;
		gap: var(--space-3);
	}
	.marca {
		display: flex;
		align-items: center;
		gap: var(--space-2);
	}
	.toggle-colapso {
		display: flex;
		align-items: center;
		justify-content: center;
		background: none;
		border: 1px solid var(--border-color);
		border-radius: var(--radius-sm);
		padding: var(--space-1);
		color: var(--text-secondary);
		cursor: pointer;
		flex-shrink: 0;
	}
	.toggle-colapso:hover {
		color: var(--text-primary);
		border-color: var(--accent-primary);
	}
	.controles-topbar {
		display: flex;
		align-items: center;
		justify-content: center;
		gap: var(--space-2);
	}
	.colapsado .controles-topbar {
		flex-direction: column;
	}
	.toggle-tema {
		display: flex;
		align-items: center;
		justify-content: center;
		background: none;
		border: 1px solid var(--border-color);
		border-radius: var(--radius-sm);
		padding: var(--space-1);
		color: var(--text-secondary);
		cursor: pointer;
	}
	.toggle-tema:hover {
		color: var(--text-primary);
		border-color: var(--accent-primary);
	}
	.toggle-idioma {
		background: none;
		border: 1px solid var(--border-color);
		border-radius: var(--radius-sm);
		padding: var(--space-1) var(--space-2);
		font-size: var(--text-xs);
		font-weight: 700;
		text-transform: uppercase;
		letter-spacing: 0.04em;
		color: var(--text-secondary);
		cursor: pointer;
	}
	.toggle-idioma:hover {
		color: var(--text-primary);
		border-color: var(--accent-primary);
	}
	.toggle-lectura {
		text-transform: none;
	}
	.toggle-lectura.activo {
		color: var(--text-primary);
		border-color: var(--accent-primary);
		background: var(--bg-overlay);
	}
	.marca img {
		display: block;
		border-radius: var(--radius-sm);
	}
	.marca span {
		font-size: var(--text-xl);
		font-weight: 700;
		background: var(--gradient-brand);
		-webkit-background-clip: text;
		background-clip: text;
		color: transparent;
	}
	ul {
		list-style: none;
		margin: 0;
		padding: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-1);
	}
	/* Antes `ul` tenía `flex: 1` para empujar `.pie` al fondo del nav
	   (sticky, 100vh) — con el árbol de carpetas de por medio, forzar a `ul`
	   a crecer empujaría tanto las carpetas como el pie fuera del viewport.
	   `margin-top: auto` en `.pie` logra lo mismo (pegarlo abajo) sin
	   importar si `.carpetas-sidebar` está presente o no. */
	.carpetas-sidebar {
		flex: 1;
		min-height: 0;
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		overflow-y: auto;
		margin-top: var(--space-4);
		padding-top: var(--space-4);
		border-top: 1px solid var(--border-color);
	}
	a {
		display: flex;
		align-items: center;
		gap: var(--space-3);
		padding: var(--space-2) var(--space-3);
		border-radius: var(--radius-sm);
		color: var(--text-secondary);
		font-size: var(--text-sm);
		font-weight: 500;
		white-space: nowrap;
	}
	a svg {
		flex-shrink: 0;
	}
	.colapsado a {
		justify-content: center;
		padding: var(--space-2);
	}
	a:hover {
		background: var(--bg-overlay);
		color: var(--text-primary);
	}
	a.activo {
		background: var(--bg-overlay);
		color: var(--text-primary);
		box-shadow: inset 2px 0 0 var(--accent-primary);
	}
	.pie {
		display: flex;
		flex-direction: column;
		align-items: stretch;
		gap: var(--space-2);
		border-top: 1px solid var(--border-color);
		padding-top: var(--space-4);
		margin-top: auto;
		flex-shrink: 0;
	}
	.colapsado .pie {
		align-items: center;
	}
	.cuenta {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		min-width: 0;
		color: var(--text-primary);
		text-decoration: none;
		border-radius: var(--radius-sm);
		padding: var(--space-1);
	}
	.cuenta:hover {
		background: var(--bg-overlay);
	}
	.avatar {
		width: 1.75rem;
		height: 1.75rem;
		border-radius: 50%;
		object-fit: cover;
		flex-shrink: 0;
	}
	.avatar-vacio {
		display: flex;
		align-items: center;
		justify-content: center;
		background: var(--bg-overlay);
		color: var(--text-muted);
		font-size: var(--text-xs);
		font-weight: 600;
	}
	.cuenta-texto {
		display: flex;
		flex-direction: column;
		min-width: 0;
	}
	.nombre {
		font-size: var(--text-sm);
		color: var(--text-primary);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.correo {
		font-size: var(--text-xs);
		color: var(--text-muted);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.aviso-sync {
		margin-bottom: var(--space-4);
		padding: 0 var(--space-4);
		background: var(--bg-raised);
		border: 1px solid var(--border-color);
		border-radius: var(--radius-md);
	}
	main {
		padding: var(--space-8);
		max-width: var(--content-max-width);
		overflow-x: auto;
		/* Sin esto, el track `1fr` del grid no se achica por debajo del ancho
		   intrínseco del contenido (default `min-width: auto` de todo ítem
		   de grid/flex) — el `overflow-x: auto` de arriba nunca llega a
		   activarse porque el grid entero crece en cambio. Mismo bug
		   encontrado en `vault/+page.svelte`, acá en la capa que envuelve
		   TODAS las páginas. */
		min-width: 0;
	}
</style>
