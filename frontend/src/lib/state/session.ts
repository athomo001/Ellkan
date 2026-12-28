// Autor: Athan Espinoza

// Estado de sesión — declarado vía `declararStore` (07-frontend-web.md §1).
// La clave privada y la sesión HTTP viven en memoria (`"memory"`, F-04):
// se pierden al cerrar la pestaña, y se limpian explícitamente en
// lock/logout — nunca tocan disco.

import { declararStore } from './declarative-store';
import type { ExternalSharePolicy } from '#lib/api/externalShares';
import type { Llavero } from '#lib/crypto/llavero';
import { borrarCache } from '#lib/cache/metadataCache';

/** #64: las privadas viven en el `llavero` (WASM o proceso nativo), nunca
 * como bytes en este store. */
export interface ClavesDesbloqueadas {
	llavero: Llavero;
	x25519Public: Uint8Array;
	ed25519Public: Uint8Array;
}

export interface SesionActual {
	sessionId: string | null;
	userId: string | null;
	email: string | null;
}

// F-39: `clearOn` sólo `logout`, a propósito — el auto-bloqueo por
// inactividad no cierra la sesión HTTP ("sin cerrar la sesión HTTP (F-04)",
// spec F-39), sólo descarta el material criptográfico ya desbloqueado
// (`clavesDesbloqueadas`, abajo). Si `lock` también limpiara este store,
// el guard de `(app)/+layout.svelte` (que redirige a `/login` sin
// `sessionId`) expulsaría de la app entera en cada auto-bloqueo, exactamente
// lo que la spec dice que no debe pasar.
//
// `ubicacion: 'session'`, no `'memory'` — bug real encontrado en uso: un
// F5/reload perdía el id de sesión HTTP (sólo un bearer token, no material
// sensible) y expulsaba a login por completo, en vez de comportarse como el
// auto-bloqueo (sesión HTTP viva, sólo hace falta reingresar la contraseña
// para reconstruir las claves). `sessionStorage` sobrevive un reload de la
// misma pestaña y se pierde al cerrarla — ninguna garantía de F-04 se
// debilita, la clave privada y `clavesDesbloqueadas` siguen en `'memory'`.
export const sesion = declararStore<SesionActual>(
	'sesion',
	{ sessionId: null, userId: null, email: null },
	{ ubicacion: 'session', clearOn: ['logout'] }
);

/** Sólo poblado tras desbloquear con la passphrase — nunca persiste. */
export const clavesDesbloqueadas = declararStore<ClavesDesbloqueadas | null>('claves', null, {
	ubicacion: 'memory',
	clearOn: ['lock', 'logout']
});

// Pendiente #64: al bloquear, cerrar sesión o reemplazar las claves, el
// llavero anterior se cierra (pone las privadas en cero en el WASM o en el
// proceso nativo). Si el valor nuevo reusa el mismo llavero, no se toca.
let clavesPrevias: ClavesDesbloqueadas | null = null;
clavesDesbloqueadas.subscribe((nuevas) => {
	// Sin claves (bloqueo, cierre de sesión o recarga de la página) no queda
	// cache descifrable, venga de donde venga el bloqueo.
	if (!nuevas) void borrarCache();
	if (clavesPrevias && clavesPrevias.llavero !== nuevas?.llavero) clavesPrevias.llavero.cerrar();
	clavesPrevias = nuevas;
});

/**
 * F-48, modo de persistencia "sólo-memoria" (spec/13 §8): secretos
 * descifrados de recursos que NO se replican en SQLite local, indexados por
 * `resource_id` — se piden al servidor remoto una sola vez por sesión
 * (`#lib/crypto/recursos.ts::verSecreto`) y se guardan acá para no repetir el
 * viaje de red en cada reveal. `ubicacion: 'memory'` + `clearOn` es el mismo
 * mecanismo que ya protege `clavesDesbloqueadas` — nunca toca disco, se
 * pierde al bloquear/cerrar sesión o al reiniciar el proceso. El modo
 * "sólo-nombres" nunca escribe acá (siempre pide de nuevo, ver `recursos.ts`).
 */
export interface SecretoEnMemoria {
	password: string;
	notes: string;
	totpSecret?: string;
	tokenSecret?: string;
}

export const secretosEnMemoria = declararStore<Record<string, SecretoEnMemoria>>('secretosEnMemoria', {}, {
	ubicacion: 'memory',
	clearOn: ['lock', 'logout']
});

/**
 * F-20/F-22: sólo UX (evitar mostrar un link a una pantalla que va a 403 —
 * el server-side es la única fuente de verdad real, `AdminUser` en cada
 * endpoint, BWN-08-001). `null` = todavía no se probó; se resuelve una sola
 * vez por sesión en `(app)/+layout.svelte` y lo reusa tanto el nav principal
 * como el guard de `(app)/admin/+layout.svelte`, en vez de que cada uno
 * dispare su propio `GET /admin/roles`.
 */
export const esAdmin = declararStore<boolean | null>('esAdmin', null, {
	ubicacion: 'memory',
	clearOn: ['logout']
});

/**
 * Módulo 1 (RBAC granular): conjunto crudo de `GET /me/permissions` — puede
 * contener `"*"` literal (comodín de admin), el frontend nunca lo expande,
 * sólo chequea membresía vía `tienePermiso`. Se resuelve una sola vez por
 * sesión junto con `esAdmin` (mismo `$effect` en `(app)/+layout.svelte`,
 * ambos derivados de la misma llamada).
 */
export const permisos = declararStore<Set<string>>('permisos', new Set(), {
	ubicacion: 'memory',
	clearOn: ['logout']
});

/**
 * F-26, hallazgo real de uso 2026-08-24: el nav principal y el Vault cada
 * uno mostraba/ocultaba "Compartir externo" con su propio criterio (uno de
 * los dos ni siquiera consultaba la política) — mismo criterio que
 * `esAdmin`/`permisos`, se resuelve una sola vez por sesión en
 * `(app)/+layout.svelte` y lo reusan los dos en vez de que cada uno dispare
 * su propio `GET /external-share-policy`. `null` = todavía no se probó —
 * mientras tanto, ningún lado debería mostrar el botón/link (ver
 * `puedeCompartirExterno` derivado de esto, nunca default a `true`).
 */
export const externalSharePolicy = declararStore<ExternalSharePolicy | null>('externalSharePolicy', null, {
	ubicacion: 'memory',
	clearOn: ['logout']
});

/** `'*'` (admin) siempre pasa cualquier chequeo — mismo criterio que el backend. */
export function tienePermiso(conjunto: Set<string>, permiso: string): boolean {
	return conjunto.has('*') || conjunto.has(permiso);
}

/** `/me/preferences` (F-31/F-39) — nunca sensible, sobrevive lock/logout. */
export interface Preferencias {
	locale: 'en' | 'es';
	theme: 'light' | 'dark';
	clipboardClearMinutes: number;
	autoLockMinutes: number | null;
}

/**
 * F-31: `Accept-Language`/`navigator.language` sólo como default inicial —
 * `declararStore` únicamente lo usa si `localStorage` está vacío (primera
 * visita real en este navegador). Una vez que exista una preferencia real
 * (guardada localmente o traída de `/me/preferences` tras login), esto
 * nunca vuelve a pisarla.
 */
function localeInicial(): 'en' | 'es' {
	if (typeof navigator === 'undefined') return 'en';
	return navigator.language?.toLowerCase().startsWith('es') ? 'es' : 'en';
}

export const preferencias = declararStore<Preferencias>(
	'preferencias',
	{ locale: localeInicial(), theme: 'dark', clipboardClearMinutes: 1, autoLockMinutes: 15 },
	{ ubicacion: 'disk', clearOn: [] }
);
