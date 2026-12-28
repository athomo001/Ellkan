// Autor: Athan Espinoza

// Emparejamiento de la extensión con la app. Cualquier programa del usuario
// puede lanzar el host de native messaging, así que llegar por ahí no alcanza
// para leer la bóveda: cada cliente genera un token propio, el usuario lo
// confirma una vez en la app (comparando un código corto) y sólo con ese token
// se listan recursos o se revelan secretos. Acá se guarda su hash.
//
// shortcut: la lista vive en el perfil de la ventana; frena a quien usa el
// canal, no a un programa que además escriba en ese perfil. Para eso habría que
// sellarla con la clave de la bóveda.

import { writable, get } from 'svelte/store';

const CLAVE = 'ellkan:extensiones-emparejadas';
/** Tras un rechazo no se vuelve a preguntar por un rato. */
const PAUSA_TRAS_RECHAZO_MS = 5 * 60_000;

export const solicitudEmparejamiento = writable<{ huella: string; codigo: string } | null>(null);
let rechazadoHasta = 0;

async function huellaDe(token: string): Promise<string> {
	const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
	return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, '0')).join('');
}

function emparejadas(): string[] {
	try {
		return JSON.parse(localStorage.getItem(CLAVE) ?? '[]') as string[];
	} catch {
		return [];
	}
}

export async function estaEmparejado(token: unknown): Promise<boolean> {
	return typeof token === 'string' && token.length >= 32 && emparejadas().includes(await huellaDe(token));
}

/** `mostrar`: hay un diálogo nuevo esperando y conviene traer la ventana. Con
 * uno ya abierto, o tras un rechazo, no se hace nada. */
export async function pedirEmparejamiento(token: unknown): Promise<{ mostrar: boolean }> {
	if (typeof token !== 'string' || token.length < 32 || (await estaEmparejado(token))) return { mostrar: false };
	const huella = await huellaDe(token);
	if (get(solicitudEmparejamiento) || Date.now() < rechazadoHasta) return { mostrar: false };
	solicitudEmparejamiento.set({ huella, codigo: huella.slice(0, 6).toUpperCase() });
	return { mostrar: true };
}

export function resolverEmparejamiento(aceptar: boolean): void {
	const solicitud = get(solicitudEmparejamiento);
	if (!solicitud) return;
	if (aceptar) localStorage.setItem(CLAVE, JSON.stringify([...emparejadas(), solicitud.huella]));
	else rechazadoHasta = Date.now() + PAUSA_TRAS_RECHAZO_MS;
	solicitudEmparejamiento.set(null);
}
