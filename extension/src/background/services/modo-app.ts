// Autor: Athan Espinoza

// F-56 fase 2 (pendiente #63): la extensión emparejada con la app de
// escritorio como cliente delgado. Sin login propio, sin claves y sin copia
// de la bóveda en el storage: todo se le pregunta a la app
// (`transporte.ts::pedirBoveda`). El estado de bloqueo es el de la app
// (desbloqueo compartido): con la app bloqueada no sale ningún secreto.
// Sin app, la extensión sigue como siempre (su propia sesión contra un
// servidor): el emparejamiento es aditivo.

import { SesionStorage } from '../storage/sesion-storage';
import { pedirBoveda, URL_APP_ESCRITORIO } from '../transporte';
import type { ItemVault, SecretoRevelado } from './vault-service';

export const MENSAJE_APP_BLOQUEADA = 'Ellkan de escritorio está bloqueado. Desbloquealo para usar la extensión.';

interface EstadoApp {
	bloqueada: boolean;
	email: string | null;
}

export async function enModoApp(): Promise<boolean> {
	return (await SesionStorage.leer('modo')) === 'app';
}

export async function estadoApp(): Promise<EstadoApp> {
	return pedirBoveda<EstadoApp>('estado');
}

/** Un solo paso: si la app está desbloqueada, la extensión queda emparejada
 * a ella (sólo marcas en `storage.session`, ninguna clave). */
export async function conectarConApp(): Promise<{ email: string; serverUrl: string }> {
	const e = await estadoApp();
	if (e.bloqueada) throw new Error(MENSAJE_APP_BLOQUEADA);
	await SesionStorage.guardar('modo', 'app');
	await SesionStorage.guardar('server_url', URL_APP_ESCRITORIO);
	await SesionStorage.guardar('email', e.email ?? '');
	await SesionStorage.guardar('session_id', 'app');
	return { email: e.email ?? '', serverUrl: URL_APP_ESCRITORIO };
}

export async function desconectarDeApp(): Promise<void> {
	for (const clave of ['modo', 'server_url', 'email', 'session_id']) await SesionStorage.limpiar(clave);
}

export async function abrirApp(): Promise<void> {
	await pedirBoveda('abrir_app');
}

export async function listarDesdeApp(): Promise<ItemVault[]> {
	const r = await pedirBoveda<{ bloqueada?: boolean; items?: ItemVault[] }>('listar');
	if (r.bloqueada || !r.items) throw new Error(MENSAJE_APP_BLOQUEADA);
	return r.items;
}

export async function secretoDesdeApp(resourceId: string): Promise<SecretoRevelado> {
	const r = await pedirBoveda<{ bloqueada?: boolean; error?: string } & Partial<SecretoRevelado>>('secreto', { id: resourceId });
	if (r.bloqueada) throw new Error(MENSAJE_APP_BLOQUEADA);
	if (r.error || r.password === undefined) throw new Error(r.error ?? 'la app no devolvió el secreto');
	return { password: r.password, notes: r.notes ?? '', totpSecret: r.totpSecret };
}
