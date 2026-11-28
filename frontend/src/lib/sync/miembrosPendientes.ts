// Autor: Athan Espinoza

// spec/15 §6.2 (pendiente #54): quien entra por el directorio (LDAP/AD) a un
// grupo que ya comparte contraseñas queda «pendiente»: ve el grupo pero no
// los secretos, porque el servidor no puede cifrarle las claves. Cuando un
// manager del grupo (o un admin) abre Ellkan, su navegador las cifra para el
// miembro nuevo en segundo plano y lo activa.

import { get } from 'svelte/store';
import { api } from '#lib/api/client';
import { clavesDesbloqueadas, type ClavesDesbloqueadas } from '#lib/state/session';
import { enModoEscritorio } from '#lib/tauri/conectar';
import { resellarSecretoParaGrupo } from '#lib/crypto/recursos';

interface MiembroPendiente {
	group_id: string;
	group_name: string;
	user_id: string;
	email: string;
	public_key_x25519_b64: string;
	resource_ids: string[];
}

/** Completa los que se pueda; devuelve cuántos quedaron activos. Un miembro
 * cuyos recursos este usuario no puede abrir queda para otro manager. */
export async function completarMiembrosPendientes(claves: ClavesDesbloqueadas): Promise<number> {
	let pendientes: MiembroPendiente[];
	try {
		pendientes = await api.get<MiembroPendiente[]>('/groups/pending-members');
	} catch {
		return 0; // servidor anterior a #54, o sin permiso
	}
	let completados = 0;
	for (const p of pendientes) {
		try {
			const envelopes = [];
			for (const resourceId of p.resource_ids) {
				envelopes.push(await resellarSecretoParaGrupo(resourceId, claves, p.public_key_x25519_b64));
			}
			await api.post(`/groups/${p.group_id}/members/${p.user_id}/envelopes`, { envelopes });
			completados++;
		} catch (err) {
			console.warn(`[grupos] no se pudieron completar los sobres de ${p.email} en «${p.group_name}»`, err);
		}
	}
	return completados;
}

const CADA_MS = 10 * 60_000;
let instalada = false;

/** Se instala una vez desde el layout de la app (sólo contra el servidor:
 * la bóveda local del escritorio no tiene grupos). */
export function vigilarMiembrosPendientes(): void {
	if (instalada || enModoEscritorio()) return;
	instalada = true;
	let ultima = 0;
	const intentar = () => {
		const claves = get(clavesDesbloqueadas);
		if (!claves || Date.now() - ultima < CADA_MS) return;
		ultima = Date.now();
		void completarMiembrosPendientes(claves);
	};
	clavesDesbloqueadas.subscribe((c) => {
		if (c) {
			ultima = 0;
			intentar();
		}
	});
	setInterval(intentar, CADA_MS);
}
