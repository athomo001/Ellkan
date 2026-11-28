// Autor: Athan Espinoza

// spec/15 §7 (pendiente #56): TTL sin conexión. Con cifrado de extremo a
// extremo, una cuenta dada de baja en el servidor conserva su copia local de
// la bóveda en la app de escritorio. Si la organización fija
// `offline_max_hours`, la app vinculada no deja usar la bóveda cuando hace
// más que eso que el servidor no acepta la cuenta: al desbloquear, intenta
// comprobarla; si no puede, vuelve a bloquear y explica por qué.
//
// Es una política, no una barrera criptográfica: quien conoce la passphrase y
// tiene el archivo de la bóveda podría leerla con otra herramienta. Sirve
// para que la app de alguien que se fue (o perdió el equipo) deje de abrir
// sola los secretos.

import { get, writable } from 'svelte/store';
import { sesion, clavesDesbloqueadas, type ClavesDesbloqueadas } from '#lib/state/session';
import { limpiarStoresEn } from '#lib/state/declarative-store';
import { enModoEscritorio } from '#lib/tauri/conectar';
import { registrar } from '#lib/tauri/registro';
import { obtenerVinculacion, sesionRemotaVigente, type VinculacionServidor } from './vinculacion';

/** Motivo del último bloqueo por TTL (para el aviso de la pantalla de bloqueo). */
export const bloqueoSinConexion = writable<{ horas: number } | null>(null);

const ESPERA_COMPROBACION_MS = 20_000;

/** `true` si la vinculación está dentro del plazo (o no hay plazo). */
export function dentroDelPlazo(v: VinculacionServidor, ahora = Date.now()): boolean {
	if (!v.offlineMaxHoras) return true;
	if (!v.ultimoContactoOk) return false;
	return ahora - Date.parse(v.ultimoContactoOk) <= v.offlineMaxHoras * 3_600_000;
}

async function comprobar(v: VinculacionServidor, claves: ClavesDesbloqueadas): Promise<boolean> {
	try {
		await Promise.race([
			sesionRemotaVigente(v, claves),
			new Promise((_, rechazar) => setTimeout(() => rechazar(new Error('sin respuesta del servidor')), ESPERA_COMPROBACION_MS))
		]);
		return true;
	} catch {
		return false;
	}
}

let instalada = false;

/** Se instala una vez desde el layout de la app. Sólo actúa en el escritorio
 * vinculado a un servidor con TTL. */
export function vigilarSinConexion(): void {
	if (instalada || !enModoEscritorio()) return;
	instalada = true;
	clavesDesbloqueadas.subscribe((claves) => {
		if (!claves) return;
		const email = get(sesion).email;
		const v = email ? obtenerVinculacion(email) : null;
		if (!v || dentroDelPlazo(v)) {
			bloqueoSinConexion.set(null);
			return;
		}
		void comprobar(v, claves).then((ok) => {
			if (ok) {
				bloqueoSinConexion.set(null);
				return;
			}
			// Sólo si siguen siendo las mismas claves (no se bloqueó por otro lado).
			if (get(clavesDesbloqueadas) !== claves) return;
			registrar('warn', `[servidor] más de ${v.offlineMaxHoras} h sin poder comprobar la cuenta: se bloquea la bóveda (TTL sin conexión)`);
			bloqueoSinConexion.set({ horas: v.offlineMaxHoras ?? 0 });
			limpiarStoresEn('lock');
		});
	});
}
