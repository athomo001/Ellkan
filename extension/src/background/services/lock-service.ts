// Autor: Athan Espinoza

// Reglas de sesión inteligentes (2026-08-15): pasar sin actividad los minutos
// de la preferencia de auto-bloqueo del usuario, o bloquear la pantalla del
// sistema, bloquea la extensión y exige Contraseña Master + código MFA
// real (`AuthService.login(..., forceMfa: true)`, ver `backend/src/auth/
// service.rs::resolver_tras_f02`) — nunca vuelve a pedir servidor/email,
// esos ya quedaron en `CuentaStorage` desde el primer login. Un reinicio de
// navegador NO pasa por acá: `storage.session` ya se borra sola (spec 06
// §3), y el popup lo distingue de un lock por inactividad porque
// `CuentaStorage.locked_reason` sólo lo pone este bloqueo, nunca el
// navegador.
//
// `chrome.alarms`, no `setTimeout` a solas (spec 06 §2) — un timer del
// service worker no sobrevive a que MV3 lo termine por inactividad, una
// alarma sí.

import { BrowserApi } from '../../browser-api';
import { CuentaStorage } from '../storage/cuenta-storage';
import { SesionStorage } from '../storage/sesion-storage';
import { pedirAlServidor } from '../transporte';

const ALARMA = 'ellkan.inactividad';
/** El mismo default que aplica el servidor a una cuenta nueva. */
const MINUTOS_POR_DEFECTO = 15;
/** Última preferencia conocida, en `storage.session`; `0` = sin auto-bloqueo. */
const CLAVE_MINUTOS = 'auto_lock_minutos';

async function bloquear(): Promise<void> {
	// Sin claves en memoria no hay nada que bloquear (ni motivo para exigir MFA).
	if (!(await SesionStorage.leer('x25519_private'))) return;
	await CuentaStorage.marcarBloqueadaPorInactividad();
	for (const clave of ['session_id', 'user_id', 'x25519_private', 'ed25519_private', 'device_challenge_id']) {
		await SesionStorage.limpiar(clave);
	}
}

export const LockService = {
	/** Se llama en cada mensaje de puerto ya autenticado (`event.ts`) —
	 * reprograma la alarma, "actividad" es cualquier uso real de la
	 * extensión, no sólo abrir el popup. */
	async registrarActividad(): Promise<void> {
		const guardado = await SesionStorage.leer(CLAVE_MINUTOS);
		const minutos = guardado === null ? MINUTOS_POR_DEFECTO : Number(guardado);
		if (minutos > 0) BrowserApi.createAlarm(ALARMA, { delayInMinutes: minutos });
		else await BrowserApi.clearAlarm(ALARMA);
	},

	/** Trae `auto_lock_minutes` del servidor (`null` = sin auto-bloqueo). Si
	 * no se puede leer, queda la última preferencia conocida. */
	async sincronizarPreferencia(): Promise<void> {
		const serverUrl = await SesionStorage.leer('server_url');
		const sessionId = await SesionStorage.leer('session_id');
		// Emparejada con la app, el bloqueo es el de la app.
		if (!serverUrl || !sessionId || (await SesionStorage.leer('modo')) === 'app') return;
		try {
			const resp = await pedirAlServidor(`${serverUrl}/me/preferences`, {
				method: 'GET',
				headers: { Authorization: `Bearer ${sessionId}` }
			});
			if (!resp.ok) return;
			const { auto_lock_minutes } = (await resp.json()) as { auto_lock_minutes?: number | null };
			if (auto_lock_minutes === undefined) return;
			await SesionStorage.guardar(CLAVE_MINUTOS, String(auto_lock_minutes ?? 0));
			await LockService.registrarActividad();
		} catch {
			// sin red: no se cambia nada
		}
	},

	async cancelar(): Promise<void> {
		await BrowserApi.clearAlarm(ALARMA);
	},

	/** Registrado una sola vez en `background/index.ts`. Si dispara con el
	 * service worker dormido, `chrome.alarms` lo despierta solo — no depende
	 * de que el popup esté abierto en ese momento. */
	instalarListener(): void {
		BrowserApi.onAlarm(async (alarm) => {
			if (alarm.name === ALARMA) await bloquear();
		});
		BrowserApi.onSistemaBloqueado(() => void bloquear());
	}
};
