// Autor: Athan Espinoza

// Login/desbloqueo real contra el backend de Ellkan (F-01/F-02) — mismo
// flujo que `frontend/src/lib/crypto/identity.ts::iniciarSesion`, corrido
// acá (service worker) en vez del hilo principal de una pestaña: `fetch()`
// desde un contexto de extensión con `host_permissions` declarado no está
// sujeto a CORS (a diferencia de un content script, que hereda el origen
// de la página) — no hace falta ningún cambio en el backend para esto.

import { desconectarDeApp, enModoApp, estadoApp } from './modo-app';
import { URL_APP_ESCRITORIO } from '../transporte';
import { cargarCrypto } from '../wasm';
import { bytesABase64, base64ABytes } from '../../../../frontend/src/lib/crypto/b64';
import { deviceTokenHashB64, borrarTokenDeDispositivo } from '../storage/device-storage';
import { SesionStorage } from '../storage/sesion-storage';
import { pedirAlServidor } from '../transporte';
import { conReintento429 } from '../reintento';
import { CuentaStorage } from '../storage/cuenta-storage';
import { MetadataCache } from '../storage/metadata-cache';
import { BrowserApi } from '../../browser-api';

function aadClavePrivada(email: string): Uint8Array {
	return new TextEncoder().encode(email);
}

/** #49: AAD de los blobs nuevos (mismo formato que `frontend/src/lib/crypto/desbloqueo.ts::aadDeUsuario`). */
function aadDeUsuario(userId: string): Uint8Array {
	return new TextEncoder().encode(`ellkan:user:${userId.toLowerCase()}`);
}

interface ErrorApi {
	error?: { code?: string; message?: string };
}

async function pedido<T>(
	method: 'GET' | 'POST',
	serverUrl: string,
	path: string,
	body: unknown,
	sessionId?: string
): Promise<T> {
	const headers: Record<string, string> = { 'Content-Type': 'application/json' };
	if (sessionId) headers['Authorization'] = `Bearer ${sessionId}`;

	let resp: Response;
	try {
		resp = await conReintento429(() =>
			pedirAlServidor(`${serverUrl}${path}`, { method, headers, body: body ? JSON.stringify(body) : undefined })
		);
	} catch {
		throw new Error(`no se pudo contactar al servidor (${serverUrl}) — ¿está corriendo?`);
	}

	if (!resp.ok) {
		let mensaje = `el servidor respondió ${resp.status}`;
		try {
			const cuerpo = (await resp.json()) as ErrorApi;
			if (cuerpo.error?.message) mensaje = cuerpo.error.message;
		} catch {
			// cuerpo no era JSON — se usa el mensaje genérico de arriba
		}
		throw new Error(mensaje);
	}
	return resp.json() as Promise<T>;
}

async function post<T>(serverUrl: string, path: string, body: unknown, sessionId?: string): Promise<T> {
	return pedido<T>('POST', serverUrl, path, body, sessionId);
}

async function get<T>(serverUrl: string, path: string, sessionId?: string): Promise<T> {
	return pedido<T>('GET', serverUrl, path, undefined, sessionId);
}

export interface ResultadoLogin {
	estado:
		| 'completo'
		| 'pendiente_dispositivo'
		| 'pendiente_mfa'
		| 'requiere_configurar_mfa'
		| 'requiere_cambiar_passphrase';
	sessionId?: string;
	userId?: string;
	deviceChallengeId?: string;
}

/** Ver `AuthService.reautenticar`. */
export type ResultadoReautenticar = 'renovada' | 'interactivo' | 'cuenta_rechazada' | 'sin_respuesta';

export interface EstadoSesionActual {
	sessionId: string;
	email: string;
	serverUrl: string;
}

export const AuthService = {
	/** `forceMfa` (2026-08-15): sólo lo manda `LockService`/la vista de
	 * desbloqueo tras un lock por inactividad — fuerza un código MFA real
	 * aunque este dispositivo ya esté confiado (ver `resolver_tras_f02` en
	 * el backend). En un login normal (primera vez o tras reinicio del
	 * navegador) va en `false`: reinicio pide sólo la passphrase. */
	async login(serverUrl: string, email: string, passphrase: string, forceMfa = false): Promise<ResultadoLogin> {
		const wasm = await cargarCrypto();

		// QA-03: el blob sólo se entrega contra la `auth_key`, que sale del
		// mismo Argon2id (sal y parámetros del prelogin) que la clave de
		// envoltura. Una cuenta sellada antes de QA-03 (`auth_key_required:
		// false`) lo recibe sin ella; la re-sellan la web, el escritorio o la
		// CLI en su próximo login (la extensión sólo desbloquea).
		const pre = await post<{
			email?: string;
			user_id?: string;
			kdf_salt_b64: string;
			kdf_params: { m_cost_kib: number; t_cost: number; p_cost: number };
			auth_key_required: boolean;
		}>(serverUrl, '/auth/prelogin', { email });
		const { m_cost_kib, t_cost, p_cost } = pre.kdf_params;
		const desbloqueo = wasm.derivar_desbloqueo(passphrase, base64ABytes(pre.kdf_salt_b64), m_cost_kib, t_cost, p_cost);
		const claveEnvoltura = desbloqueo.clave_envoltura;
		const cuerpo: Record<string, string> = { email };
		if (pre.auth_key_required) cuerpo.auth_key_b64 = bytesABase64(desbloqueo.auth_key);
		desbloqueo.free();

		let material: {
			email?: string;
			user_id?: string;
			encrypted_private_key_blob_b64: string;
			private_key_nonce_b64: string;
		};
		try {
			material = await post(serverUrl, '/auth/key-material', cuerpo);
		} catch (e) {
			claveEnvoltura.fill(0);
			throw e;
		}
		// QA-16: el servidor busca el email sin distinguir mayúsculas y
		// devuelve el guardado, que es el AAD del blob — de acá en adelante
		// (apertura, claves y cuenta guardadas) va ése, no el tipeado. Un
		// servidor anterior no lo manda.
		email = material.email ?? pre.email ?? email.trim();

		// #49: primero el AAD nuevo (`user_id`), después el viejo (correo). Si
		// se entró por nombre de usuario, `email` es el nombre (el servidor no
		// revela el correo); el servidor acepta las dos cosas en el resto.
		const userId = material.user_id ?? pre.user_id;
		const abrirCon = (aad: Uint8Array) =>
			wasm.abrir_clave_privada(
				claveEnvoltura,
				base64ABytes(material.private_key_nonce_b64),
				base64ABytes(material.encrypted_private_key_blob_b64),
				aad
			);
		let abierta: ReturnType<typeof wasm.abrir_clave_privada>;
		try {
			try {
				if (!userId) throw new Error('sin user_id');
				abierta = abrirCon(aadDeUsuario(userId));
			} catch {
				abierta = abrirCon(aadClavePrivada(email));
			}
		} finally {
			claveEnvoltura.fill(0);
		}

		const challenge = await post<{ nonce_b64: string }>(serverUrl, '/auth/challenge', { email });
		const nonce = base64ABytes(challenge.nonce_b64);
		const firma = wasm.firmar(abierta.ed25519_private, nonce);
		const deviceTokenHash = await deviceTokenHashB64();

		const verify = await post<{
			estado: string;
			session_id?: string;
			user_id?: string;
			device_challenge_id?: string;
		}>(serverUrl, '/auth/verify', {
			email,
			nonce_b64: challenge.nonce_b64,
			signature_b64: bytesABase64(firma),
			device_token_hash_b64: deviceTokenHash,
			force_mfa: forceMfa
		});

		// La firma ya se verificó cripográficamente en este punto (si no,
		// `/auth/verify` de arriba habría fallado) — las claves desenvueltas
		// son válidas independientemente de si falta o no la verificación de
		// dispositivo, así que se guardan ya (nivel 2, `storage.session`).
		// `session_id` sólo se guarda acá si el login ya quedó completo;
		// si falta verificar el dispositivo, `verificarDispositivo()` lo
		// completa después sobre esta misma sesión ya guardada.
		// user_id se guarda ya acá (no sólo cuando el login queda completo) —
		// lo necesita `VaultService.crear()` para el AAD `resource_id||
		// created_by` (mismo formato que `resources/service.rs`), y crear un
		// recurso nuevo no depende de haber pasado la verificación de
		// dispositivo, sólo de tener sesión completa.
		await guardarClaves(serverUrl, email, verify.user_id, abierta.x25519_private, abierta.ed25519_private);
		if (verify.estado === 'completo' && verify.session_id) {
			await SesionStorage.guardar('session_id', verify.session_id);
		} else if (verify.estado === 'pendiente_dispositivo' && verify.device_challenge_id) {
			// El popup de una extensión se cierra solo al perder el foco (ej. el
			// usuario cambia de pestaña para leer el código en su email) — sin
			// esto, `deviceChallengeId` sólo vivía en una variable de `main.ts`
			// y se perdía con el popup, obligando a repetir el login entero
			// aunque las claves ya estuvieran desenvueltas y guardadas arriba.
			// Mismo storage.session que las claves, misma garantía de limpieza.
			await SesionStorage.guardar('device_challenge_id', verify.device_challenge_id);
		}

		// 2026-08-15: servidor+email persistentes (`storage.local`, sobreviven
		// reinicios) — se escriben una única vez, en el primer login real de
		// esta cuenta en este dispositivo. La firma Ed25519 ya se verificó
		// arriba, así que en cualquier `estado` (incluido `pendiente_mfa`) el
		// servidor/email ya son correctos — no hace falta esperar a que el
		// login quede `completo` para dejar de volver a pedirlos.
		if (!(await CuentaStorage.leer())) {
			await CuentaStorage.guardar(serverUrl, email);
		}

		return {
			estado: verify.estado as ResultadoLogin['estado'],
			sessionId: verify.session_id,
			userId: verify.user_id,
			deviceChallengeId: verify.device_challenge_id
		};
	},

	async verificarDispositivo(
		serverUrl: string,
		deviceChallengeId: string,
		codigo: string
	): Promise<{ estado: string; sessionId?: string }> {
		const resp = await post<{ estado: string; session_id?: string; user_id?: string }>(
			serverUrl,
			'/auth/verify-device',
			{ device_challenge_id: deviceChallengeId, code: codigo }
		);
		if (resp.session_id) {
			// Las claves privadas ya se desenvolvieron en `login()` — acá sólo
			// falta completar la sesión con el `session_id` real. `user_id`
			// también llega recién acá (no en `login()`, que para el caso
			// `pendiente_dispositivo` lo manda `None` — confirmado contra
			// `backend/src/auth/handlers.rs`, sin asumir).
			await SesionStorage.guardar('session_id', resp.session_id);
			if (resp.user_id) await SesionStorage.guardar('user_id', resp.user_id);
			await SesionStorage.limpiar('device_challenge_id');
		}
		return { estado: resp.estado, sessionId: resp.session_id };
	},

	/** `POST /auth/mfa/verify` (2026-08-15) — cierra un gap real que ya
	 * existía antes de este pedido: `pendiente_mfa` sólo mostraba "hacelo
	 * desde la web". El Bearer es la sesión PARCIAL que devolvió `login()`
	 * (`sessionIdParcial`); si el código es correcto, esa misma sesión queda
	 * completa server-side (`marcar_mfa_verificada`) — no hay un
	 * `session_id` nuevo que guardar, es el mismo. `device_token_hash_b64`
	 * viaja también acá (spec 2026-08-13, recordar MFA en este dispositivo)
	 * — irrelevante si este login vino con `forceMfa` (el próximo forzado
	 * va a volver a pedir código igual), pero necesario para que un login
	 * NORMAL futuro sí se beneficie del dispositivo ya confiado. */
	async verificarMfa(serverUrl: string, sessionIdParcial: string, codigo: string): Promise<void> {
		const deviceTokenHash = await deviceTokenHashB64();
		await post(serverUrl, '/auth/mfa/verify', { code: codigo, device_token_hash_b64: deviceTokenHash }, sessionIdParcial);

		// `POST /auth/mfa/verify` no devuelve `user_id` (mismo criterio que
		// `/auth/verify` para `pendiente_mfa` — "un solo par de campos
		// relevante a la vez") — `GET /me` sí, ya con la sesión completa.
		const perfil = await get<{ id: string }>(serverUrl, '/me', sessionIdParcial);

		await SesionStorage.guardar('session_id', sessionIdParcial);
		await SesionStorage.guardar('user_id', perfil.id);
	},

	async estadoSesion(): Promise<EstadoSesionActual | null> {
		// F-56 fase 2 (#63): emparejada con la app, la sesión es la de la app:
		// vale mientras la app esté desbloqueada (desbloqueo compartido).
		if (await enModoApp()) {
			try {
				const e = await estadoApp();
				if (e.bloqueada) return null;
				return { sessionId: 'app', email: e.email ?? '', serverUrl: URL_APP_ESCRITORIO };
			} catch {
				return null;
			}
		}
		const sessionId = await SesionStorage.leer('session_id');
		const email = await SesionStorage.leer('email');
		const serverUrl = await SesionStorage.leer('server_url');
		if (!sessionId || !email || !serverUrl) return null;
		return { sessionId, email, serverUrl };
	},

	/** Verificación de dispositivo que quedó a mitad de camino cuando se
	 * cerró el popup (spec 06 §2, ver comentario en `login()`) — permite que
	 * `main.ts` retome directo la vista de "código de verificación" al
	 * reabrirse, en vez de forzar un login desde cero. */
	async estadoPendienteDispositivo(): Promise<{ serverUrl: string; email: string; deviceChallengeId: string } | null> {
		const deviceChallengeId = await SesionStorage.leer('device_challenge_id');
		const email = await SesionStorage.leer('email');
		const serverUrl = await SesionStorage.leer('server_url');
		if (!deviceChallengeId || !email || !serverUrl) return null;
		return { serverUrl, email, deviceChallengeId };
	},

	/** El usuario canceló la verificación pendiente (botón "Volver" en la
	 * vista de código) — limpia el estado local. El `device_challenge_id` en
	 * el servidor simplemente vence solo, no hace falta un endpoint de
	 * cancelación explícito para esto. */
	async cancelarPendienteDispositivo(): Promise<void> {
		for (const clave of ['device_challenge_id', 'email', 'server_url', 'user_id', 'x25519_private', 'ed25519_private']) {
			await SesionStorage.limpiar(clave);
		}
	},

	/** Cuenta persistente (2026-08-15, `CuentaStorage`) — `main.ts` la usa
	 * para decidir qué pantalla mostrar al abrir el popup sin tener que
	 * volver a pedir servidor/email. `locked_reason: 'inactividad'` sólo lo
	 * pone `LockService`; su ausencia con `SesionStorage` vacío significa
	 * reinicio de navegador, no inactividad. */
	async estadoCuenta(): Promise<{ serverUrl: string; email: string; lockedPorInactividad: boolean } | null> {
		const cuenta = await CuentaStorage.leer();
		if (!cuenta) return null;
		return { serverUrl: cuenta.server_url, email: cuenta.email, lockedPorInactividad: cuenta.locked_reason === 'inactividad' };
	},

	async limpiarMarcaDeBloqueo(): Promise<void> {
		await CuentaStorage.limpiarMarcaDeBloqueo();
	},

	/** Cierre de sesión EXPLÍCITO (click deliberado del usuario, spec
	 * 2026-08-15) — único punto que purga todo: servidor/email
	 * (`CuentaStorage`) y el token de dispositivo (`device-storage.ts`),
	 * además de lo que ya limpiaba `SesionStorage`. Un lock por inactividad
	 * o un reinicio de navegador NUNCA pasan por acá — ahí el objetivo es
	 * lo contrario, no volver a pedir nada salvo la passphrase (y el código
	 * MFA si corresponde). El próximo inicio tras esto exige el flujo
	 * completo desde cero: servidor + email + passphrase + verificación de
	 * dispositivo/MFA real, porque el dispositivo ya no es "conocido".
	 */
	async logout(): Promise<void> {
		if (await enModoApp()) {
			await desconectarDeApp();
			return;
		}
		const sesion = await AuthService.estadoSesion();
		if (sesion) {
			try {
				await post(sesion.serverUrl, '/auth/logout', {}, sesion.sessionId);
			} catch {
				// si la red falla, igual se limpia el estado local — una sesión
				// que el cliente ya no usa no debe quedar "colgada" localmente
				// esperando una respuesta del servidor que puede no llegar nunca.
			}
		}
		for (const clave of ['session_id', 'email', 'server_url', 'user_id', 'x25519_private', 'ed25519_private']) {
			await SesionStorage.limpiar(clave);
		}
		await CuentaStorage.purgar();
		await borrarTokenDeDispositivo();
	},

	/**
	 * Revocación remota (docs/revocacion-remota.md): ante un 401 con una
	 * sesión que debería valer, se intenta UNA vez obtener una nueva con las
	 * claves que ya están en `storage.session` (sin pedir la passphrase). Si el
	 * servidor no la da en un login directo, la sesión ya no es válida: cuenta
	 * bloqueada o borrada, o un backend local que se vació.
	 */
	async reautenticar(): Promise<ResultadoReautenticar> {
		const serverUrl = await SesionStorage.leer('server_url');
		const email = await SesionStorage.leer('email');
		const ed25519PrivateB64 = await SesionStorage.leer('ed25519_private');
		if (!serverUrl || !email || !ed25519PrivateB64) return 'interactivo';

		const pedir = async (path: string, body: unknown): Promise<Response> =>
			conReintento429(() =>
				pedirAlServidor(`${serverUrl}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
			);
		try {
			const wasm = await cargarCrypto();
			const respChallenge = await pedir('/auth/challenge', { email });
			// La app de escritorio con la cuenta revocada rechaza todo con 401.
			if (respChallenge.status === 401 || respChallenge.status === 403) return 'cuenta_rechazada';
			if (!respChallenge.ok) return 'sin_respuesta';
			const challenge = (await respChallenge.json()) as { nonce_b64: string };
			const firma = wasm.firmar(base64ABytes(ed25519PrivateB64), base64ABytes(challenge.nonce_b64));
			const respVerify = await pedir('/auth/verify', {
				email,
				nonce_b64: challenge.nonce_b64,
				signature_b64: bytesABase64(firma),
				device_token_hash_b64: await deviceTokenHashB64()
			});
			// El servidor no acepta estas claves para este correo: cuenta
			// bloqueada, borrada, o un backend que ya no la tiene.
			if (respVerify.status === 401 || respVerify.status === 403) return 'cuenta_rechazada';
			if (!respVerify.ok) return 'sin_respuesta';
			const verify = (await respVerify.json()) as { estado: string; session_id?: string; user_id?: string };
			// Pide MFA o verificar el dispositivo: la cuenta sigue viva, sólo
			// hace falta un login a mano.
			if (verify.estado !== 'completo' || !verify.session_id) return 'interactivo';
			await SesionStorage.guardar('session_id', verify.session_id);
			if (verify.user_id) await SesionStorage.guardar('user_id', verify.user_id);
			return 'renovada';
		} catch {
			return 'sin_respuesta';
		}
	},

	/** La cuenta ya no vale (`reautenticar` → `cuenta_rechazada`): cierre de
	 * sesión con la purga completa, más la caché de metadata, y una marca para
	 * que el popup explique por qué pide entrar de nuevo. No hace falta un
	 * aviso firmado: no se borra nada que el servidor no tenga, sólo lo que
	 * guardó la extensión. */
	async cerrarSesionPorInvalida(): Promise<void> {
		await AuthService.logout();
		await MetadataCache.limpiar();
		await BrowserApi.storageLocalSet({ [MARCA_SESION_INVALIDA]: true });
	},

	/** La sesión venció pero la cuenta sigue viva y hace falta un login a mano
	 * (MFA / dispositivo): se descarta la sesión y las claves, como un
	 * bloqueo — servidor y correo quedan recordados. */
	async descartarSesion(): Promise<void> {
		for (const clave of ['session_id', 'user_id', 'x25519_private', 'ed25519_private']) {
			await SesionStorage.limpiar(clave);
		}
		await MetadataCache.limpiar();
	},

	/** Lee y borra la marca de `cerrarSesionPorInvalida`. */
	async consumirAvisoSesionInvalida(): Promise<boolean> {
		const r = await BrowserApi.storageLocalGet<Record<string, boolean>>(MARCA_SESION_INVALIDA);
		if (!r[MARCA_SESION_INVALIDA]) return false;
		await BrowserApi.storageLocalRemove(MARCA_SESION_INVALIDA);
		return true;
	}
};

/** Leída también por el popup (`main.ts`), con el mismo valor. */
const MARCA_SESION_INVALIDA = 'ellkan.aviso.sesion_invalida';

async function guardarClaves(
	serverUrl: string,
	email: string,
	userId: string | undefined,
	x25519Private: Uint8Array,
	ed25519Private: Uint8Array
): Promise<void> {
	await SesionStorage.guardar('server_url', serverUrl);
	await SesionStorage.guardar('email', email);
	if (userId) await SesionStorage.guardar('user_id', userId);
	await SesionStorage.guardar('x25519_private', bytesABase64(x25519Private));
	await SesionStorage.guardar('ed25519_private', bytesABase64(ed25519Private));
}
