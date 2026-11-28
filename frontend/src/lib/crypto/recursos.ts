// Autor: Athan Espinoza

// F-05/F-06/F-11: ciclo completo de un recurso contra el backend real — el
// servidor nunca ve metadata ni secreto en claro, todo el cifrado/descifrado
// pasa por acá. Dos rutas de clave de metadata (F-06):
//
// - `user_key` (personal, default): metadata y secreto comparten la misma
//   DEK por-recurso, sellada en `secret_envelopes` — ver
//   `backend/migrations/0001_fase0_core.sql`, mismo criterio que ya usa
//   `cli/src/main.rs::crear`.
// - `shared_key`: la metadata se cifra con la clave privada de la
//   `metadata_key` (bytes crudos, HKDF ya resuelto server-side en su
//   creación) — el secreto SIEMPRE sigue su propia DEK por-recurso vía
//   `secret_envelopes`, sin importar el tipo de metadata.
//
// `editarRecurso` (abajo) cubre los dos tipos: re-sella una DEK nueva para
// el secreto en el `secret_envelope` de cada destinatario actual
// (`GET .../recipients`), y re-cifra la metadata con la DEK nueva
// (`user_key`) o con la `metadata_key` compartida ya resuelta
// (`shared_key`) — nunca con la misma clave para las dos cosas.

import { get } from 'svelte/store';
import { cargarCrypto } from './wasm';
import { bytesABase64, base64ABytes } from './b64';
import { uuidABytes } from './uuid';
import { type EstrategiaMatch, normalizarEstrategia, ESTRATEGIA_MATCH_DEFAULT } from './matching';
import { leerDeCache, guardarEnCache } from '#lib/cache/metadataCache';
import { api, ApiError } from '#lib/api/client';
import { notificarRecursoCreado, notificarRecursoEditado, notificarRecursoEliminado, notificarTipoCambiado } from '#lib/sync/notificador';
import { sesion, secretosEnMemoria, type ClavesDesbloqueadas } from '#lib/state/session';
import { obtenerVinculacion, sesionRemotaVigente } from '#lib/sync/vinculacion';
import { clienteRemoto } from '#lib/sync/remoteClient';
import { obtenerPersistencia } from '#lib/sync/persistencia';

export function aadDeRecurso(resourceId: string, createdBy: string): Uint8Array {
	const aad = new Uint8Array(32);
	aad.set(uuidABytes(resourceId), 0);
	aad.set(uuidABytes(createdBy), 16);
	return aad;
}

interface RecursoCrudo {
	id: string;
	resource_type_id: string;
	resource_type_slug: string;
	metadata_ciphertext_b64: string;
	metadata_nonce_b64: string;
	created_by: string | null;
	created_at: string;
	updated_at: string;
	metadata_key_type: 'user_key' | 'shared_key';
	metadata_key_id: string | null;
	/** F-11: carpeta donde el usuario actual tiene posicionado este recurso
	 * en su propio árbol — `null`/ausente = raíz. Nunca cifrado, plano. */
	folder_id?: string | null;
	/** 2026-08-11: si el caller puede `DELETE` este recurso — ver
	 * `ResourceService::puede_borrar`. */
	puede_borrar?: boolean;
	/** 2026-10-17: DEK sellada del sobre propio, sólo en `GET /resources` del
	 * servidor. Ausente en el backend local del escritorio → se pide por
	 * recurso como antes. */
	own_sealed_dek_b64?: string;
}

/** Avance de `listarRecursos`, para la barra de progreso del vault. */
export interface AvanceCarga {
	hechos: number;
	total: number;
	/** Nombre del último recurso descifrado (ya en claro, sólo en memoria). */
	nombre?: string;
}

interface MetadataKeyCruda {
	id: string;
	public_key_x25519_b64: string;
	fingerprint: string;
	own_sealed_private_key_b64: string | null;
}

interface SecretoCrudo {
	sealed_dek_b64: string;
	secret_ciphertext_b64: string;
	secret_nonce_b64: string;
}

interface MetadataJson {
	name?: string;
	username?: string;
	uri?: string;
	/** Estrategia de matching URI↔recurso para el autofill de la extensión
	 * (spec 06 §4.2) — ausente = `host`. Cifrada junto al resto de la
	 * metadata, el servidor nunca la ve. */
	matching?: string;
	/** F-58 (`api-token`): parte pública de un par id+secreto (AWS Access Key
	 * ID, OAuth client_id), alcances y vencimiento (`YYYY-MM-DD`). Van acá,
	 * cifrados, para que el servidor nunca vea cuándo vence un token. */
	key_id?: string;
	scopes?: string;
	expires_at?: string;
}

/**
 * Módulo 5 (spec/11): `recovery_codes`/`campos_extra` extienden el modelo sin
 * migración — el secreto ya es JSON libre cifrado client-side, agregar un
 * campo nuevo no toca el backend (`resource_types` nunca valida el
 * contenido del blob). Todavía sin productor real (la detección de backup
 * codes en la extensión de navegador es Fase 2, sin arrancar) ni consumidor
 * en el flujo de editar/crear — `crearRecurso`/`editarRecurso` reconstruyen
 * el JSON sólo con `password`/`notes`/`totp_secret`, así que un recurso con
 * estos campos poblados a mano perdería el resto al editarse; wireear el
 * round-trip completo (preservar+mostrar+editar) queda para cuando la
 * extensión exista y realmente los escriba.
 */
export interface SecretoJson {
	password?: string;
	notes?: string;
	totp_secret?: string;
	/** F-58 (`api-token`): el token en sí y, si es un par, su secreto. */
	token?: string;
	token_secret?: string;
	/** F-55 (#65): clave privada OpenSSH (Ed25519/ECDSA) del recurso `ssh`,
	 * para el agente SSH de la app de escritorio. Va cifrada como el resto. */
	ssh_private_key?: string;
	recovery_codes?: string[];
	campos_extra?: Record<string, string>;
}

export interface Recurso {
	id: string;
	createdBy: string;
	nombre: string;
	usuario: string;
	uri: string;
	/** Estrategia de matching para autofill — siempre normalizada (`host` por
	 * default). La usa la extensión; el frontend web sólo la muestra/edita. */
	matching: EstrategiaMatch;
	resourceTypeSlug: string;
	metadataKeyType: 'user_key' | 'shared_key';
	/** Sólo poblado para `user_key` — ya se necesitó para descifrar la metadata, se reusa al revelar el secreto. */
	dekPropia?: Uint8Array;
	/** Sólo poblado para `shared_key` — necesaria para re-resolver esa clave al editar. */
	metadataKeyId?: string;
	/** F-30/F-07: refresco inteligente (`huboCambios`) y valor de `If-Match` al editar. */
	updated_at: string;
	/** F-11: `null` = raíz. */
	folderId: string | null;
	/** 2026-08-11: si el caller puede `DELETE /resources/{id}` — ver
	 * `ResourceService::puede_borrar` (admin del grupo dueño de la carpeta,
	 * o `owner` fuera de una carpeta de grupo). */
	puedeBorrar: boolean;
	/** F-58 (`api-token`), vacíos en los demás tipos. */
	keyId: string;
	scopes: string;
	expiresAt: string;
}

/** Secreto descifrado. En `api-token`, `password` es el token (el secreto
 * principal del recurso, el que copian "Copiar" y Ctrl+C). */
export interface SecretoAbierto {
	password: string;
	notes: string;
	totpSecret?: string;
	tokenSecret?: string;
	sshPrivateKey?: string;
}

export function secretoDesdeJson(json: SecretoJson): SecretoAbierto {
	return {
		password: json.password ?? json.token ?? '',
		notes: json.notes ?? '',
		totpSecret: json.totp_secret,
		tokenSecret: json.token_secret,
		sshPrivateKey: json.ssh_private_key
	};
}

/**
 * F-06: unsealea la clave privada de cada `metadata_key` activa a la que
 * este usuario tiene acceso — una sola llamada, reusada para todos los
 * recursos `shared_key` de la lista.
 */
function es404(err: unknown): boolean {
	return err instanceof ApiError && err.status === 404;
}

/**
 * F-48 (modos `Memory`/`NamesOnly`, spec/13 §8): cuando el envelope local de
 * `secret_envelopes` no existe (404 de `GET /resources/{id}/secret`), el
 * secreto se pide directo al servidor remoto vinculado — nunca al backend
 * local, que en estos modos deliberadamente no lo tiene. Requiere una
 * bóveda conectada (`obtenerVinculacion`); si no lo está, este código no
 * debería ejecutarse nunca (modo local-only siempre es `full`).
 */
async function secretoCompletoDesdeRemoto(resourceId: string, claves: ClavesDesbloqueadas): Promise<SecretoCrudo> {
	const email = get(sesion).email;
	if (!email) throw new Error('No hay una sesión desbloqueada.');

	const vinculacion = obtenerVinculacion(email);
	if (!vinculacion) throw new Error('Este secreto no está disponible localmente y la bóveda no está conectada a ningún servidor.');

	let sessionId: string;
	try {
		sessionId = await sesionRemotaVigente(vinculacion, claves);
	} catch {
		throw new Error('Este secreto requiere conexión — no se pudo contactar al servidor remoto.');
	}
	const remoto = clienteRemoto(vinculacion.serverUrl, sessionId);
	try {
		return await remoto.get<SecretoCrudo>(`/resources/${resourceId}/secret`);
	} catch {
		throw new Error('Este secreto requiere conexión — no se pudo contactar al servidor remoto.');
	}
}

async function cargarClavesMetadataCompartidas(claves: ClavesDesbloqueadas): Promise<Map<string, Uint8Array>> {
	const wasm = await cargarCrypto();
	const activas = await api.get<MetadataKeyCruda[]>('/metadata-keys');
	const mapa = new Map<string, Uint8Array>();
	for (const clave of activas) {
		if (!clave.own_sealed_private_key_b64) continue;
		// Una clave que no abre deja sin nombre sólo a sus recursos, no a
		// todo el vault (se omiten más abajo por `!clave`).
		try {
			mapa.set(clave.id, await claves.llavero.abrirSellado(base64ABytes(clave.own_sealed_private_key_b64)));
		} catch (err) {
			console.error(`[vault] no se pudo abrir la metadata key ${clave.id}`, err);
		}
	}
	return mapa;
}

export async function listarRecursos(claves: ClavesDesbloqueadas, alAvanzar?: (avance: AvanceCarga) => void): Promise<Recurso[]> {
	const wasm = await cargarCrypto();
	const crudos = await api.getTodo<RecursoCrudo>('/resources');
	const clavesMetadata = await cargarClavesMetadataCompartidas(claves);

	const resultado: Recurso[] = [];
	const total = crudos.length;
	for (const [i, r] of crudos.entries()) {
		// Antes de procesar cada uno: "i de total" + el último que ya salió.
		alAvanzar?.({ hechos: i, total, nombre: resultado.at(-1)?.nombre });
		if (!r.created_by) continue;

		// F-30 (07-frontend-web.md §4): evita re-pedir/desenvolver la DEK y
		// re-descifrar la metadata si ya se hizo en una carga anterior de
		// esta misma pestaña — `metadata_nonce_b64` como parte de la clave
		// de cache invalida sola si la metadata cambiara alguna vez.
		const enCache = await leerDeCache<{
			nombre: string;
			usuario: string;
			uri: string;
			matching?: string;
			keyId?: string;
			scopes?: string;
			expiresAt?: string;
			dekPropiaB64?: string;
		}>(r.id, r.metadata_nonce_b64);
		if (enCache) {
			resultado.push({
				id: r.id,
				createdBy: r.created_by,
				nombre: enCache.nombre,
				usuario: enCache.usuario,
				uri: enCache.uri,
				matching: normalizarEstrategia(enCache.matching),
				resourceTypeSlug: r.resource_type_slug,
				metadataKeyType: r.metadata_key_type,
				dekPropia: enCache.dekPropiaB64 ? base64ABytes(enCache.dekPropiaB64) : undefined,
				metadataKeyId: r.metadata_key_id ?? undefined,
				updated_at: r.updated_at,
				folderId: r.folder_id ?? null,
				puedeBorrar: r.puede_borrar ?? false,
				keyId: enCache.keyId ?? '',
				scopes: enCache.scopes ?? '',
				expiresAt: enCache.expiresAt ?? ''
			});
			continue;
		}

		const aad = aadDeRecurso(r.id, r.created_by);

		let claveMetadata: Uint8Array;
		let dekPropia: Uint8Array | undefined;
		if (r.metadata_key_type === 'shared_key' && r.metadata_key_id) {
			const clave = clavesMetadata.get(r.metadata_key_id);
			if (!clave) continue; // sin acceso a esta metadata key — no debería listarse, pero por las dudas no rompe el resto
			claveMetadata = clave;
		} else {
			// `user_key`: la DEK por-recurso es la misma clave que la metadata
			// — viene en la lista (servidor) o se pide el envelope propio.
			let sealedDekB64: string;
			if (r.own_sealed_dek_b64) {
				sealedDekB64 = r.own_sealed_dek_b64;
			} else {
				try {
					const secreto = await api.get<SecretoCrudo>(`/resources/${r.id}/secret`);
					sealedDekB64 = secreto.sealed_dek_b64;
				} catch (err) {
					if (!es404(err)) throw err;
					try {
						const dek = await api.get<{ sealed_dek_b64: string }>(`/resources/${r.id}/metadata-dek`);
						sealedDekB64 = dek.sealed_dek_b64;
					} catch {
						continue;
					}
				}
			}
			// Un sobre que no abre con esta clave (sellado para otra, dato
			// corrupto) se omite: antes tiraba y dejaba la lista entera vacía.
			try {
				dekPropia = await claves.llavero.abrirSellado(base64ABytes(sealedDekB64));
			} catch (err) {
				console.error(`[vault] no se pudo abrir el sobre del recurso ${r.id}`, err);
				continue;
			}
			claveMetadata = dekPropia;
		}

		try {
			const metadataBytes = wasm.descifrar_aead(
				claveMetadata,
				base64ABytes(r.metadata_nonce_b64),
				base64ABytes(r.metadata_ciphertext_b64),
				aad
			);
			const metadata: MetadataJson = JSON.parse(new TextDecoder().decode(metadataBytes));
			const nombre = metadata.name ?? '';
			const usuario = metadata.username ?? '';
			const uri = metadata.uri ?? '';
			const matching = normalizarEstrategia(metadata.matching);
			const keyId = metadata.key_id ?? '';
			const scopes = metadata.scopes ?? '';
			const expiresAt = metadata.expires_at ?? '';
			resultado.push({
				id: r.id,
				createdBy: r.created_by,
				nombre,
				usuario,
				uri,
				matching,
				resourceTypeSlug: r.resource_type_slug,
				metadataKeyType: r.metadata_key_type,
				dekPropia,
				metadataKeyId: r.metadata_key_id ?? undefined,
				updated_at: r.updated_at,
				folderId: r.folder_id ?? null,
				puedeBorrar: r.puede_borrar ?? false,
				keyId,
				scopes,
				expiresAt
			});
			await guardarEnCache(r.id, r.metadata_nonce_b64, {
				nombre,
				usuario,
				uri,
				matching,
				keyId,
				scopes,
				expiresAt,
				dekPropiaB64: dekPropia ? bytesABase64(dekPropia) : undefined
			});
		} catch {
			// Metadata que no descifra con la clave resuelta (dato corrupto o
			// clave equivocada) — se omite en vez de romper el resto de la
			// lista; no hay forma de mostrar un nombre para esa fila igual.
			continue;
		}
	}
	alAvanzar?.({ hechos: total, total, nombre: resultado.at(-1)?.nombre });
	return resultado;
}

const PUERTOS_DEFAULT: Record<string, number> = {
	ssh: 22,
	ftp: 21,
	telnet: 23,
	vnc: 5900,
	rdp: 3389,
	postgresql: 5432,
	mysql: 3306,
	mongodb: 27017
};

/** F-49 (Conectar desde la GUI): mismo parseo que `infoConexion`/
 * `comandoDeConexion`, pero devolviendo `puerto` siempre resuelto (con el
 * default del protocolo aplicado) — lo que necesita `conectar()` para
 * armar el comando real, a diferencia del string de display de
 * `comandoDeConexion`. */
export function resolverHostPuerto(recurso: Pick<Recurso, 'resourceTypeSlug' | 'uri'>): { host: string; puerto: number } | null {
	const slug = recurso.resourceTypeSlug;
	if (!recurso.uri || !(slug in PUERTOS_DEFAULT)) return null;
	const { host, puerto } = parsearHostPuerto(recurso.uri);
	return { host, puerto: puerto ?? PUERTOS_DEFAULT[slug] };
}

/** Separa `host` y `puerto` de un `uri` como los que ya guarda un recurso
 * FTP/SSH/VNC/Telnet — acepta `host`, `host:puerto` o `esquema://host:puerto`
 * (los tres formatos que ya circulan, el campo del formulario es texto
 * libre). `undefined` de puerto = usar el default del protocolo. */
function parsearHostPuerto(uri: string): { host: string; puerto?: number } {
	const sinEsquema = uri.replace(/^[a-z]+:\/\//i, '').trim();
	const idx = sinEsquema.lastIndexOf(':');
	if (idx === -1) return { host: sinEsquema };
	const resto = sinEsquema.slice(idx + 1);
	const puerto = Number(resto);
	if (!resto || !Number.isInteger(puerto)) return { host: sinEsquema };
	return { host: sinEsquema.slice(0, idx), puerto };
}

/** Protocolo + puerto resuelto (con el default aplicado) para el header de
 * conexión estilo Termius en el panel de detalle — `null` para tipos sin
 * comando de conexión asociado. */
export function infoConexion(
	recurso: Pick<Recurso, 'resourceTypeSlug' | 'uri'>
): { protocolo: string; puerto: number } | null {
	const slug = recurso.resourceTypeSlug;
	if (!recurso.uri || !(slug in PUERTOS_DEFAULT)) return null;
	const { puerto } = parsearHostPuerto(recurso.uri);
	return { protocolo: slug.toUpperCase(), puerto: puerto ?? PUERTOS_DEFAULT[slug] };
}

/** URL para un `<a href>` a partir del `uri` de un recurso, o `null` si no es
 * http(s): un recurso compartido o importado con `javascript:…` o `data:…`
 * no tiene que poder volverse un link clickeable (la CSP lo bloquearía,
 * pero no es la única barrera). Sin esquema se asume `https://`. */
export function urlSegura(uri: string): string | null {
	const valor = uri.trim();
	if (!valor) return null;
	if (/^https?:\/\//i.test(valor)) return valor;
	if (/^[a-z][a-z0-9+.-]*:/i.test(valor) && !/^[^:/]+:\d+(\/|$)/.test(valor)) return null;
	return `https://${valor}`;
}

/** El comando se copia para pegarlo en una terminal, y el recurso puede venir
 * compartido o importado: usuario y host sólo pueden tener caracteres que no
 * cambien su significado (sin `;`, `&`, `|`, `$`, comillas, espacios…) ni
 * empezar con `-`, que se leería como una opción (`-oProxyCommand=…`). Si no
 * cumplen, no se ofrece comando. */
const HOST_SEGURO = /^[A-Za-z0-9._%\-[\]:]+$/;
const USUARIO_SEGURO = /^[A-Za-z0-9._%+@\-]+$/;
function seguroParaComando(valor: string, patron: RegExp): boolean {
	return patron.test(valor) && !valor.startsWith('-');
}

/** Comando/URI listo para copiar y pegar en una terminal o cliente real —
 * pedido explícito de uso real (2026-08-11): "cuando agrego un ssh o un
 * telnet, ftp debería aparecerme el comando". `null` si el tipo de recurso
 * no tiene un comando de conexión asociado (ej. login-password). */
export function comandoDeConexion(recurso: Pick<Recurso, 'resourceTypeSlug' | 'usuario' | 'uri'>): string | null {
	const slug = recurso.resourceTypeSlug;
	if (!recurso.uri || !(slug in PUERTOS_DEFAULT)) return null;
	const { host, puerto } = parsearHostPuerto(recurso.uri);
	if (!seguroParaComando(host, HOST_SEGURO) || (recurso.usuario && !seguroParaComando(recurso.usuario, USUARIO_SEGURO))) {
		return null;
	}
	const puertoDefault = PUERTOS_DEFAULT[slug];
	const puertoNoDefault = puerto !== undefined && puerto !== puertoDefault ? puerto : undefined;
	const arroba = recurso.usuario ? `${recurso.usuario}@` : '';

	switch (slug) {
		case 'ssh':
			return `ssh ${arroba}${host}${puertoNoDefault ? ` -p ${puertoNoDefault}` : ''}`;
		case 'telnet':
			// El comando `telnet` no toma usuario — se pide al conectar.
			return `telnet ${host}${puertoNoDefault ? ` ${puertoNoDefault}` : ''}`;
		case 'ftp':
			return `ftp://${arroba}${host}${puertoNoDefault ? `:${puertoNoDefault}` : ''}`;
		case 'vnc':
			return `vnc://${arroba}${host}${puertoNoDefault ? `:${puertoNoDefault}` : ''}`;
		case 'rdp':
			return `mstsc /v:${host}${puertoNoDefault ? `:${puertoNoDefault}` : ''}`;
		case 'postgresql':
			return `psql -h ${host} -p ${puerto ?? puertoDefault}${recurso.usuario ? ` -U ${recurso.usuario}` : ''}`;
		case 'mysql':
			return `mysql -h ${host} -P ${puerto ?? puertoDefault}${recurso.usuario ? ` -u ${recurso.usuario}` : ''} -p`;
		case 'mongodb':
			return `mongosh "mongodb://${arroba}${host}:${puerto ?? puertoDefault}/"`;
		default:
			return null;
	}
}

export async function verSecreto(
	recurso: Recurso,
	claves: ClavesDesbloqueadas
): Promise<SecretoAbierto> {
	const wasm = await cargarCrypto();

	let secreto: SecretoCrudo;
	try {
		secreto = await api.get<SecretoCrudo>(`/resources/${recurso.id}/secret`);
	} catch (err) {
		if (!es404(err)) throw err;
		// F-48: sin envelope local — modos `Memory`/`NamesOnly` (spec/13 §8).
		const modo = await obtenerPersistencia();
		if (modo === 'memory') {
			const cache = get(secretosEnMemoria);
			const enCache = cache[recurso.id];
			if (enCache) return { ...enCache };
		}

		secreto = await secretoCompletoDesdeRemoto(recurso.id, claves);
		const dekRemota = await claves.llavero.abrirSellado(base64ABytes(secreto.sealed_dek_b64));
		const aadRemota = aadDeRecurso(recurso.id, recurso.createdBy);
		const bytesRemotos = wasm.descifrar_aead(
			dekRemota,
			base64ABytes(secreto.secret_nonce_b64),
			base64ABytes(secreto.secret_ciphertext_b64),
			aadRemota
		);
		const jsonRemoto: SecretoJson = JSON.parse(new TextDecoder().decode(bytesRemotos));
		const resultado = secretoDesdeJson(jsonRemoto);

		// `NamesOnly` nunca cachea — se vuelve a pedir en cada reveal, tal
		// como pide spec/13 §8 ("ni en RAM más allá del uso").
		if (modo === 'memory') {
			secretosEnMemoria.update((actual) => ({ ...actual, [recurso.id]: resultado }));
		}
		return resultado;
	}

	// Siempre la DEK del sobre recién pedido, nunca `recurso.dekPropia` (la de
	// cuando se cargó la lista): si la clave se editó después en otro
	// dispositivo, cada edición trae DEK nueva y la vieja ya no abre el secreto
	// («No se pudo abrir el secreto», bug 2026-10-18).
	const dek = await claves.llavero.abrirSellado(base64ABytes(secreto.sealed_dek_b64));
	const aad = aadDeRecurso(recurso.id, recurso.createdBy);
	const bytes = wasm.descifrar_aead(
		dek,
		base64ABytes(secreto.secret_nonce_b64),
		base64ABytes(secreto.secret_ciphertext_b64),
		aad
	);
	const json: SecretoJson = JSON.parse(new TextDecoder().decode(bytes));
	return secretoDesdeJson(json);
}

/** `DELETE /resources/{id}` (2026-08-11, endpoint nuevo) — ver
 * `ResourceService::eliminar` para la regla de autorización real; el
 * frontend sólo muestra el botón cuando `recurso.puedeBorrar` es `true`. */
export async function eliminarRecurso(resourceId: string): Promise<void> {
	await api.delete(`/resources/${resourceId}`);
	notificarRecursoEliminado(resourceId);
}

/** `POST /resources/{id}/leave` (2026-08-13, endpoint nuevo) — para alguien
 * a quien le compartieron el recurso (no dueño, `puedeBorrar` en `false`):
 * saca su propio acceso directo sin tocar el recurso del dueño. Si el
 * acceso viene sólo por un grupo, el backend rechaza con un mensaje real
 * explicando eso — ver `ResourceService::salir`. */
export async function salirDeRecurso(resourceId: string): Promise<void> {
	await api.post<void>(`/resources/${resourceId}/leave`);
}

/** F-07: FTP/SSH/VNC/Telnet reusan el mismo shape que login-password
 * (host:puerto en `uri`) — sólo cambia el `resource_type_slug` para
 * categorizar/mostrar un ícono distinto y armar el comando de conexión
 * copiable (`comandoDeConexion`), sin autenticación por clave SSH todavía. */
export type TipoRecurso = 'login-password' | 'ftp' | 'ssh' | 'vnc' | 'telnet' | 'rdp' | 'postgresql' | 'mysql' | 'mongodb' | 'api-token';

export const TIPOS_RECURSO: TipoRecurso[] = ['login-password', 'ftp', 'ssh', 'vnc', 'telnet', 'rdp', 'postgresql', 'mysql', 'mongodb', 'api-token'];

export interface NuevoRecurso {
	/** Sólo relevante para `crearRecurso` — `editarRecurso` reusa este mismo
	 * tipo pero nunca cambia el `resource_type_id` de un recurso existente,
	 * así que ahí no hace falta pasarlo. */
	tipo?: TipoRecurso;
	nombre: string;
	usuario: string;
	uri: string;
	password: string;
	notas: string;
	totpSecretBase32?: string;
	/** Estrategia de matching para autofill (spec 06 §4.2). Omitida = `host`.
	 * En `editarRecurso`, omitirla preserva la que ya tenía el recurso. */
	matching?: EstrategiaMatch;
	/** F-58 (`api-token`): en ese tipo `password` es el token. */
	keyId?: string;
	scopes?: string;
	expiresAt?: string;
	tokenSecret?: string;
	/** F-55 (#65): clave privada OpenSSH (tipo `ssh`). */
	sshPrivateKey?: string;
}

/** Arma metadata y secreto en claro según el tipo. `api-token` guarda el
 * token en `token` (no en `password`) y suma sus campos propios; los vacíos
 * no se guardan, para no agrandar el blob cifrado. */
function construirContenido(tipo: string, datos: NuevoRecurso): { metadata: MetadataJson; secreto: SecretoJson } {
	const metadata: MetadataJson = { name: datos.nombre, username: datos.usuario, uri: datos.uri };
	if (tipo !== 'api-token') {
		const secreto: SecretoJson = { password: datos.password, notes: datos.notas };
		if (datos.totpSecretBase32) secreto.totp_secret = datos.totpSecretBase32;
		if (tipo === 'ssh' && datos.sshPrivateKey?.trim()) secreto.ssh_private_key = datos.sshPrivateKey.trim() + String.fromCharCode(10);
		return { metadata, secreto };
	}
	if (datos.keyId) metadata.key_id = datos.keyId;
	if (datos.scopes) metadata.scopes = datos.scopes;
	if (datos.expiresAt) metadata.expires_at = datos.expiresAt;
	const secreto: SecretoJson = { token: datos.password, notes: datos.notas };
	if (datos.tokenSecret) secreto.token_secret = datos.tokenSecret;
	return { metadata, secreto };
}

/**
 * Hallazgo real de uso 2026-08-10: esto creaba `user_key` siempre —
 * el botón de "Compartir" (`metadataKeyType === 'shared_key'`) nunca
 * aparecía para ningún recurso creado desde el Vault, así que nadie podía
 * compartir nada con otro usuario (sólo "Compartir externo" quedaba
 * visible). El bloqueo original ("falta un selector de usuarios en el
 * panel admin") ya no existe — F-29 (`GET /admin/users`) está desde hace
 * rato. Ahora usa la primera `metadata_key` activa a la que el usuario
 * actual ya tiene acceso (`GET /metadata-keys`, mismo lookup que ya hace
 * `editarRecurso`) si existe alguna; si no hay ninguna todavía (instancia
 * nueva sin que un admin haya creado la primera), cae a `user_key` como
 * antes — nunca rompe la creación por falta de una key.
 */
export async function crearRecurso(datos: NuevoRecurso, claves: ClavesDesbloqueadas, userId: string): Promise<void> {
	const wasm = await cargarCrypto();
	const resourceId = crypto.randomUUID();
	const aad = aadDeRecurso(resourceId, userId);
	const dek = wasm.generar_dek();

	const clavesMetadata = await cargarClavesMetadataCompartidas(claves);
	const primeraEntrada = clavesMetadata.entries().next();
	const metadataKeyId = primeraEntrada.done ? null : primeraEntrada.value[0];
	const claveMetadata = primeraEntrada.done ? dek : primeraEntrada.value[1];

	const { metadata, secreto: secretoJson } = construirContenido(datos.tipo ?? 'login-password', datos);
	// Sólo se guarda `matching` si no es el default — metadata mínima, y un
	// recurso viejo sin el campo sigue comportándose igual.
	if (datos.matching && datos.matching !== ESTRATEGIA_MATCH_DEFAULT) metadata.matching = datos.matching;

	const metadataCifrada = wasm.cifrar_aead(claveMetadata, new TextEncoder().encode(JSON.stringify(metadata)), aad);
	const secretoCifrado = wasm.cifrar_aead(dek, new TextEncoder().encode(JSON.stringify(secretoJson)), aad);
	const sealedDek = wasm.sellar_para(claves.x25519Public, dek);

	const cuerpo = {
		id: resourceId,
		resource_type_slug:
			(datos.tipo ?? 'login-password') === 'login-password' && datos.totpSecretBase32
				? 'login-password-totp'
				: (datos.tipo ?? 'login-password'),
		metadata_ciphertext_b64: bytesABase64(metadataCifrada.ciphertext),
		metadata_nonce_b64: bytesABase64(metadataCifrada.nonce),
		sealed_dek_b64: bytesABase64(sealedDek),
		secret_ciphertext_b64: bytesABase64(secretoCifrado.ciphertext),
		secret_nonce_b64: bytesABase64(secretoCifrado.nonce),
		...(metadataKeyId ? { metadata_key_id: metadataKeyId } : {})
	};
	await api.post('/resources', cuerpo);

	// F-47: réplica al servidor remoto si la bóveda está conectada — nunca
	// para un recurso `shared_key` (sólo tiene sentido en modo equipo, no
	// en un vínculo 1:1 con otro servidor).
	if (!metadataKeyId) notificarRecursoCreado(cuerpo);
}

/**
 * F-07: edita un recurso ya creado — re-sella una DEK nueva para **todos**
 * los destinatarios actuales (`GET .../recipients`, mismo dato que ya
 * resuelve `compartirRecurso` para uno nuevo), nunca sólo para el editor.
 * Concurrencia optimista real: `If-Match` lleva el `updated_at` que el
 * caller vio en su último `GET` — si otra edición ya corrió antes, el
 * servidor responde `409` (mapeado a `ApiError`) sin aplicar nada, y el
 * caller decide si reintenta sobre el estado nuevo.
 *
 * `shared_key`: la metadata se re-cifra con la clave simétrica de la
 * `metadata_key` compartida (`recurso.metadataKeyId`, poblada por
 * `listarRecursos`), nunca con la DEK nueva del recurso — esa DEK nueva
 * sigue siendo sólo para el secreto, igual que en un recurso `user_key`.
 */
/** Saca un secreto del caché del modo «sólo memoria» (F-48). Se llama cuando
 * el recurso cambia (edición local, o el sync trajo otra versión): si no,
 * revelarlo devolvía la contraseña vieja hasta reiniciar (2026-10-18). */
export function olvidarSecretoEnMemoria(resourceId: string): void {
	secretosEnMemoria.update((actual) => {
		if (!(resourceId in actual)) return actual;
		const { [resourceId]: _, ...resto } = actual;
		return resto;
	});
}

export async function editarRecurso(
	recurso: Recurso,
	datos: NuevoRecurso,
	claves: ClavesDesbloqueadas
): Promise<Recurso> {
	const wasm = await cargarCrypto();
	const aad = aadDeRecurso(recurso.id, recurso.createdBy);
	const dek = wasm.generar_dek();

	let claveMetadata = dek;
	if (recurso.metadataKeyType === 'shared_key') {
		if (!recurso.metadataKeyId) throw new Error('Falta la clave de metadata compartida de este recurso.');
		const clavesMetadata = await cargarClavesMetadataCompartidas(claves);
		const clave = clavesMetadata.get(recurso.metadataKeyId);
		if (!clave) throw new Error('No tenés acceso a la clave de metadata compartida de este recurso.');
		claveMetadata = clave;
	}

	const { metadata, secreto: secretoJson } = construirContenido(recurso.resourceTypeSlug, datos);
	// Preserva la estrategia del recurso si el editor no la cambió — sin esto,
	// editar cualquier otro campo borraría un `exact`/`base_domain`/`never`
	// elegido antes (mismo cuidado que el resto de campos reconstruidos).
	const matching = datos.matching ?? recurso.matching;
	if (matching !== ESTRATEGIA_MATCH_DEFAULT) metadata.matching = matching;

	const metadataCifrada = wasm.cifrar_aead(claveMetadata, new TextEncoder().encode(JSON.stringify(metadata)), aad);
	const secretoCifrado = wasm.cifrar_aead(dek, new TextEncoder().encode(JSON.stringify(secretoJson)), aad);

	const destinatarios = await api.get<{ user_id: string; public_key_x25519_b64: string }[]>(
		`/resources/${recurso.id}/recipients`
	);
	const envelopes = destinatarios.map((d) => ({
		recipient_user_id: d.user_id,
		sealed_dek_b64: bytesABase64(wasm.sellar_para(base64ABytes(d.public_key_x25519_b64), dek)),
		secret_ciphertext_b64: bytesABase64(secretoCifrado.ciphertext),
		secret_nonce_b64: bytesABase64(secretoCifrado.nonce)
	}));

	const cuerpoEdicion = {
		metadata_ciphertext_b64: bytesABase64(metadataCifrada.ciphertext),
		metadata_nonce_b64: bytesABase64(metadataCifrada.nonce),
		envelopes
	};
	const actualizado = await api.put<{ updated_at: string }>(`/resources/${recurso.id}`, cuerpoEdicion, {
		'If-Match': recurso.updated_at
	});

	// F-47: réplica al servidor remoto si la bóveda está conectada — nunca
	// para `shared_key` (mismo criterio que `crearRecurso`). `cuerpoParaCrear`
	// es el fallback si el servidor remoto todavía no tiene este recurso
	// (ver `notificador.ts::notificarRecursoEditado`); en modo escritorio
	// `envelopes` siempre tiene exactamente 1 fila (el propio usuario).
	if (recurso.metadataKeyType === 'user_key' && envelopes.length === 1) {
		notificarRecursoEditado(recurso.id, cuerpoEdicion, {
			id: recurso.id,
			resource_type_slug: recurso.resourceTypeSlug,
			metadata_ciphertext_b64: cuerpoEdicion.metadata_ciphertext_b64,
			metadata_nonce_b64: cuerpoEdicion.metadata_nonce_b64,
			sealed_dek_b64: envelopes[0].sealed_dek_b64,
			secret_ciphertext_b64: envelopes[0].secret_ciphertext_b64,
			secret_nonce_b64: envelopes[0].secret_nonce_b64
		});
	}

	// La versión cacheada (modo «sólo memoria») ya no es la vigente.
	olvidarSecretoEnMemoria(recurso.id);

	return {
		...recurso,
		nombre: datos.nombre,
		usuario: datos.usuario,
		uri: datos.uri,
		matching,
		keyId: metadata.key_id ?? '',
		scopes: metadata.scopes ?? '',
		expiresAt: metadata.expires_at ?? '',
		dekPropia: recurso.metadataKeyType === 'user_key' ? dek : recurso.dekPropia,
		updated_at: actualizado.updated_at
	};
}

/** Grupo de tipos con el MISMO `json_schema` en el backend
 * (`{metadata: [name,username,uri], secret: [password,notes]}`) — el único
 * grupo entre el que `PUT /resources/{id}/type` permite cambiar, porque no
 * toca metadata/secreto (ver `ResourceService::cambiar_tipo`). Deliberadamente
 * sin `login-password-totp` (tiene un campo extra, `totp_secret`, que un
 * cambio ciego de tipo perdería de vista). */
export const TIPOS_INTERCAMBIABLES: TipoRecurso[] = ['login-password', 'ssh', 'ftp', 'telnet', 'vnc', 'rdp', 'postgresql', 'mysql', 'mongodb'];

/** 2026-09-17, pedido explícito del usuario: recursos ssh/ftp/etc. creados o
 * importados antes de tipearse bien quedaron como `login-password`
 * genérico, sin forma de corregirlo. Sin cripto de por medio — es sólo un
 * campo de categorización en el servidor, ver `TIPOS_INTERCAMBIABLES`. */
export async function cambiarTipoRecurso(resourceId: string, nuevoTipo: TipoRecurso): Promise<void> {
	await api.put(`/resources/${resourceId}/type`, { resource_type_slug: nuevoTipo });
	// #135: réplica al servidor si la bóveda está conectada (no-op si no).
	notificarTipoCambiado(resourceId, nuevoTipo);
}

/**
 * F-12: re-sella el secreto de un recurso ya compartido con un grupo para
 * un miembro nuevo — mismo criterio criptográfico que `compartirRecurso`
 * (misma DEK, nonce fresco, la metadata de un recurso `shared_key` no
 * necesita re-sellado propio porque cualquiera con la `metadata_key` ya la
 * descifra). Requiere que quien llama ya tenga su propio `secret_envelope`
 * en ese recurso — si no, falla explícito (nadie puede extender acceso a
 * un secreto que no puede leer, restricción zero-knowledge real, no un
 * bug).
 */
export async function resellarSecretoParaGrupo(
	resourceId: string,
	claves: ClavesDesbloqueadas,
	publicKeyDestinatarioB64: string
): Promise<{ resource_id: string; sealed_dek_b64: string; secret_ciphertext_b64: string; secret_nonce_b64: string }> {
	const wasm = await cargarCrypto();
	const recurso = await api.get<{ created_by: string | null }>(`/resources/${resourceId}`);
	if (!recurso.created_by) throw new Error(`recurso ${resourceId} sin created_by`);
	const aad = aadDeRecurso(resourceId, recurso.created_by);

	const secreto = await api.get<SecretoCrudo>(`/resources/${resourceId}/secret`);
	const dek = await claves.llavero.abrirSellado(base64ABytes(secreto.sealed_dek_b64));
	const bytes = wasm.descifrar_aead(
		dek,
		base64ABytes(secreto.secret_nonce_b64),
		base64ABytes(secreto.secret_ciphertext_b64),
		aad
	);
	const reCifrado = wasm.cifrar_aead(dek, bytes, aad);
	const sealedDek = wasm.sellar_para(base64ABytes(publicKeyDestinatarioB64), dek);

	return {
		resource_id: resourceId,
		sealed_dek_b64: bytesABase64(sealedDek),
		secret_ciphertext_b64: bytesABase64(reCifrado.ciphertext),
		secret_nonce_b64: bytesABase64(reCifrado.nonce)
	};
}

export interface DestinatarioLote {
	userId: string;
	publicKeyX25519B64: string;
}

export interface ResultadoItemLote {
	resource_id: string;
	recipient_user_id: string;
	error: string | null;
}

/**
 * Módulo 3 (compartir en lote): N recursos × M destinatarios en una sola
 * llamada de red — cada par reusa exactamente `resellarSecretoParaGrupo`
 * (mismo sellado asimétrico barato de siempre, nada nuevo del lado cripto),
 * el backend sólo agrupa el loop. Tolerante a fallos parciales: un ítem que
 * el servidor rechace (ej. sin permiso Owner sobre ese recurso puntual) no
 * aborta el resto, viene reflejado en `resultados`.
 */
export async function compartirRecursosEnLote(
	resourceIds: string[],
	destinatarios: DestinatarioLote[],
	claves: ClavesDesbloqueadas,
	level: 'read' | 'update' | 'owner' = 'read'
): Promise<ResultadoItemLote[]> {
	const items = [];
	for (const resourceId of resourceIds) {
		for (const destinatario of destinatarios) {
			const resellado = await resellarSecretoParaGrupo(resourceId, claves, destinatario.publicKeyX25519B64);
			items.push({
				resource_id: resellado.resource_id,
				recipient_user_id: destinatario.userId,
				sealed_dek_b64: resellado.sealed_dek_b64,
				secret_ciphertext_b64: resellado.secret_ciphertext_b64,
				secret_nonce_b64: resellado.secret_nonce_b64,
				level
			});
		}
	}
	const resp = await api.post<{ resultados: ResultadoItemLote[] }>('/resources/share-bulk', { items });
	return resp.resultados;
}

export interface UsuarioBusqueda {
	userId: string;
	email: string;
	displayName: string;
	publicKeyX25519B64: string;
	hasAvatar: boolean;
}

/** Buscador en vivo del modal de compartir — mínimo 2 caracteres, hasta 10 resultados. */
export async function buscarUsuarios(q: string): Promise<UsuarioBusqueda[]> {
	if (q.trim().length < 2) return [];
	const crudos = await api.get<
		{ user_id: string; email: string; display_name: string; public_key_x25519_b64: string; has_avatar: boolean }[]
	>(`/users/search?q=${encodeURIComponent(q.trim())}`);
	return crudos.map((u) => ({
		userId: u.user_id,
		email: u.email,
		displayName: u.display_name,
		publicKeyX25519B64: u.public_key_x25519_b64,
		hasAvatar: u.has_avatar
	}));
}

/**
 * F-11: funciona igual para `user_key` y `shared_key` (2026-08-11) — la DEK
 * que se resella para el destinatario acá es la misma que cifra la
 * metadata en un recurso `user_key`, así que el destinatario nuevo la
 * descifra sin problema. El backend ya no distingue por tipo.
 */
export async function compartirRecursoConDestinatario(
	recurso: Recurso,
	userId: string,
	publicKeyX25519B64: string,
	claves: ClavesDesbloqueadas,
	level: 'read' | 'update' | 'owner' = 'read'
): Promise<void> {
	const wasm = await cargarCrypto();
	const secreto = await api.get<SecretoCrudo>(`/resources/${recurso.id}/secret`);
	// Siempre la DEK del sobre recién pedido, nunca `recurso.dekPropia` (la de
	// cuando se cargó la lista): si la clave se editó después en otro
	// dispositivo, cada edición trae DEK nueva y la vieja ya no abre el secreto
	// («No se pudo abrir el secreto», bug 2026-10-18).
	const dek = await claves.llavero.abrirSellado(base64ABytes(secreto.sealed_dek_b64));
	const aad = aadDeRecurso(recurso.id, recurso.createdBy);
	const bytes = wasm.descifrar_aead(
		dek,
		base64ABytes(secreto.secret_nonce_b64),
		base64ABytes(secreto.secret_ciphertext_b64),
		aad
	);

	// Nonce propio para el destinatario nuevo (`secret_envelopes` guarda un
	// ciphertext por fila, no reusa el nonce ajeno) — misma DEK, se vuelve a
	// cifrar el mismo plaintext con un nonce fresco.
	const reCifrado = wasm.cifrar_aead(dek, bytes, aad);
	const sealedDekDestinatario = wasm.sellar_para(base64ABytes(publicKeyX25519B64), dek);

	await api.post(`/resources/${recurso.id}/share`, {
		recipient_user_id: userId,
		sealed_dek_b64: bytesABase64(sealedDekDestinatario),
		secret_ciphertext_b64: bytesABase64(reCifrado.ciphertext),
		secret_nonce_b64: bytesABase64(reCifrado.nonce),
		level
	});
}

/** Wrapper por email — usado por el modal viejo, se mantiene por compatibilidad con `compartirRecursosEnLote`. */
export async function compartirRecurso(recurso: Recurso, emailDestinatario: string, claves: ClavesDesbloqueadas): Promise<void> {
	const destinatario = await api.get<{ user_id: string; public_key_x25519_b64: string }>(
		`/users/${encodeURIComponent(emailDestinatario)}/public-key`
	);
	await compartirRecursoConDestinatario(recurso, destinatario.user_id, destinatario.public_key_x25519_b64, claves);
}

export interface PermisoGrantee {
	granteeType: 'user' | 'group';
	granteeId: string;
	level: 'read' | 'update' | 'owner';
	/** Email (usuario) o nombre (grupo) — sólo para mostrar. */
	label: string | null;
}

/** Hallazgo real de uso: no había forma de ver/administrar quién tenía acceso a un recurso, sólo de agregar uno nuevo a ciegas. */
export async function listarPermisos(resourceId: string): Promise<PermisoGrantee[]> {
	const crudos = await api.get<{ grantee_type: string; grantee_id: string; level: string; label: string | null }[]>(
		`/resources/${resourceId}/permissions`
	);
	return crudos.map((g) => ({
		granteeType: g.grantee_type as 'user' | 'group',
		granteeId: g.grantee_id,
		level: g.level as 'read' | 'update' | 'owner',
		label: g.label
	}));
}

export async function cambiarNivelPermiso(
	resourceId: string,
	granteeType: string,
	granteeId: string,
	level: 'read' | 'update' | 'owner'
): Promise<void> {
	await api.put(`/resources/${resourceId}/permissions/${granteeType}/${granteeId}`, { level });
}

export async function revocarPermiso(resourceId: string, granteeType: string, granteeId: string): Promise<void> {
	await api.delete(`/resources/${resourceId}/permissions/${granteeType}/${granteeId}`);
}
