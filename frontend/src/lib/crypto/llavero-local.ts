// Autor: Athan Espinoza

// F-50: desbloqueo con Windows Hello. La passphrase se envuelve localmente
// (nunca viaja al servidor) con una clave que NO se guarda en ningún lado: se
// deriva de la firma que Windows hace de un desafío con una clave del usuario,
// y para firmar pide huella, cara o PIN (`src-tauri/src/hello.rs`). En disco
// sólo quedan el desafío y el texto cifrado, inútiles sin pasar por Windows
// Hello. Fuera de Windows (o sin Hello configurado) queda apagado.
//
// La versión anterior dejaba la clave en el almacén de credenciales, que
// cualquier programa del usuario puede leer sin ninguna verificación: lo que
// haya quedado de ella se borra (`retirarLlaveroViejo`).

import { cargarCrypto } from './wasm';
import { bytesABase64, base64ABytes } from './b64';
import { eliminarEnvolturaLlavero } from '#lib/tauri/llavero';
import { enModoEscritorio } from '#lib/tauri/conectar';

interface BlobEnvuelto {
	version: 2;
	desafioB64: string;
	cipherB64: string;
	nonceB64: string;
}

const PREFIJO = 'ellkan:llavero-local:';

function claveStorage(email: string): string {
	return `${PREFIJO}${email}`;
}

function aad(email: string): Uint8Array {
	return new TextEncoder().encode(`llavero-local:${email}`);
}

function leerBlob(email: string): BlobEnvuelto | null {
	const crudo = localStorage.getItem(claveStorage(email));
	if (!crudo) return null;
	try {
		const blob = JSON.parse(crudo) as BlobEnvuelto;
		return blob.version === 2 ? blob : null;
	} catch {
		return null;
	}
}

async function invocar<T>(comando: string, args?: Record<string, unknown>): Promise<T> {
	const { invoke } = await import('@tauri-apps/api/core');
	return invoke<T>(comando, args);
}

/** Pide Windows Hello y devuelve la clave de 32 bytes derivada de la firma. */
async function claveDeHello(email: string, desafioB64: string, crear: boolean): Promise<Uint8Array> {
	const firmaB64 = await invocar<string>('hello_firmar', { cuenta: email, desafioB64, crear });
	const firma = base64ABytes(firmaB64);
	const clave = new Uint8Array(await crypto.subtle.digest('SHA-256', firma as BufferSource));
	firma.fill(0);
	return clave;
}

/** ¿Este equipo tiene Windows Hello configurado? */
export async function disponible(): Promise<boolean> {
	if (!enModoEscritorio()) return false;
	return invocar<boolean>('hello_disponible').catch(() => false);
}

/** `true` si hay una passphrase envuelta guardada para este email. */
export function estaActivo(email: string): boolean {
	return enModoEscritorio() && leerBlob(email) !== null;
}

/** Envuelve la passphrase (ya verificada por el caller). Pide Windows Hello. */
export async function activar(email: string, passphrase: string): Promise<void> {
	const wasm = await cargarCrypto();
	const desafioB64 = bytesABase64(crypto.getRandomValues(new Uint8Array(32)));
	const clave = await claveDeHello(email, desafioB64, true);
	const cifrado = wasm.cifrar_aead(clave, new TextEncoder().encode(passphrase), aad(email));
	clave.fill(0);
	const blob: BlobEnvuelto = {
		version: 2,
		desafioB64,
		cipherB64: bytesABase64(cifrado.ciphertext),
		nonceB64: bytesABase64(cifrado.nonce)
	};
	localStorage.setItem(claveStorage(email), JSON.stringify(blob));
}

export async function desactivar(email: string): Promise<void> {
	localStorage.removeItem(claveStorage(email));
	if (!enModoEscritorio()) return;
	await invocar('hello_borrar', { cuenta: email }).catch(() => {});
	await eliminarEnvolturaLlavero(email);
}

/**
 * Pide Windows Hello y devuelve la passphrase. `null` si no está activo o la
 * verificación falló o se canceló: el caller pide la passphrase normal.
 */
export async function desbloquear(email: string): Promise<string | null> {
	const blob = leerBlob(email);
	if (!blob) return null;
	try {
		const clave = await claveDeHello(email, blob.desafioB64, false);
		const wasm = await cargarCrypto();
		const bytes = wasm.descifrar_aead(clave, base64ABytes(blob.nonceB64), base64ABytes(blob.cipherB64), aad(email));
		clave.fill(0);
		return new TextDecoder().decode(bytes);
	} catch {
		return null;
	}
}

/** Borra los envoltorios sin Windows Hello de versiones anteriores, con su
 * clave en el almacén de credenciales. Se llama una vez al arrancar. */
export async function retirarLlaveroViejo(): Promise<void> {
	if (!enModoEscritorio()) return;
	const viejos: string[] = [];
	for (let i = 0; i < localStorage.length; i++) {
		const k = localStorage.key(i);
		if (k?.startsWith(PREFIJO) && !leerBlob(k.slice(PREFIJO.length))) viejos.push(k.slice(PREFIJO.length));
	}
	for (const email of viejos) {
		localStorage.removeItem(claveStorage(email));
		await eliminarEnvolturaLlavero(email);
	}
}
