// Autor: Athan Espinoza

// Código TOTP (RFC 6238: HMAC-SHA1, 6 dígitos, 30 s) a partir de la clave
// guardada en el recurso. Lo usan el service worker y el popup; la clave
// (semilla) nunca se entrega a un content script, sólo el código.

const ALFABETO = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Base32 → bytes. Acepta minúsculas, espacios, guiones, `=` y una URI
 * `otpauth://`. `null` si no es una clave utilizable con estos parámetros. */
function clave(secreto: string): Uint8Array<ArrayBuffer> | null {
	let texto = secreto.trim();
	if (/^otpauth:\/\/totp\//i.test(texto)) {
		const q = new URLSearchParams(texto.slice(texto.indexOf('?') + 1));
		// Otros parámetros darían un código equivocado: mejor no dar ninguno.
		if ((q.get('digits') ?? '6') !== '6' || (q.get('period') ?? '30') !== '30') return null;
		if ((q.get('algorithm') ?? 'SHA1').toUpperCase() !== 'SHA1') return null;
		texto = q.get('secret') ?? '';
	}
	texto = texto.replace(/[\s=-]/g, '').toUpperCase();
	if (!/^[A-Z2-7]+$/.test(texto)) return null;

	const bytes: number[] = [];
	let acumulado = 0;
	let bits = 0;
	for (const c of texto) {
		acumulado = ((acumulado << 5) | ALFABETO.indexOf(c)) & 0xfff;
		bits += 5;
		if (bits >= 8) {
			bits -= 8;
			bytes.push((acumulado >> bits) & 0xff);
		}
	}
	return bytes.length ? new Uint8Array(bytes) : null;
}

export async function codigoTotp(secreto: string, ahoraMs = Date.now()): Promise<string | null> {
	const bytes = clave(secreto);
	if (!bytes) return null;
	const contador = new DataView(new ArrayBuffer(8));
	contador.setBigUint64(0, BigInt(Math.floor(ahoraMs / 30_000)));
	const hmac = await crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
	const hash = new DataView(await crypto.subtle.sign('HMAC', hmac, contador.buffer));
	const desplazamiento = hash.getUint8(hash.byteLength - 1) & 0x0f;
	const codigo = (hash.getUint32(desplazamiento) & 0x7fffffff) % 1_000_000;
	return String(codigo).padStart(6, '0');
}

/** Lo único del secreto que puede salir hacia un content script: la
 * contraseña y el código del momento (ni la clave TOTP ni las notas). */
export async function secretoParaPagina(secreto: { password: string; totpSecret?: string }): Promise<{ password: string; totp?: string }> {
	const totp = secreto.totpSecret ? await codigoTotp(secreto.totpSecret) : null;
	return totp ? { password: secreto.password, totp } : { password: secreto.password };
}
