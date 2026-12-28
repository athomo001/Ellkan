// Autor: Athan Espinoza

import { describe, expect, it } from 'vitest';
import { codigoTotp, secretoParaPagina } from './totp';

// Vectores SHA1 del RFC 6238 (secreto ASCII "12345678901234567890"),
// recortados a 6 dígitos.
const SEMILLA = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

describe('codigoTotp', () => {
	it.each([
		[59, '287082'],
		[1111111109, '081804'],
		[2000000000, '279037']
	])('vector RFC 6238 en t=%i', async (segundos, esperado) => {
		expect(await codigoTotp(SEMILLA, segundos * 1000)).toBe(esperado);
	});

	it('acepta minúsculas, espacios y URI otpauth', async () => {
		expect(await codigoTotp('gezd gnbv gy3t qojq gezd gnbv gy3t qojq', 59_000)).toBe('287082');
		expect(await codigoTotp(`otpauth://totp/x?secret=${SEMILLA}&period=30`, 59_000)).toBe('287082');
	});

	it('no inventa un código con una clave o parámetros que no sirven', async () => {
		expect(await codigoTotp('no es base32!')).toBeNull();
		expect(await codigoTotp(`otpauth://totp/x?secret=${SEMILLA}&digits=8`)).toBeNull();
	});
});

describe('secretoParaPagina', () => {
	it('entrega el código y nunca la semilla ni las notas', async () => {
		const completo = { password: 'p', notes: 'n', totpSecret: SEMILLA };
		const salida = await secretoParaPagina(completo);
		expect(Object.keys(salida).sort()).toEqual(['password', 'totp']);
		expect(salida.totp).toMatch(/^\d{6}$/);
		expect(await secretoParaPagina({ password: 'p', totpSecret: '!!' })).toEqual({ password: 'p' });
	});
});
