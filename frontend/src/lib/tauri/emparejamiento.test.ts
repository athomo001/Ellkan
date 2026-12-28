// Autor: Athan Espinoza

// Sólo un token confirmado por el usuario abre la bóveda a la extensión.

import { beforeEach, describe, expect, it } from 'vitest';
import { get } from 'svelte/store';
import { estaEmparejado, pedirEmparejamiento, resolverEmparejamiento, solicitudEmparejamiento } from './emparejamiento';

const datos = new Map<string, string>();
globalThis.localStorage = {
	getItem: (k: string) => datos.get(k) ?? null,
	setItem: (k: string, v: string) => void datos.set(k, v)
} as Storage;

describe('emparejamiento de la extensión', () => {
	beforeEach(() => datos.clear());

	it('sólo vale tras confirmar, y un rechazo no vuelve a preguntar enseguida', async () => {
		const token = 'a'.repeat(64);
		expect(await estaEmparejado(token)).toBe(false);
		expect(await estaEmparejado(undefined)).toBe(false);
		expect(await pedirEmparejamiento(token)).toEqual({ mostrar: true });
		// Con un diálogo abierto, otro cliente no lo reemplaza.
		expect(await pedirEmparejamiento('b'.repeat(64))).toEqual({ mostrar: false });
		expect(await estaEmparejado(token)).toBe(false);
		resolverEmparejamiento(true);
		expect(await estaEmparejado(token)).toBe(true);

		await pedirEmparejamiento('c'.repeat(64));
		resolverEmparejamiento(false);
		expect(await estaEmparejado('c'.repeat(64))).toBe(false);
		expect(await pedirEmparejamiento('c'.repeat(64))).toEqual({ mostrar: false });
		expect(get(solicitudEmparejamiento)).toBeNull();
	});
});
