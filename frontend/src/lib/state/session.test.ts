// Autor: Athan Espinoza

// Pendiente #64: al bloquear, cerrar sesión o reemplazar las claves, el
// llavero anterior se cierra (pone las privadas en cero); el que sigue en uso
// no se toca.

import { describe, expect, it } from 'vitest';
import { clavesDesbloqueadas, type ClavesDesbloqueadas } from './session';
import { limpiarStoresEn } from './declarative-store';
import type { Llavero } from '#lib/crypto/llavero';

function llaveroFalso(): Llavero & { cerrado: boolean } {
	const l = {
		cerrado: false,
		abrirSellado: async () => new Uint8Array(),
		firmar: async () => new Uint8Array(),
		firmarReemplazo: async () => new Uint8Array(),
		conPrivadas: async <T,>(fn: (x: Uint8Array, e: Uint8Array) => T | Promise<T>) => fn(new Uint8Array(32), new Uint8Array(32)),
		cerrar() {
			l.cerrado = true;
		}
	};
	return l;
}

function claves(llavero = llaveroFalso()): ClavesDesbloqueadas & { llavero: ReturnType<typeof llaveroFalso> } {
	return { llavero, x25519Public: new Uint8Array(32).fill(9), ed25519Public: new Uint8Array(32).fill(8) };
}

describe('clavesDesbloqueadas', () => {
	it('bloquear cierra el llavero', () => {
		const c = claves();
		clavesDesbloqueadas.set(c);
		limpiarStoresEn('lock');
		expect(c.llavero.cerrado).toBe(true);
		// Las públicas no son secretas: se dejan como estaban.
		expect(c.x25519Public[0]).toBe(9);
	});

	it('reemplazarlas cierra el viejo y no el que se reusa', () => {
		const a = claves();
		clavesDesbloqueadas.set(a);
		const b = claves();
		clavesDesbloqueadas.set(b);
		expect(a.llavero.cerrado).toBe(true);
		expect(b.llavero.cerrado).toBe(false);
		const mismo = { ...b, x25519Public: new Uint8Array(32) };
		clavesDesbloqueadas.set(mismo);
		expect(b.llavero.cerrado).toBe(false);
		clavesDesbloqueadas.set(null);
		expect(b.llavero.cerrado).toBe(true);
	});
});
