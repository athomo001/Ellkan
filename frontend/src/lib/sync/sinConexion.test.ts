// Autor: Athan Espinoza

// spec/15 §7 (#56): plazo del TTL sin conexión.

import { describe, expect, it, vi } from 'vitest';

vi.mock('#lib/tauri/conectar', () => ({ enModoEscritorio: () => false }));
vi.mock('#lib/tauri/registro', () => ({ registrar: vi.fn() }));
vi.mock('./vinculacion', () => ({ obtenerVinculacion: vi.fn(), sesionRemotaVigente: vi.fn() }));

import { dentroDelPlazo } from './sinConexion';

const base = { serverUrl: 'https://s', email: 'a@b' };
const ahora = Date.parse('2026-11-28T12:00:00Z');

describe('dentroDelPlazo', () => {
	it('sin política, siempre', () => {
		expect(dentroDelPlazo({ ...base }, ahora)).toBe(true);
		expect(dentroDelPlazo({ ...base, offlineMaxHoras: null }, ahora)).toBe(true);
	});
	it('con política, según la última comprobación', () => {
		expect(dentroDelPlazo({ ...base, offlineMaxHoras: 24, ultimoContactoOk: '2026-11-28T00:00:00Z' }, ahora)).toBe(true);
		expect(dentroDelPlazo({ ...base, offlineMaxHoras: 24, ultimoContactoOk: '2026-11-27T11:00:00Z' }, ahora)).toBe(false);
	});
	it('con política y nunca comprobada, no', () => {
		expect(dentroDelPlazo({ ...base, offlineMaxHoras: 8 }, ahora)).toBe(false);
	});
});
