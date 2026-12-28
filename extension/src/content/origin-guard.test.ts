// Autor: Athan Espinoza

import { expect, it } from 'vitest';
import { esClaramenteVisible } from './origin-guard';

const normal = { opacity: '1', visibility: 'visible', filter: 'none' };

it('rechaza un menú oculto o casi transparente', () => {
	expect(esClaramenteVisible([normal, normal])).toBe(true);
	expect(esClaramenteVisible([normal, { ...normal, opacity: '0.01' }])).toBe(false);
	expect(esClaramenteVisible([{ ...normal, filter: 'opacity(0)' }])).toBe(false);
	expect(esClaramenteVisible([{ ...normal, visibility: 'hidden' }])).toBe(false);
});
