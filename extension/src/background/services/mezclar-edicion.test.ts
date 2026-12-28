// Autor: Athan Espinoza

import { expect, it } from 'vitest';
import { mezclarEdicion } from './mezclar-edicion';

it('editar un SSH conserva la clave privada y los campos que el formulario no conoce', () => {
	const { metadata, secreto } = mezclarEdicion(
		{ name: 'a', otro: 1, matching: 'exact' },
		{ password: 'vieja', ssh_private_key: 'CLAVE', recovery_codes: ['x'], totp_secret: 'ABC' },
		{ nombre: 'b', usuario: 'u', uri: 'h', password: 'nueva', notas: '' },
		'host'
	);
	expect(metadata).toEqual({ name: 'b', username: 'u', uri: 'h', otro: 1 });
	expect(secreto).toEqual({ password: 'nueva', notes: '', ssh_private_key: 'CLAVE', recovery_codes: ['x'] });
});
