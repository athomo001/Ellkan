// Autor: Athan Espinoza

// Pendientes #83/#84: datos fijos para la suite e2e de autofill. Sólo entra
// al bundle cuando se construye con `ELLKAN_E2E=1` (sale en `dist-e2e/`, que
// nunca se empaqueta: `cli.mjs` se niega si encuentra la marca de abajo en
// `dist/`). Reemplaza ÚNICAMENTE las dos rutas que usa el content script
// (buscar coincidencias y revelar el secreto), para probar en cada navegador
// lo que depende del navegador —inyección, detección de campos, menú inline,
// relleno y revalidación de origen— sin levantar servidor ni bóveda.

export const MARCA_E2E = 'ELLKAN_E2E_FIXTURE_NO_EMPAQUETAR';

const ID = 'e2e-1';

/** Una cuenta para cualquier página de 127.0.0.1/localhost (el servidor de
 * la suite usa un puerto al azar), ninguna para el resto. */
export function coincidenciasE2E(href: string) {
	const url = new URL(href);
	if (url.hostname !== '127.0.0.1' && url.hostname !== 'localhost') return [];
	return [{ id: ID, nombre: 'Cuenta e2e', usuario: 'ana@e2e.test', uri: `${url.origin}/`, marca: MARCA_E2E }];
}

export function secretoE2E(resourceId: string): { password: string } {
	if (resourceId !== ID) throw new Error('recurso inexistente');
	return { password: 'secreto-e2e-123' };
}
