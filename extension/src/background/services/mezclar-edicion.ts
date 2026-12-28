// Autor: Athan Espinoza

// Arma metadata y secreto de una edición desde el popup: parte de lo que el
// recurso tiene hoy y sólo cambia los campos del formulario.

import { ESTRATEGIA_MATCH_DEFAULT, type EstrategiaMatch } from './uri-match';

export function mezclarEdicion<M extends object, S extends object>(
	metadataActual: M,
	secretoActual: S,
	datos: {
		nombre: string;
		usuario: string;
		uri: string;
		password: string;
		notas: string;
		totpSecretBase32?: string;
		matching?: EstrategiaMatch;
	},
	matchingPrevio: EstrategiaMatch
) {
	const metadata: M & { name: string; username: string; uri: string; matching?: string } = {
		...metadataActual,
		name: datos.nombre,
		username: datos.usuario,
		uri: datos.uri
	};
	// Si el editor no cambió la estrategia se conserva; el default no se guarda.
	const matching = datos.matching ?? matchingPrevio;
	if (matching === ESTRATEGIA_MATCH_DEFAULT) delete metadata.matching;
	else metadata.matching = matching;

	const secreto: S & { password: string; notes: string; totp_secret?: string } = {
		...secretoActual,
		password: datos.password,
		notes: datos.notas
	};
	// El campo TOTP viene precargado: vacío significa que se quitó.
	if (datos.totpSecretBase32) secreto.totp_secret = datos.totpSecretBase32;
	else delete secreto.totp_secret;

	return { metadata, secreto };
}
