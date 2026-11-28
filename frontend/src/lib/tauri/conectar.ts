// Autor: Athan Espinoza

// F-49 ("Conectar" desde la GUI, spec/13 §9) — lanza una terminal ya
// autenticada para un recurso ssh/ftp/telnet/vnc, sin que el secreto toque
// el portapapeles, `argv` ni el historial del shell. Sólo tiene sentido en
// el modo escritorio (Tauri): en modo servidor no hay proceso local del
// usuario que esta app pueda lanzar, así que nunca se llama fuera de un
// webview Tauri (el botón que la invoca ya está gateado por
// `'__TAURI_INTERNALS__' in window`, mismo criterio que `client.ts::baseUrl`).
//
// El secreto llega acá YA DESCIFRADO (el SPA lo abrió con `ellkan_crypto`,
// igual que para "Ver secreto") — cruza el IPC de Tauri hacia el proceso
// Rust, que lo inyecta al hijo `ssh` vía `SSH_ASKPASS` y lo descarta
// (`src-tauri/src/lib.rs::conectar_recurso`). Nunca se persiste ni se
// vuelve a mostrar acá.

export type TipoConexion = 'ssh' | 'ftp' | 'telnet' | 'vnc' | 'rdp' | 'postgresql' | 'mysql' | 'mongodb';

/**
 * Tipos cuyo secreto llega solo al cliente (askpass, variable de entorno del
 * hijo o credencial de Windows): nunca pasan por el portapapeles. Los demás
 * (ftp/telnet/vnc/mongodb) no tienen forma de recibirlo y el cliente lo pide
 * él mismo: ahí el secreto se deja en el portapapeles con auto-limpieza.
 * Lo decide `ellkan_backend::desktop::conectar::planificar`; esto es su espejo.
 */
export const TIPOS_CON_SECRETO_INYECTADO: TipoConexion[] = ['ssh', 'rdp', 'postgresql', 'mysql'];

export interface ParametrosConexion {
	tipo: TipoConexion;
	usuario: string | null;
	host: string;
	puerto: number;
	secreto: string;
	/** Nombre del recurso: título de la pestaña o ventana de la terminal. */
	titulo?: string;
	/** Pestañas de una misma ventana «ellkan» (por defecto) o una ventana por conexión. */
	enPestanas?: boolean;
	// `invoke` de Tauri exige que los args sean `Record<string, unknown>` —
	// esta firma no agrega campos reales, sólo satisface ese chequeo.
	[key: string]: unknown;
}

export async function conectar(params: ParametrosConexion): Promise<void> {
	const { invoke } = await import('@tauri-apps/api/core');
	// Linux: la terminal que eligió el usuario (en Windows se ignora).
	await invoke<void>('conectar_recurso', { terminal: terminalElegida(), ...params });
}

/** Linux: una terminal instalada que «Conectar» sabe usar. */
export interface TerminalInstalada {
	id: string;
	nombre: string;
	ruta: string;
}

/** Linux: las terminales instaladas (cada una con su sintaxis en
 * `src-tauri/src/linux.rs`). Vacía en Windows y en la web. */
export async function terminalesInstaladas(): Promise<TerminalInstalada[]> {
	try {
		const { invoke } = await import('@tauri-apps/api/core');
		return await invoke<TerminalInstalada[]>('terminales_instaladas');
	} catch {
		return [];
	}
}

const CLAVE_TERMINAL = 'terminalConectar';

/** Linux: la terminal elegida para «Conectar» (`null` = la primera instalada). */
export function terminalElegida(): string | null {
	try {
		return localStorage.getItem(CLAVE_TERMINAL);
	} catch {
		return null;
	}
}

export function guardarTerminalElegida(id: string | null): void {
	try {
		if (id) localStorage.setItem(CLAVE_TERMINAL, id);
		else localStorage.removeItem(CLAVE_TERMINAL);
	} catch {
		/* sin almacenamiento: se usa la primera instalada */
	}
}

/** Pendiente #78: sin Windows Terminal, «Conectar» cae a una consola de
 * PowerShell sin pestañas. `true` si no se puede saber (no molestar). */
export async function hayWindowsTerminal(): Promise<boolean> {
	try {
		const { invoke } = await import('@tauri-apps/api/core');
		return await invoke<boolean>('hay_windows_terminal');
	} catch {
		return true;
	}
}

const CLAVE_PESTANAS = 'conexionesEnPestanas';

/** Preferencia local de este equipo: abrir las conexiones como pestañas de
 * Windows Terminal (por defecto) o en una ventana nueva cada vez. */
export function conexionesEnPestanas(): boolean {
	try {
		return localStorage.getItem(CLAVE_PESTANAS) !== 'no';
	} catch {
		return true;
	}
}

export function guardarConexionesEnPestanas(valor: boolean): void {
	try {
		localStorage.setItem(CLAVE_PESTANAS, valor ? 'si' : 'no');
	} catch {
		/* sin almacenamiento: queda el valor por defecto */
	}
}

export function enModoEscritorio(): boolean {
	return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

/** F-46 (2026-09-17): modo escritorio es de 1 solo usuario para siempre —
 * `GET /auth/existe-usuario` (público, sin sesión) le dice al login/
 * register si ya hay alguien, para no mostrar un link "Registrate" que va
 * a fallar seguro (el backend ya rechaza un segundo registro explícito,
 * esto es sólo evitar ofrecer la opción). Sólo existe en el router de
 * escritorio — nunca se llama fuera de `enModoEscritorio()`. */
export async function existeUsuarioLocal(): Promise<boolean> {
	const { api } = await import('#lib/api/client');
	const { existe } = await api.get<{ existe: boolean }>('/auth/existe-usuario');
	return existe;
}

/** Marca que deja el login antes de archivar la bóveda y reiniciar (botón
 * «Usar mi cuenta de un servidor»): al volver a abrir, el registro arranca
 * directo en «Conectar con un servidor». */
export const CLAVE_ABRIR_CONECTAR_SERVIDOR = 'ellkan.abrirConectarServidor';
