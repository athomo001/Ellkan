// Autor: Athan Espinoza

// F-56 fase 2 (pendiente #63): la ventana de la app contesta los pedidos de
// la extensión emparejada (`src-tauri/src/puente_extension.rs`). La
// extensión no tiene claves ni copia de la bóveda: pregunta acá. Con la
// bóveda bloqueada se contesta `bloqueada` y nunca un secreto (desbloqueo
// compartido: desbloquear la app desbloquea la extensión).

import { get } from 'svelte/store';
import { clavesDesbloqueadas, sesion } from '#lib/state/session';
import { listarRecursos, verSecreto, type Recurso } from '#lib/crypto/recursos';
import { enModoEscritorio } from './conectar';
import { estaEmparejado, pedirEmparejamiento } from './emparejamiento';

interface Pedido {
	id: number;
	op: 'estado' | 'listar' | 'secreto' | 'emparejar' | 'buscar' | 'ssh_claves' | 'credencial_git';
	args?: { id?: string; nombre?: string; host?: string; token?: string };
	/** `extension` o `terminal` (#65: CLI y agente SSH). Rust ya filtra qué op puede pedir cada uno. */
	origen?: string;
}

/** Host de una URI guardada (con o sin esquema), en minúsculas. */
function hostDe(uri: string): string | null {
	const texto = uri.trim();
	if (!texto) return null;
	try {
		return new URL(texto.includes('://') ? texto : `https://${texto}`).hostname.toLowerCase();
	} catch {
		return null;
	}
}

/** Lista de la última apertura, para no volver a descifrar todo en cada
 * página con un formulario. Se invalida al bloquear o cambiar de claves. */
let cache: { claves: unknown; vence: number; recursos: Recurso[] } | null = null;
const VIDA_CACHE_MS = 30_000;

async function recursos(): Promise<Recurso[] | null> {
	const claves = get(clavesDesbloqueadas);
	if (!claves) return null;
	if (cache && cache.claves === claves && cache.vence > Date.now()) return cache.recursos;
	const lista = await listarRecursos(claves);
	cache = { claves, vence: Date.now() + VIDA_CACHE_MS, recursos: lista };
	return lista;
}

async function contestar(p: Pedido): Promise<unknown> {
	const claves = get(clavesDesbloqueadas);
	// La extensión sólo ve la bóveda con un token que el usuario confirmó; la
	// terminal tiene su propio interruptor en Ajustes.
	if (p.origen !== 'terminal' && claves && (p.op === 'listar' || p.op === 'secreto') && !(await estaEmparejado(p.args?.token))) {
		return { sin_emparejar: true };
	}
	switch (p.op) {
		case 'estado':
			return { bloqueada: !claves, email: get(sesion).email };
		case 'emparejar':
			return claves ? await pedirEmparejamiento(p.args?.token) : { bloqueada: true };
		case 'listar': {
			const lista = await recursos();
			if (!lista) return { bloqueada: true };
			// Sólo lo no secreto: nombre, usuario, sitio y cómo se compara la URL.
			return {
				items: lista.map((r) => ({
					id: r.id,
					nombre: r.nombre,
					usuario: r.usuario,
					uri: r.uri,
					matching: r.matching,
					resourceTypeSlug: r.resourceTypeSlug,
					createdBy: r.createdBy,
					metadataKeyType: r.metadataKeyType,
					metadataKeyId: r.metadataKeyId ?? null,
					updatedAt: r.updated_at,
					createdAt: r.updated_at
				}))
			};
		}
		case 'secreto': {
			const lista = await recursos();
			if (!lista || !claves) return { bloqueada: true };
			const recurso = lista.find((r) => r.id === p.args?.id);
			if (!recurso) return { error: 'no existe' };
			const s = await verSecreto(recurso, claves);
			return { password: s.password, notes: s.notes, totpSecret: s.totpSecret, usuario: recurso.usuario, uri: recurso.uri };
		}
		// #65: la CLI busca por nombre (o id) para `run`/`env`.
		case 'buscar': {
			const lista = await recursos();
			if (!lista) return { bloqueada: true };
			const q = (p.args?.nombre ?? '').trim().toLowerCase();
			const hallados = lista.filter((r) => r.id === q || r.nombre.trim().toLowerCase() === q);
			if (hallados.length === 0) return { error: `no hay ningún recurso llamado «${p.args?.nombre ?? ''}»` };
			if (hallados.length > 1) return { error: `hay ${hallados.length} recursos con ese nombre: usá el id`, ids: hallados.map((r) => r.id) };
			const r = hallados[0];
			return { id: r.id, nombre: r.nombre, usuario: r.usuario, uri: r.uri, tipo: r.resourceTypeSlug };
		}
		// #65: claves privadas de los recursos SSH, para el agente.
		case 'ssh_claves': {
			const lista = await recursos();
			if (!lista || !claves) return { bloqueada: true };
			const out: { nombre: string; clave: string }[] = [];
			for (const r of lista.filter((x) => x.resourceTypeSlug === 'ssh')) {
				try {
					const s = await verSecreto(r, claves);
					if (s.sshPrivateKey) out.push({ nombre: r.nombre, clave: s.sshPrivateKey });
				} catch {
					/* un recurso que no abre no frena a los demás */
				}
			}
			return { claves: out };
		}
		// #65: git credential helper — el primer login cuyo sitio es ese host.
		case 'credencial_git': {
			const lista = await recursos();
			if (!lista || !claves) return { bloqueada: true };
			const host = (p.args?.host ?? '').toLowerCase().split(':')[0];
			const r = lista.find(
				(x) => (x.resourceTypeSlug.startsWith('login-password') || x.resourceTypeSlug === 'api-token') && hostDe(x.uri) === host
			);
			if (!r) return { error: 'sin credencial para ese host' };
			const s = await verSecreto(r, claves);
			return { username: r.usuario, password: s.password };
		}
		default:
			return { error: 'operación desconocida' };
	}
}

let instalado = false;

/** Se instala una vez, desde el layout raíz (también contesta `estado` con
 * la bóveda bloqueada, en la pantalla de desbloqueo). */
export async function escucharPuenteExtension(): Promise<void> {
	if (instalado || !enModoEscritorio()) return;
	instalado = true;
	clavesDesbloqueadas.subscribe((c) => {
		if (!c) cache = null;
	});
	const { listen } = await import('@tauri-apps/api/event');
	const { invoke } = await import('@tauri-apps/api/core');
	await listen<Pedido>('extension-boveda', async ({ payload }) => {
		let resultado: unknown;
		try {
			resultado = await contestar(payload);
		} catch (e) {
			resultado = { error: e instanceof Error ? e.message : String(e) };
		}
		await invoke('responder_boveda_extension', { id: payload.id, resultado }).catch(() => {});
	});
}
