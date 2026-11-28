// Autor: Athan Espinoza

// Pendiente #64: dónde viven las claves privadas mientras la bóveda está
// desbloqueada. Antes eran dos `Uint8Array` en el store de sesión: el
// recolector de JS puede copiarlos y soltar copias sin borrarlas, así que un
// volcado de memoria podía encontrarlas aun con la bóveda bloqueada.
//
// Ahora el resto del código sólo tiene un `Llavero` y le pide operaciones
// («abrí este sobre», «firmá esto»); los bytes no salen salvo con
// `conPrivadas` (re-sellar con otra passphrase, sellar el material de
// recuperación o emergencia), que los pone en cero al terminar.
//   (2) Web y extensión: `Llavero` del WASM (`ellkan_crypto::wasm_api`), en
//       la memoria del WASM; `cerrar()` las pone en cero.
//   (3) App de escritorio: llavero nativo en el proceso de Rust
//       (`src-tauri/src/llavero.rs`): memoria bloqueada en RAM (`VirtualLock`,
//       nunca va al archivo de paginación) y cifrada mientras no se usa
//       (`CryptProtectMemory`).

import { cargarCrypto } from './wasm';

export interface ArgsReemplazo {
	challenge: Uint8Array;
	blob: Uint8Array;
	nonce: Uint8Array;
	salt: Uint8Array;
	mCostKib: number;
	tCost: number;
	pCost: number;
	authKey: Uint8Array;
}

export interface Llavero {
	abrirSellado(sellado: Uint8Array): Promise<Uint8Array>;
	firmar(mensaje: Uint8Array): Promise<Uint8Array>;
	firmarReemplazo(a: ArgsReemplazo): Promise<Uint8Array>;
	/** Copias de las privadas para un uso puntual; en cero al terminar `fn`. */
	conPrivadas<T>(fn: (x25519: Uint8Array, ed25519: Uint8Array) => Promise<T> | T): Promise<T>;
	/** Pone las claves en cero. Idempotente. */
	cerrar(): void;
}

async function usarYBorrar<T>(x: Uint8Array, ed: Uint8Array, fn: (x: Uint8Array, ed: Uint8Array) => Promise<T> | T): Promise<T> {
	try {
		return await fn(x, ed);
	} finally {
		x.fill(0);
		ed.fill(0);
	}
}

/** Lo que expone `ellkan_crypto::wasm_api::Llavero`. */
interface LlaveroWasmCrudo {
	abrir_sellado(s: Uint8Array): Uint8Array;
	firmar(m: Uint8Array): Uint8Array;
	firmar_reemplazo_clave_privada(
		c: Uint8Array,
		b: Uint8Array,
		n: Uint8Array,
		s: Uint8Array,
		m: number,
		t: number,
		p: number,
		k: Uint8Array
	): Uint8Array;
	exportar_x25519(): Uint8Array;
	exportar_ed25519(): Uint8Array;
	free(): void;
}

class LlaveroWasm implements Llavero {
	#crudo: LlaveroWasmCrudo;
	#cerrado = false;

	constructor(crudo: LlaveroWasmCrudo) {
		this.#crudo = crudo;
	}

	#w(): LlaveroWasmCrudo {
		if (this.#cerrado) throw new Error('la bóveda está bloqueada');
		return this.#crudo;
	}

	async abrirSellado(sellado: Uint8Array) {
		return this.#w().abrir_sellado(sellado);
	}
	async firmar(mensaje: Uint8Array) {
		return this.#w().firmar(mensaje);
	}
	async firmarReemplazo(a: ArgsReemplazo) {
		return this.#w().firmar_reemplazo_clave_privada(a.challenge, a.blob, a.nonce, a.salt, a.mCostKib, a.tCost, a.pCost, a.authKey);
	}
	async conPrivadas<T>(fn: (x: Uint8Array, ed: Uint8Array) => Promise<T> | T) {
		const w = this.#w();
		return usarYBorrar(w.exportar_x25519(), w.exportar_ed25519(), fn);
	}
	cerrar() {
		if (this.#cerrado) return;
		this.#cerrado = true;
		this.#crudo.free();
	}
}

type Invocar = <T>(comando: string, args?: Record<string, unknown>) => Promise<T>;

/** Red de seguridad: un llavero nativo que nadie cerró (uno temporal de un
 * flujo que terminó con error) se cierra cuando el recolector suelta el
 * objeto. El del WASM ya lo hace wasm-bindgen con su propio registro. */
const sinCerrar =
	typeof FinalizationRegistry !== 'undefined'
		? new FinalizationRegistry<{ id: number; invocar: Invocar }>(({ id, invocar }) => {
				void invocar('llavero_cerrar', { id }).catch(() => {});
			})
		: undefined;

class LlaveroNativo implements Llavero {
	#id: number;
	#invocar: Invocar;
	#cerrado = false;

	constructor(id: number, invocar: Invocar) {
		this.#id = id;
		this.#invocar = invocar;
		sinCerrar?.register(this, { id, invocar }, this);
	}

	#activo() {
		if (this.#cerrado) throw new Error('la bóveda está bloqueada');
		return this.#id;
	}

	async abrirSellado(sellado: Uint8Array) {
		return new Uint8Array(await this.#invocar<number[]>('llavero_abrir_sellado', { id: this.#activo(), sellado: [...sellado] }));
	}
	async firmar(mensaje: Uint8Array) {
		return new Uint8Array(await this.#invocar<number[]>('llavero_firmar', { id: this.#activo(), mensaje: [...mensaje] }));
	}
	async firmarReemplazo(a: ArgsReemplazo) {
		return new Uint8Array(
			await this.#invocar<number[]>('llavero_firmar_reemplazo', {
				id: this.#activo(),
				challenge: [...a.challenge],
				blob: [...a.blob],
				nonce: [...a.nonce],
				salt: [...a.salt],
				mCostKib: a.mCostKib,
				tCost: a.tCost,
				pCost: a.pCost,
				authKey: [...a.authKey]
			})
		);
	}
	async conPrivadas<T>(fn: (x: Uint8Array, ed: Uint8Array) => Promise<T> | T) {
		const [x, ed] = await this.#invocar<[number[], number[]]>('llavero_exportar', { id: this.#activo() });
		return usarYBorrar(new Uint8Array(x), new Uint8Array(ed), fn);
	}
	cerrar() {
		if (this.#cerrado) return;
		this.#cerrado = true;
		sinCerrar?.unregister(this);
		void this.#invocar('llavero_cerrar', { id: this.#id }).catch(() => {});
	}
}

/** Crea el llavero de la sesión con las privadas recién abiertas, y las pone
 * en cero (los arreglos de entrada no se pueden usar después). En la app de
 * escritorio, el nativo; si su comando no existe (versión vieja del
 * binario), el del WASM. */
export async function crearLlavero(x25519Private: Uint8Array, ed25519Private: Uint8Array): Promise<Llavero> {
	try {
		if (typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window) {
			const { invoke } = await import('@tauri-apps/api/core');
			try {
				const id = await invoke<number>('llavero_cargar', { x25519: [...x25519Private], ed25519: [...ed25519Private] });
				return new LlaveroNativo(id, invoke as Invocar);
			} catch (e) {
				console.warn('[llavero] sin llavero nativo, se usa el del WASM', e);
			}
		}
		const wasm = await cargarCrypto();
		// wasm-bindgen copia los bytes a la memoria del WASM; los originales
		// se ponen en cero en el `finally`.
		return new LlaveroWasm(new wasm.Llavero(x25519Private, ed25519Private) as unknown as LlaveroWasmCrudo);
	} finally {
		x25519Private.fill(0);
		ed25519Private.fill(0);
	}
}
