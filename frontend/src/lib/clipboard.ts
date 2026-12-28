// Autor: Athan Espinoza

// F-39: limpieza automática del portapapeles — compara que el portapapeles
// siga teniendo exactamente lo que Ellkan copió antes de borrarlo, para no
// pisar algo distinto que el usuario haya copiado después.
//
// En el escritorio (Windows) la copia la hace el proceso nativo: así el
// secreto queda fuera del historial del portapapeles (`Win+V`) y de la
// sincronización en la nube, que la auto-limpieza no alcanza a borrar. Si el
// comando no existe o falla (otra plataforma), se usa el del webview.

const enEscritorio = (): boolean => typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

async function comandoNativo<T>(nombre: string, args?: Record<string, unknown>): Promise<{ valor: T } | null> {
	if (!enEscritorio()) return null;
	try {
		const { invoke } = await import('@tauri-apps/api/core');
		return { valor: await invoke<T>(nombre, args) };
	} catch {
		return null;
	}
}

export async function copiarConLimpieza(texto: string, minutos: number): Promise<void> {
	const nativo = await comandoNativo<number>('copiar_secreto', { texto });
	if (!nativo) await navigator.clipboard.writeText(texto);
	if (minutos <= 0) return;

	const limpiar = async () => {
		// En el escritorio decide el proceso nativo (número de secuencia del
		// portapapeles): leerlo desde la ventana exige que tenga el foco.
		if (nativo) {
			await comandoNativo('vaciar_portapapeles', { secuencia: nativo.valor });
			return;
		}
		try {
			if ((await navigator.clipboard.readText()) === texto) await navigator.clipboard.writeText('');
		} catch {
			// El navegador exige foco para leer: se reintenta al recuperarlo.
			// Con el permiso denegado no hay nada seguro que hacer.
			if (typeof document !== 'undefined' && !document.hasFocus()) {
				window.addEventListener('focus', () => void limpiar(), { once: true });
			}
		}
	};
	setTimeout(() => void limpiar(), minutos * 60_000);
}
