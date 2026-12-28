// Autor: Athan Espinoza

// Event: registra los listeners sobre un `Port` ya autenticado por
// `Pagemod`/`PortManager`, y enruta cada request a su Controller (spec 06
// §2) — protocolo `Port.request()`: `requestId` (uuid) de correlación,
// respuesta `[requestId, "SUCCESS"|"ERROR", ...]`.

import type { MensajeRequest, MensajeResponse, WorkerName } from './types';
import { SesionController } from './controllers/sesion-controller';
import { AuthController } from './controllers/auth-controller';
import { VaultController } from './controllers/vault-controller';
import { AutofillController } from './controllers/autofill-controller';
import { LockService } from './services/lock-service';
import { appEscritorioDisponible } from './transporte';
import { abrirApp, conectarConApp, enModoApp, estadoApp } from './services/modo-app';
import { secretoParaPagina } from '../shared/totp';
import { hrefDelRemitente, revelarSiCorrespondeALaPagina, rutaPermitida } from './rutas-permitidas';
import { coincidenciasE2E, secretoE2E } from './e2e-fixture';

type Handler = (payload: unknown) => Promise<unknown>;

// Un dominio funcional por carpeta (`controllers/autofill`, `controllers/
// sharing`, etc., spec 06 §2).
const rutas: Record<string, Handler> = {
	PING: () => SesionController.ping(),
	// F-56: ¿está la app de escritorio de este equipo (native messaging)?
	APP_ESCRITORIO_DISPONIBLE: () => appEscritorioDisponible(),
	// F-56 fase 2 (#63): emparejar con la app (cliente delgado) y su estado.
	APP_ESTADO: () => estadoApp(),
	APP_CONECTAR: () => conectarConApp(),
	APP_ABRIR: () => abrirApp(),
	AUTH_LOGIN: (payload) => AuthController.login(payload),
	AUTH_VERIFICAR_DISPOSITIVO: (payload) => AuthController.verificarDispositivo(payload),
	AUTH_VERIFICAR_MFA: (payload) => AuthController.verificarMfa(payload),
	AUTH_ESTADO_SESION: () => AuthController.estadoSesion(),
	AUTH_ESTADO_CUENTA: () => AuthController.estadoCuenta(),
	AUTH_LIMPIAR_MARCA_BLOQUEO: () => AuthController.limpiarMarcaDeBloqueo(),
	AUTH_ESTADO_PENDIENTE_DISPOSITIVO: () => AuthController.estadoPendienteDispositivo(),
	AUTH_CANCELAR_PENDIENTE_DISPOSITIVO: () => AuthController.cancelarPendienteDispositivo(),
	AUTH_LOGOUT: () => AuthController.logout(),
	VAULT_LISTAR: () => VaultController.listar(),
	VAULT_REVELAR_SECRETO: (payload) => VaultController.revelarSecreto(payload),
	VAULT_CREAR: (payload) => VaultController.crear(payload),
	VAULT_EDITAR: (payload) => VaultController.editar(payload),
	AUTOFILL_BUSCAR: (payload) => AutofillController.buscarCoincidencias(payload)
	// F-38 (rutas `F38_*`) se quitó: QA-08, ver `services/restos-f38.ts`.
};

/**
 * QA-32: para un content script, la página que pide es la del frame según el
 * navegador (`sender.url`), nunca la que manda el propio script: el autofill
 * busca coincidencias para esa URL y el secreto sólo sale si el recurso
 * coincide con ella.
 */
function rutasDeContent(port: chrome.runtime.Port): Record<string, Handler> {
	const urlRemitente = port.sender?.url;
	const href = (payload: unknown) => hrefDelRemitente((payload as { href?: unknown } | undefined)?.href, urlRemitente);
	// #83/#84: en el build e2e (`ELLKAN_E2E=1`, nunca empaquetado) las
	// coincidencias y el secreto salen de un fixture; el resto del camino
	// (puerto, anti-spoofing, revalidación por página) es el real.
	const e2e = typeof __ELLKAN_E2E__ !== 'undefined' && __ELLKAN_E2E__;
	const buscar = (href: string | undefined) =>
		e2e ? Promise.resolve(href ? coincidenciasE2E(href) : []) : AutofillController.buscarCoincidencias({ href });
	return {
		AUTOFILL_BUSCAR: (payload) => buscar(href(payload)),
		VAULT_REVELAR_SECRETO: (payload) => {
			const resourceId = (payload as { resourceId?: unknown } | undefined)?.resourceId;
			if (typeof resourceId !== 'string' || !resourceId) throw new Error('falta resourceId');
			// A la página sólo van la contraseña y el código TOTP del momento:
			// la clave TOTP no sale del service worker.
			return revelarSiCorrespondeALaPagina(resourceId, href(payload), buscar, () =>
				e2e ? Promise.resolve(secretoE2E(resourceId)) : VaultController.revelarSecreto({ resourceId })
			).then(secretoParaPagina);
		},
		// Emparejada con la app, la extensión no crea claves: no se ofrece.
		VAULT_PUEDE_CREAR: async () => !(await enModoApp()),
		VAULT_CREAR: rutas.VAULT_CREAR
	};
}

export function registrarEventos(port: chrome.runtime.Port, worker: WorkerName): void {
	const propias = worker === 'QuickAccess' ? rutas : rutasDeContent(port);
	port.onMessage.addListener(async (mensaje: MensajeRequest) => {
		if (mensaje.tipo === 'HANDSHAKE') return; // ya consumido por Pagemod

		// Cualquier mensaje real por un puerto ya autenticado cuenta como
		// actividad (2026-08-15) — reprograma el timeout de inactividad de
		// F-04, no sólo abrir el popup.
		void LockService.registrarActividad();
		// Al listar (cada apertura del popup) se relee la preferencia de auto-bloqueo.
		if (mensaje.tipo === 'VAULT_LISTAR' && worker === 'QuickAccess') void LockService.sincronizarPreferencia();

		const handler = rutaPermitida(worker, mensaje.tipo) ? propias[mensaje.tipo] : undefined;
		if (!handler) {
			const respuesta: MensajeResponse = [mensaje.requestId, 'ERROR', `tipo de request desconocido: ${mensaje.tipo}`];
			port.postMessage(respuesta);
			return;
		}
		try {
			const resultado = await handler(mensaje.payload);
			const respuesta: MensajeResponse = [mensaje.requestId, 'SUCCESS', resultado];
			port.postMessage(respuesta);
		} catch (e) {
			const respuesta: MensajeResponse = [mensaje.requestId, 'ERROR', e instanceof Error ? e.message : String(e)];
			port.postMessage(respuesta);
		}
	});
}
