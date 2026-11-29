// Autor: Athan Espinoza
//
// Pendientes #83/#84: autofill de punta a punta en Chromium y Firefox con la
// extensión real cargada, y comparación visual del popup. Sin dependencias:
// habla W3C WebDriver con `fetch` (chromedriver / geckodriver) y decodifica
// PNG con `zlib`.
//
// Usa el build e2e (`ELLKAN_E2E=1 BROWSER=<x> node build.mjs` → `dist-e2e/<x>/`):
// las coincidencias y el secreto salen de un fixture (ver
// `src/background/e2e-fixture.ts`); detección de campos, menú inline,
// gesto real, revalidación de origen y relleno son los de producción.
//
// Uso:
//   ELLKAN_E2E_NAVEGADOR=chrome|firefox  (default chrome)
//   ELLKAN_E2E_DRIVER=http://127.0.0.1:4444  (chromedriver --port=4444 /
//     MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1 geckodriver --port=4444 --allow-system-access,
//     para abrir el popup)
//   CHROME_BIN=<Chrome for Testing>  (el Chrome de marca ya no acepta --load-extension)
//   ELLKAN_E2E_ACTUALIZAR=1  reescribe la referencia visual del popup
//   node e2e/autofill.e2e.mjs
//
// Referencias visuales: `e2e/referencias/popup-<navegador>-<plataforma>.png`.
// Si falta, se crea con esta corrida (y se avisa); las capturas de cada
// corrida quedan en `e2e/resultados/` (CI las sube como artefacto).
//
// Safari: no corre acá. Necesita la extensión envuelta en una app de Xcode,
// firmada, y habilitarla a mano en Safari (Desarrollo → permitir extensiones
// sin firmar); `safaridriver` no puede instalarla. Se prueba a mano.

import { createServer } from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inflateSync } from 'node:zlib';

const raiz = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const NAVEGADOR = (process.env.ELLKAN_E2E_NAVEGADOR ?? 'chrome').toLowerCase();
const DRIVER = process.env.ELLKAN_E2E_DRIVER ?? 'http://127.0.0.1:4444';
const EXTENSION = resolve(raiz, 'dist-e2e', NAVEGADOR);
const ELEMENTO = 'element-6066-11e4-a52e-4f735466cecf';
const GECKO_ID = 'extension@ellkan.local';

if (!['chrome', 'firefox'].includes(NAVEGADOR)) throw new Error(`navegador no soportado: ${NAVEGADOR}`);
if (!existsSync(resolve(EXTENSION, 'manifest.json'))) {
	console.error(`falta el build e2e: ELLKAN_E2E=1 BROWSER=${NAVEGADOR} node build.mjs`);
	process.exit(2);
}

// --- páginas de prueba ---
const PAGINAS = {
	'/login': `<!doctype html><meta charset="utf-8"><title>Login</title>
		<form action="/ok" method="post" style="margin:40px;display:grid;gap:8px;width:260px">
			<label>Email <input name="email" type="email" autocomplete="username"></label>
			<label>Contraseña <input name="pass" type="password" autocomplete="current-password"></label>
			<button type="submit">Entrar</button>
		</form>`,
	// Señuelo invisible (honeypot) + login real dentro de un shadow root abierto.
	'/shadow': `<!doctype html><meta charset="utf-8"><title>Shadow</title>
		<input type="password" style="position:absolute;opacity:0;width:0;height:0" tabindex="-1" id="trampa">
		<div id="anfitrion" style="margin:40px"></div>
		<script>
			const r = document.getElementById('anfitrion').attachShadow({ mode: 'open' });
			r.innerHTML = '<form style="display:grid;gap:8px;width:260px"><input type="text" name="u" autocomplete="username"><input type="password" name="p"><button>Entrar</button></form>';
		</script>`
};

function servidor() {
	return new Promise((ok) => {
		const s = createServer((req, res) => {
			const html = PAGINAS[new URL(req.url, 'http://x').pathname] ?? '<!doctype html><title>ok</title>ok';
			res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
			res.end(html);
		});
		s.listen(0, '127.0.0.1', () => ok(s));
	});
}

// --- WebDriver ---
async function wd(metodo, ruta, cuerpo) {
	const r = await fetch(`${DRIVER}${ruta}`, {
		method: metodo,
		headers: { 'content-type': 'application/json' },
		body: cuerpo === undefined ? undefined : JSON.stringify(cuerpo)
	});
	const json = await r.json().catch(() => ({}));
	if (!r.ok) throw new Error(`${metodo} ${ruta} → ${r.status}: ${JSON.stringify(json.value ?? json).slice(0, 400)}`);
	return json.value;
}

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));

async function hasta(descripcion, fn, ms = 15_000) {
	const fin = Date.now() + ms;
	let ultimo;
	while (Date.now() < fin) {
		try {
			const v = await fn();
			if (v) return v;
		} catch (e) {
			ultimo = e;
		}
		await esperar(200);
	}
	throw new Error(`tiempo agotado esperando: ${descripcion}${ultimo ? ` (${ultimo.message})` : ''}`);
}

let sesion;
const s = (ruta) => `/session/${sesion}${ruta}`;
const ejecutar = (script, args = []) => wd('POST', s('/execute/sync'), { script, args });
const ir = (url) => wd('POST', s('/url'), { url });

async function elemento(css) {
	return hasta(`«${css}»`, async () => (await wd('POST', s('/elements'), { using: 'css selector', value: css }))[0]?.[ELEMENTO]);
}

/** Clic real (gesto del usuario, `isTrusted`) en el centro de un elemento. */
async function clicReal(id) {
	await wd('POST', s('/actions'), {
		actions: [
			{
				type: 'pointer',
				id: 'raton',
				parameters: { pointerType: 'mouse' },
				actions: [
					{ type: 'pointerMove', origin: { [ELEMENTO]: id }, x: 0, y: 0 },
					{ type: 'pointerDown', button: 0 },
					{ type: 'pointerUp', button: 0 }
				]
			}
		]
	});
	await wd('DELETE', s('/actions'));
}

async function teclas(...valores) {
	await wd('POST', s('/actions'), {
		actions: [{ type: 'key', id: 'teclado', actions: valores.flatMap((v) => [{ type: 'keyDown', value: v }, { type: 'keyUp', value: v }]) }]
	});
	await wd('DELETE', s('/actions'));
}

const ABAJO = '';
const ENTER = '';

/** El menú inline de Ellkan: un host con z-index máximo colgado de <html>. */
const SCRIPT_MENU = `const h = [...document.documentElement.children].find((e) => e.style && e.style.zIndex === '2147483647'); return h || null;`;

// --- PNG mínimo (8 bits, RGB/RGBA, sin entrelazado: lo que dan los drivers) ---
function decodificarPng(buf) {
	let ancho, alto, tipo;
	const idat = [];
	for (let i = 8; i < buf.length; ) {
		const largo = buf.readUInt32BE(i);
		const nombre = buf.toString('latin1', i + 4, i + 8);
		const datos = buf.subarray(i + 8, i + 8 + largo);
		if (nombre === 'IHDR') {
			ancho = datos.readUInt32BE(0);
			alto = datos.readUInt32BE(4);
			if (datos[8] !== 8 || datos[12] !== 0) throw new Error('PNG no soportado');
			tipo = datos[9];
		} else if (nombre === 'IDAT') idat.push(datos);
		i += 12 + largo;
	}
	const canales = tipo === 6 ? 4 : tipo === 2 ? 3 : 0;
	if (!canales) throw new Error(`PNG color type ${tipo} no soportado`);
	const crudo = inflateSync(Buffer.concat(idat));
	const fila = ancho * canales;
	const px = Buffer.alloc(alto * fila);
	for (let y = 0; y < alto; y++) {
		const filtro = crudo[y * (fila + 1)];
		for (let x = 0; x < fila; x++) {
			const v = crudo[y * (fila + 1) + 1 + x];
			const a = x >= canales ? px[y * fila + x - canales] : 0;
			const b = y > 0 ? px[(y - 1) * fila + x] : 0;
			const c = x >= canales && y > 0 ? px[(y - 1) * fila + x - canales] : 0;
			let pred = 0;
			if (filtro === 1) pred = a;
			else if (filtro === 2) pred = b;
			else if (filtro === 3) pred = (a + b) >> 1;
			else if (filtro === 4) {
				const p = a + b - c;
				const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
				pred = pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
			}
			px[y * fila + x] = (v + pred) & 0xff;
		}
	}
	return { ancho, alto, canales, px };
}

/** Fracción de píxeles que difieren más que el umbral (antialias tolerado). */
function diferencia(a, b) {
	if (a.ancho !== b.ancho || a.alto !== b.alto) return 1;
	let distintos = 0;
	for (let i = 0; i < a.ancho * a.alto; i++) {
		for (let c = 0; c < 3; c++) {
			if (Math.abs(a.px[i * a.canales + c] - b.px[i * b.canales + c]) > 40) {
				distintos++;
				break;
			}
		}
	}
	return distintos / (a.ancho * a.alto);
}

function idDeChrome() {
	const manifest = JSON.parse(readFileSync(resolve(EXTENSION, 'manifest.json'), 'utf8'));
	const hash = createHash('sha256').update(Buffer.from(manifest.key, 'base64')).digest('hex').slice(0, 32);
	return [...hash].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join('');
}

function paso(n) {
	console.log(`▶ [${NAVEGADOR}] ${n}`);
}

async function abrir() {
	const uuid = randomUUID();
	if (NAVEGADOR === 'chrome') {
		const args = ['--headless=new', '--no-sandbox', '--window-size=1200,900', `--disable-extensions-except=${EXTENSION}`, `--load-extension=${EXTENSION}`];
		const opciones = { args, ...(process.env.CHROME_BIN ? { binary: process.env.CHROME_BIN } : {}) };
		sesion = (await wd('POST', '/session', { capabilities: { alwaysMatch: { browserName: 'chrome', 'goog:chromeOptions': opciones } } })).sessionId;
		return `chrome-extension://${idDeChrome()}`;
	}
	const prefs = { 'extensions.webextensions.uuids': JSON.stringify({ [GECKO_ID]: uuid }) };
	sesion = (
		await wd('POST', '/session', {
			capabilities: { alwaysMatch: { browserName: 'firefox', 'moz:firefoxOptions': { args: ['-headless', '-width=1200', '-height=900'], prefs } } }
		})
	).sessionId;
	await wd('POST', s('/moz/addon/install'), { path: EXTENSION, temporary: true });
	return `moz-extension://${uuid}`;
}

/** Firefox no deja navegar a `moz-extension://` desde el contexto de
 * contenido de WebDriver: se abre la pestaña desde el contexto chrome
 * (privilegiado: geckodriver corre con `--allow-system-access` y
 * `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1`, que hereda Firefox) y se vuelve. */
async function abrirPaginaDeExtension(url) {
	if (NAVEGADOR !== 'firefox') return ir(url);
	const antes = await wd('GET', s('/window/handles'));
	await wd('POST', s('/moz/context'), { context: 'chrome' });
	await ejecutar(
		'gBrowser.selectedTab = gBrowser.addTab(arguments[0], { triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal() });',
		[url]
	);
	await wd('POST', s('/moz/context'), { context: 'content' });
	const nueva = await hasta('la pestaña nueva', async () => (await wd('GET', s('/window/handles'))).find((h) => !antes.includes(h)));
	await wd('POST', s('/window'), { handle: nueva });
}

async function main() {
	const http = await servidor();
	const base = `http://127.0.0.1:${http.address().port}`;
	paso('abrir el navegador con la extensión');
	const origenExtension = await abrir();
	try {
		paso('login clásico: foco en la contraseña → menú → clic real → relleno');
		await ir(`${base}/login`);
		await clicReal(await elemento('input[type="password"]'));
		const menu = await hasta('el menú inline', async () => (await ejecutar(SCRIPT_MENU))?.[ELEMENTO]);
		await clicReal(menu);
		await hasta('usuario y contraseña rellenados', async () => {
			const v = await ejecutar(`return [document.querySelector('[name=email]').value, document.querySelector('[name=pass]').value]`);
			return v[0] === 'ana@e2e.test' && v[1] === 'secreto-e2e-123';
		});

		paso('teclado (WCAG 2.1.1): flecha abajo + Enter');
		await ir(`${base}/login`);
		await clicReal(await elemento('input[type="password"]'));
		await hasta('el menú inline', async () => (await ejecutar(SCRIPT_MENU))?.[ELEMENTO]);
		await teclas(ABAJO, ENTER);
		await hasta('relleno por teclado', async () => (await ejecutar(`return document.querySelector('[name=pass]').value`)) === 'secreto-e2e-123');

		paso('un clic sintético de la página no rellena');
		await ir(`${base}/login`);
		await clicReal(await elemento('input[type="password"]'));
		await hasta('el menú inline', async () => (await ejecutar(SCRIPT_MENU))?.[ELEMENTO]);
		await ejecutar(`${SCRIPT_MENU.replace('return h || null;', '')} h.dispatchEvent(new MouseEvent('click', { bubbles: true, composed: true }));`);
		await esperar(800);
		if ((await ejecutar(`return document.querySelector('[name=pass]').value`)) !== '') throw new Error('un clic sintético rellenó');

		paso('shadow DOM abierto + honeypot invisible');
		await ir(`${base}/shadow`);
		const pass = await hasta('campo dentro del shadow root', async () => (await ejecutar(`return document.getElementById('anfitrion').shadowRoot.querySelector('[name=p]')`))?.[ELEMENTO]);
		await clicReal(pass);
		await clicReal(await hasta('el menú inline', async () => (await ejecutar(SCRIPT_MENU))?.[ELEMENTO]));
		await hasta('relleno dentro del shadow root', async () =>
			(await ejecutar(`return document.getElementById('anfitrion').shadowRoot.querySelector('[name=p]').value`)) === 'secreto-e2e-123'
		);
		if ((await ejecutar(`return document.getElementById('trampa').value`)) !== '') throw new Error('rellenó el honeypot');

		paso('comparación visual del popup');
		await abrirPaginaDeExtension(`${origenExtension}/popup/index.html`);
		await wd('POST', s('/window/rect'), { width: 1200, height: 900 }).catch(() => {});
		const cuerpo = await elemento('body');
		// Sin el cursor que parpadea en el campo con foco (si no, la captura
		// depende del instante en que se toma).
		await ejecutar(`const e = document.createElement('style'); e.textContent = '* { caret-color: transparent !important; }'; document.head.append(e);`);
		// Estable: dos capturas seguidas iguales (fuentes y estado inicial ya cargados).
		let previa = null;
		const png = await hasta('popup estable', async () => {
			await esperar(400);
			const actual = await wd('GET', s(`/element/${cuerpo}/screenshot`));
			const igual = previa === actual;
			previa = actual;
			return igual ? Buffer.from(actual, 'base64') : null;
		}, 20_000);
		const nombre = `popup-${NAVEGADOR}-${process.platform}.png`;
		mkdirSync(resolve(raiz, 'e2e/resultados'), { recursive: true });
		writeFileSync(resolve(raiz, 'e2e/resultados', nombre), png);
		const referencia = resolve(raiz, 'e2e/referencias', nombre);
		if (!existsSync(referencia) || process.env.ELLKAN_E2E_ACTUALIZAR === '1') {
			mkdirSync(dirname(referencia), { recursive: true });
			writeFileSync(referencia, png);
			console.warn(`  ⚠ referencia ${nombre} creada/actualizada con esta corrida: revisarla y commitearla`);
		} else {
			const d = diferencia(decodificarPng(readFileSync(referencia)), decodificarPng(png));
			console.log(`  diferencia con la referencia: ${(d * 100).toFixed(2)}%`);
			if (d > 0.01) throw new Error(`el popup cambió (${(d * 100).toFixed(2)}% de píxeles): ver e2e/resultados/${nombre}`);
		}

		console.log(`✔ [${NAVEGADOR}] autofill y popup OK`);
	} finally {
		await wd('DELETE', s('')).catch(() => {});
		http.close();
	}
}

main().catch((e) => {
	console.error(`✘ [${NAVEGADOR}] ${e.message}`);
	process.exit(1);
});
