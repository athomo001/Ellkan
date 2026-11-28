// Autor: Athan Espinoza
//
// Pendiente #62: prueba de punta a punta de la app de escritorio REAL (el
// binario de Tauri con su WebView) por WebDriver, con `tauri-driver`.
// Sin dependencias: habla el protocolo W3C WebDriver con `fetch`.
//
// Recorre el primer uso: elegir bóveda local → crear la cuenta → entrar →
// guardar el kit de recuperación → crear una clave → verla en la lista →
// bloquear → desbloquear con la contraseña.
//
// Uso (lo arma `.github/workflows/ci.yml`, job «App de escritorio (e2e)»):
//   1. compilar la app: `tauri build --debug --no-bundle`
//   2. levantar `tauri-driver` (Windows: con `--native-driver msedgedriver.exe`
//      de la misma versión que WebView2; Linux: `WebKitWebDriver` + Xvfb), con
//      `APPDATA`/`XDG_DATA_HOME` y `ELLKAN_CONFIG_DIR` apuntando a carpetas
//      vacías (si no, usa la bóveda real del usuario)
//   3. `ELLKAN_E2E_APP=<ruta del binario> node app-escritorio/e2e/escritorio.e2e.mjs`
// Con otra instancia de Ellkan abierta la prueba no sirve (instancia única).

const DRIVER = process.env.ELLKAN_E2E_DRIVER ?? 'http://127.0.0.1:4444';
const APP = process.env.ELLKAN_E2E_APP;
if (!APP) {
	console.error('falta ELLKAN_E2E_APP (ruta del binario de la app)');
	process.exit(2);
}

const ELEMENTO = 'element-6066-11e4-a52e-4f735466cecf';
const PASS = 'una-frase-de-prueba-bastante-larga-2026';
const EMAIL = 'e2e@ellkan.local';
const NOMBRE_CLAVE = `Clave e2e ${Date.now()}`;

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

async function hasta(descripcion, fn, ms = 30_000) {
	const fin = Date.now() + ms;
	let ultimo;
	while (Date.now() < fin) {
		try {
			const v = await fn();
			if (v) return v;
		} catch (e) {
			ultimo = e;
		}
		await esperar(300);
	}
	throw new Error(`tiempo agotado esperando: ${descripcion}${ultimo ? ` (${ultimo.message})` : ''}`);
}

let sesion;
const s = (ruta) => `/session/${sesion}${ruta}`;

async function buscar(selector, xpath = false) {
	const v = await wd('POST', s('/elements'), { using: xpath ? 'xpath' : 'css selector', value: selector });
	return v.map((e) => e[ELEMENTO]);
}
async function uno(selector, xpath = false, ms) {
	return hasta(`«${selector}»`, async () => (await buscar(selector, xpath))[0], ms);
}
async function clic(selector, xpath = false) {
	await wd('POST', s(`/element/${await uno(selector, xpath)}/click`), {});
}
async function escribir(id, texto) {
	await wd('POST', s(`/element/${id}/clear`), {}).catch(() => {});
	await wd('POST', s(`/element/${id}/value`), { text: texto });
}
async function ruta() {
	return new URL(await wd('GET', s('/url'))).pathname;
}
async function texto() {
	return wd('POST', s('/execute/sync'), { script: 'return document.body.innerText', args: [] });
}

function paso(n) {
	console.log(`▶ ${n}`);
}

async function main() {
	paso('abrir la app');
	const nueva = await wd('POST', '/session', {
		capabilities: { alwaysMatch: { browserName: 'wry', 'tauri:options': { application: APP } } }
	});
	sesion = nueva.sessionId;

	try {
		paso('primer uso: bóveda local');
		await uno('h1', false, 60_000);
		const pestanas = await buscar('button[role="tab"]');
		if (pestanas[0]) await wd('POST', s(`/element/${pestanas[0]}/click`), {});

		paso('crear la cuenta');
		await escribir(await uno('input[autocomplete="name"]'), 'Prueba e2e');
		await escribir(await uno('input[type="email"]'), EMAIL);
		const nuevas = await hasta('dos campos de contraseña', async () => {
			const v = await buscar('input[autocomplete="new-password"]');
			return v.length >= 2 ? v : null;
		});
		await escribir(nuevas[0], PASS);
		await escribir(nuevas[1], PASS);
		await clic('form button[type="submit"]');

		paso('entrar');
		await hasta('pantalla de login', async () => (await ruta()).startsWith('/login'), 60_000);
		await escribir(await uno('input[autocomplete="username"], input[type="email"]'), EMAIL);
		await escribir(await uno('input[autocomplete="current-password"]'), PASS);
		await clic('form button[type="submit"]');

		paso('kit de recuperación');
		const destino = await hasta('kit o bóveda', async () => {
			const r = await ruta();
			return r.startsWith('/onboarding/recovery-kit') || r.startsWith('/vault') ? r : null;
		}, 60_000);
		if (destino.startsWith('/onboarding/recovery-kit')) {
			// Copiar el kit habilita la confirmación «ya lo guardé».
			await clic("//button[contains(., 'Copiar') or contains(., 'Copy')]", true);
			await hasta('confirmación habilitada', async () => {
				const c = await uno('input[type="checkbox"]');
				return (await wd('GET', s(`/element/${c}/enabled`))) ? c : null;
			});
			await clic('input[type="checkbox"]');
			await clic('button.btn-primary');
			await hasta('bóveda', async () => (await ruta()).startsWith('/vault'), 30_000);
		}

		paso('crear una clave');
		await clic("//button[contains(., 'Nuevo recurso') or contains(., 'New item')]", true);
		const formulario = 'form.crear';
		await escribir(await uno(`${formulario} input[type="text"]`), NOMBRE_CLAVE);
		await escribir(await uno(`${formulario} input[type="password"]`), 'secreto-e2e');
		await clic(`${formulario} button[type="submit"]`);
		await hasta('la clave nueva en la lista', async () => (await texto()).includes(NOMBRE_CLAVE), 30_000);

		paso('bloquear (lo mismo que «Bloquear bóveda» de la bandeja) y desbloquear');
		await wd('POST', s('/execute/async'), {
			script:
				"const listo = arguments[arguments.length - 1]; window.__TAURI_INTERNALS__.invoke('plugin:event|emit', { event: 'bloquear-boveda', payload: null }).then(() => listo(true), (e) => listo(String(e)));",
			args: []
		});
		await hasta('pantalla de bloqueo', async () => !(await texto()).includes(NOMBRE_CLAVE), 15_000);
		await escribir(await uno('input[type="password"]', false, 15_000), PASS);
		await clic("//form[.//input[@type='password']]//button[@type='submit']", true);
		await hasta('la lista otra vez', async () => (await texto()).includes(NOMBRE_CLAVE), 30_000);

		console.log('✔ recorrido completo');
	} finally {
		await wd('DELETE', s('')).catch(() => {});
	}
}

main().catch((e) => {
	console.error(`✘ ${e.message}`);
	process.exit(1);
});
