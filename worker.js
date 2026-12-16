// Fénix TV - activación de dispositivos por código + cuentas + cobros (Mercado Pago)
// + panel de administración (/admin) + panel de clientes (/account).
//
// Requiere: un KV con el nombre de variable KV y estos secretos:
//   AUTH_SECRET, MP_ACCESS_TOKEN, MP_WEBHOOK_SECRET     (los de antes)
//   ADMIN_EMAIL, ADMIN_PASSWORD                         (tu acceso a /admin)
// Webhook en Mercado Pago:  https://TU-WORKER/api/webhooks/mercadopago
//   eventos: "Pagos" y "Planes y suscripciones"
//
// Páginas:  /activate (TV)  ·  /account (clientes)  ·  /admin (administrador)
//
// Para la app de TV (con el token de dispositivo que ya recibe al activarse):
//   GET  /api/profiles                      -> { profiles, max }
//   POST /api/profiles/create {name, av}    -> crea un perfil (el límite es igual a las conexiones del plan)
//   POST /api/profiles/delete {id, pin?}
//   POST /api/profiles/update {id, name?, av?, pin?}   -> cambia nombre / avatar (pin = el PIN actual, si el perfil tiene)
//   POST /api/profiles/verify {id, pin}                -> comprueba el PIN de un perfil
//   POST /api/profiles/pin {id, pin, current?}         -> pone, cambia o quita (pin = "") el PIN de 4 dígitos
//   GET  /api/profiles/data?id=                        -> { id, cont, fav }: lo guardado de ese perfil (Continuar viendo, favoritos)
//   POST /api/profiles/data {id, cont?, fav?}          -> guarda lo que se mande (lo que no se manda se queda como estaba)
//        Todo lo del perfil vive aquí: entra a ese perfil desde cualquier TV de la cuenta y encuentra lo mismo.
//        Los PIN se guardan en el servidor (solo su huella). La TV debe mandar el PIN actual para editar, cambiar,
//        quitar o eliminar un perfil protegido; el dueño desde /account (sesión web) puede quitarlo sin saberlo.
//        5 PIN incorrectos seguidos bloquean ese perfil 60 s (en todas las TVs).
//   POST /api/watch {profile, title, kind, state}   kind: movie | series | live ; state: "stop" al salir
//        la app lo manda al empezar a reproducir y luego cada `every` segundos (la respuesta lo indica);
//        es lo que aparece en "En vivo" del administrador.
//   POST /api/tv/panel-link                            -> { url, expires_in }: enlace de UN SOLO USO (2 min) para el QR "Tu cuenta" de la TV.
//   GET  /go?t=TICKET                                  -> el celular que escanea el QR entra a /account ya con la sesión iniciada.
//   POST /api/report {problem, note?, log?, build?}    -> la app de TV manda un reporte de problema (token de dispositivo).
//        Se guarda en KV 30 días y lo ves en /admin, pestaña "Reportes" (problema, nota, modelo de TV, cliente y registro).
//        Máximo 10 reportes por hora por TV.

const CODE_TTL = 900;          // el código dura 15 min
// Planes: precio mensual en MXN y conexiones incluidas.
const PLANS = {
  individual: { name: "Individual", price: 30, devices: 1 },
  duo:        { name: "Dúo",        price: 55, devices: 2 },
  familiar:   { name: "Familiar",   price: 80, devices: 4 },
};
const EXTRA_PRICE = 25;        // MXN extra al mes por cada conexión/perfil adicional
const MAX_EXTRAS = 6;          // tope de conexiones extra por cuenta
const POLL_EVERY = 3;          // la TV pregunta cada 3 s
const MONTH_OPTIONS = [1, 2, 3, 6, 12];   // meses que el cliente puede pagar por adelantado
const GRANT_MAX_DAYS = 3650;   // máximo de días que el admin puede sumar/restar de una vez
const HEARTBEAT_EVERY = 300;   // la app de TV avisa qué está viendo cada 5 min (cada aviso es 1 escritura en KV)
const WATCH_TTL = 420;         // si no avisa en 7 min, deja de aparecer como "viendo"
const ADMIN_TTL = 12 * 3600;   // la sesión del admin dura 12 h
const REPORT_TTL = 30 * 86400; // los reportes de problemas se borran solos a los 30 días
const REPORT_LOG_MAX = 20000;  // máximo de caracteres del registro (log) que guarda cada reporte
const REPORT_ID = /^\d{13}:[0-9a-f]{8}$/;
const DAY = 86400000;
const ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"; // sin 0/O, 1/I/L, U/V confusos
const enc = new TextEncoder();

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      if (req.method === "GET") {
        if (path === "/activate" || path === "/") return html(PAGE);
        if (path === "/account") return html(ACCOUNT_PAGE);
        if (path === "/admin") return html(ADMIN_PAGE);
        if (path === "/go") return panelGo(env, url);
      }
      if (path.startsWith("/api/") && !env.AUTH_SECRET) return json({ error: "Falta configurar AUTH_SECRET en Cloudflare" }, 500);
      if (req.method === "GET") {
        if (path === "/api/me") return me(req, env);
        if (path === "/api/plans") return plansInfo();
        if (path === "/api/billing") return billingGet(req, env);
        if (path === "/api/account") return accountGet(req, env);
        if (path === "/api/profiles") return profilesGet(req, env);
        if (path === "/api/profiles/data") return profileDataGet(req, env, url);
        if (path.startsWith("/api/admin/")) return adminGet(req, env, url, path);
        return json({ error: "No encontrado" }, 404);
      }
      if (req.method !== "POST") return json({ error: "No encontrado" }, 404);
      if (path.startsWith("/api/admin/")) return adminPost(req, env, path);

      switch (path) {
        case "/api/device/code": return deviceCode(req, env, url);
        case "/api/device/poll": return devicePoll(req, env);
        case "/api/device/lookup": return deviceLookup(req, env);
        case "/api/device/approve": return deviceApprove(req, env);
        case "/api/devices/remove": return deviceRemove(req, env);
        case "/api/auth/register": return register(req, env);
        case "/api/auth/login": return login(req, env);
        case "/api/auth/password": return changePassword(req, env);
        case "/api/billing/subscribe": return billingSubscribe(req, env, url);
        case "/api/billing/change": return billingChange(req, env);
        case "/api/billing/cancel": return billingCancel(req, env);
        case "/api/orders/create": return orderCreate(req, env, url);
        case "/api/profiles/create": return profilesCreate(req, env);
        case "/api/profiles/delete": return profilesDelete(req, env);
        case "/api/profiles/update": return profilesUpdate(req, env);
        case "/api/profiles/verify": return profilesVerify(req, env);
        case "/api/profiles/pin": return profilesPin(req, env);
        case "/api/profiles/data": return profileDataPut(req, env);
        case "/api/tv/panel-link": return panelLink(req, env, url);
        case "/api/watch": return watchPing(req, env);
        case "/api/friends": return friends(req, env);
        case "/api/report": return reportPost(req, env);
        case "/api/webhooks/mercadopago": return mpWebhook(req, env, url);
        default: return json({ error: "No encontrado" }, 404);
      }
    } catch (e) {
      console.log("Error del servidor", path, e && e.message);
      return json({ error: "Error del servidor" }, 500);
    }
  },
};

/* ---------------- Dispositivo ---------------- */

async function deviceCode(req, env, url) {
  if (!(await limit(env, "code:" + ip(req), 20, 600))) return json({ error: "Demasiados intentos" }, 429);
  const b = await body(req);
  let user_code = "";
  for (let i = 0; i < 5; i++) {              // evita choques de código
    const c = randomCode(6);
    if (!(await env.KV.get("uc:" + c))) { user_code = c; break; }
  }
  if (!user_code) return json({ error: "Intenta de nuevo" }, 503);
  const device_code = hex(32);
  const rec = { user_code, device_id: str(b.device_id, 64), model: str(b.model, 40), status: "pending" };
  await env.KV.put("dc:" + device_code, JSON.stringify(rec), { expirationTtl: CODE_TTL });
  await env.KV.put("uc:" + user_code, device_code, { expirationTtl: CODE_TTL });
  return json({
    device_code, user_code,
    verification_uri: url.origin + "/activate",
    expires_in: CODE_TTL, interval: POLL_EVERY,
  });
}

async function devicePoll(req, env) {
  const { device_code } = await body(req);
  const rec = device_code && (await env.KV.get("dc:" + device_code, "json"));
  if (!rec) return json({ status: "expired" });
  if (rec.status !== "authorized") return json({ status: "pending" });
  // entrega el token una sola vez
  await env.KV.delete("dc:" + device_code);
  await env.KV.delete("uc:" + rec.user_code);
  return json({ status: "authorized", token: rec.token, email: rec.email });
}

async function deviceLookup(req, env) {
  if (!(await limit(env, "look:" + ip(req), 15, 600))) return json({ error: "Demasiados intentos. Espera unos minutos." }, 429);
  const rec = await findByUserCode(env, (await body(req)).user_code);
  if (!rec) return json({ error: "Código inválido o vencido" }, 404);
  return json({ ok: true, model: rec.model || "" });
}

async function deviceApprove(req, env) {
  const sess = await readToken(env, bearer(req));
  if (!sess || sess.t !== "web") return json({ error: "Sesión no válida" }, 401);
  const code = clean((await body(req)).user_code);
  const dcode = code && (await env.KV.get("uc:" + code));
  const rec = dcode && (await env.KV.get("dc:" + dcode, "json"));
  if (!rec) return json({ error: "Código inválido o vencido" }, 404);
  const u = await env.KV.get("user:" + sess.e, "json");
  if (!u) return json({ error: "Sesión no válida" }, 401);
  if (!isActive(u)) return json({ error: "plan" }, 402);   // sin plan activo no se activan TVs
  const max = maxDevices(u);
  let list = (await env.KV.get("ud:" + sess.e, "json")) || [];
  // la misma TV que se vuelve a activar reemplaza su registro anterior (no cuenta doble)
  const old = rec.device_id ? list.filter((d) => d.device_id === rec.device_id) : [];
  for (const o of old) { await env.KV.delete("dev:" + o.id); await env.KV.delete("nw:" + o.id); }
  list = list.filter((d) => old.indexOf(d) < 0);
  if (list.length >= max) {
    await saveDevices(env, sess.e, list, u);
    const extra = u.extra || 0;
    return json({ error: "limit", max, extra, extra_price: EXTRA_PRICE, can_extend: extra < MAX_EXTRAS, auto: subActive(u), devices: list.map((d) => ({ id: d.id, model: d.model, at: d.at })) }, 403);
  }
  const id = hex(12);
  const token = await signToken(env, { t: "dev", id, e: sess.e });
  await env.KV.put("dev:" + id, JSON.stringify({ email: sess.e, device_id: rec.device_id, model: rec.model, at: Date.now() }));
  list.push({ id, device_id: rec.device_id, model: rec.model, at: Date.now() });
  await saveDevices(env, sess.e, list, u);
  rec.status = "authorized"; rec.token = token; rec.email = sess.e;
  await env.KV.put("dc:" + dcode, JSON.stringify(rec), { expirationTtl: 120 });
  return json({ ok: true });
}

// Guarda la lista de TVs y deja el conteo en el registro del usuario (lo usa el panel de admin).
async function saveDevices(env, e, list, u) {
  await env.KV.put("ud:" + e, JSON.stringify(list));
  u = u || (await env.KV.get("user:" + e, "json"));
  if (u) { u.nd = list.length; await putUser(env, e, u); }
}

async function removeDevice(env, e, id) {
  const list = (await env.KV.get("ud:" + e, "json")) || [];
  if (!list.some((d) => d.id === id)) return false;
  await env.KV.delete("dev:" + id); // la TV pierde acceso
  await env.KV.delete("nw:" + id);
  await saveDevices(env, e, list.filter((d) => d.id !== id));
  return true;
}

async function deviceRemove(req, env) {
  const sess = await readToken(env, bearer(req));
  if (!sess || sess.t !== "web") return json({ error: "Sesión no válida" }, 401);
  const id = str((await body(req)).id, 40);
  if (!(await removeDevice(env, sess.e, id))) return json({ error: "No encontrado" }, 404);
  return json({ ok: true });
}

async function findByUserCode(env, raw) {
  const code = clean(raw);
  const dcode = code && (await env.KV.get("uc:" + code));
  const rec = dcode && (await env.KV.get("dc:" + dcode, "json"));
  return rec && rec.status === "pending" ? rec : null;
}

/* ---------------- QR "Tu cuenta": de la TV al panel con la sesión ya iniciada ---------------- */
// La TV (con su token de dispositivo) pide un ticket aleatorio de un solo uso que dura PANEL_LINK_TTL segundos y lo muestra como QR.
// El QR solo lleva ese ticket, nunca el token de la TV. Al abrirlo, /go lo canjea (se borra), guarda la sesión web en el
// navegador del celular y lo manda a /account. Si el ticket ya se usó, venció o no existe, simplemente cae en /account normal.
const PANEL_LINK_TTL = 120;

async function panelLink(req, env, url) {
  const p = await verifyDevice(req, env);
  if (!p) return json({ error: "No autorizado" }, 401);
  if (!(await limit(env, "plk:" + p.id, 30, 600))) return json({ error: "Demasiados intentos" }, 429);
  const t = b64u(crypto.getRandomValues(new Uint8Array(18)));          // 24 caracteres: el enlace queda corto para el QR
  await env.KV.put("pl:" + t, JSON.stringify({ e: p.e }), { expirationTtl: PANEL_LINK_TTL });
  return json({ url: url.origin + "/go?t=" + t, expires_in: PANEL_LINK_TTL });
}

async function panelGo(env, url) {
  const back = () => Response.redirect(url.origin + "/account", 302);
  if (!env.AUTH_SECRET) return back();
  const t = url.searchParams.get("t") || "";
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(t)) return back();
  const rec = await env.KV.get("pl:" + t, "json");
  if (!rec || !rec.e) return back();
  await env.KV.delete("pl:" + t);                                      // un solo uso
  const u = await env.KV.get("user:" + rec.e, "json");
  if (!u) return back();
  const js = (v) => JSON.stringify(v).replace(/</g, "\\u003c");
  const token = await webToken(env, rec.e);
  return html(`<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Fénix TV</title></head>
<body style="margin:0;height:100vh;display:grid;place-items:center;background:#0A0B14;color:#9AA3C7;font:18px system-ui,sans-serif">Abriendo tu cuenta…
<script>try{localStorage.setItem("ftv_s",${js(token)});localStorage.setItem("ftv_e",${js(rec.e)})}catch(e){}location.replace("/account")</script></body></html>`);
}

/* ---------------- Cuentas ---------------- */

async function register(req, env) {
  if (!(await limit(env, "reg:" + ip(req), 10, 3600))) return json({ error: "Demasiados intentos" }, 429);
  const { email, password } = await body(req);
  const e = normEmail(email);
  if (!e) return json({ error: "Escribe un correo válido" }, 400);
  if (typeof password !== "string" || password.length < 8) return json({ error: "La contraseña debe tener al menos 8 caracteres" }, 400);
  if (await env.KV.get("user:" + e)) return json({ error: "Ese correo ya tiene cuenta. Inicia sesión." }, 409);
  const token = await webToken(env, e);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  await putUser(env, e, { email: e, salt: b64u(salt), hash: await hashPw(password, salt), plan: null, extra: 0, sub: null, nd: 0, np: 0, at: Date.now() });
  return json({ token, email: e });
}

async function login(req, env) {
  const { email, password } = await body(req);
  const e = normEmail(email);
  if (!e || typeof password !== "string") return json({ error: "Correo o contraseña incorrectos" }, 401);
  if (!(await limit(env, "login:" + e, 10, 900))) return json({ error: "Demasiados intentos. Espera unos minutos." }, 429);
  const u = await env.KV.get("user:" + e, "json");
  const ok = u && same(await hashPw(password, unb64u(u.salt)), u.hash);
  if (!ok) return json({ error: "Correo o contraseña incorrectos" }, 401);
  return json({ token: await webToken(env, e), email: e });
}

async function changePassword(req, env) {
  const w = await webUser(req, env);
  if (!w) return json({ error: "Sesión no válida" }, 401);
  if (!(await limit(env, "pwc:" + w.e, 10, 900))) return json({ error: "Demasiados intentos. Espera unos minutos." }, 429);
  const b = await body(req);
  if (typeof b.old !== "string" || !same(await hashPw(b.old, unb64u(w.u.salt)), w.u.hash)) return json({ error: "La contraseña actual no es correcta" }, 403);
  if (typeof b.password !== "string" || b.password.length < 8) return json({ error: "La contraseña nueva debe tener al menos 8 caracteres" }, 400);
  await setPassword(env, w.e, w.u, b.password);
  return json({ ok: true });
}

async function setPassword(env, e, u, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  u.salt = b64u(salt); u.hash = await hashPw(password, salt);
  await putUser(env, e, u);
}

// La TV lo consulta para mostrar su plan y cuándo vence (junto al reloj). expires_at va en ISO UTC; sin vencimiento conocido se omite.
async function me(req, env) {
  const p = await verifyDevice(req, env);
  if (!p) return json({ error: "No autorizado" }, 401);
  const u = await env.KV.get("user:" + p.e, "json");
  if (!u) return json({ error: "No autorizado" }, 401);
  const ends = endsAt(u);
  const out = { email: p.e, plan: u.plan || null, plan_name: PLANS[u.plan] ? PLANS[u.plan].name : null };
  if (ends) out.expires_at = new Date(ends).toISOString().replace(/\.\d+Z$/, "Z");
  return json(out);
}

// Úsalo en tu panel para proteger /vod.json y /channels.json: if (!(await verifyDevice(request, env))) return 401
export async function verifyDevice(req, env) {
  const p = await readToken(env, bearer(req));
  if (!p || p.t !== "dev") return null;
  const d = await env.KV.get("dev:" + p.id, "json");
  if (!d) return null;                                    // si se borra dev:<id>, la TV pierde acceso
  const u = await env.KV.get("user:" + p.e, "json");
  if (!isActive(u)) return null;                          // plan vencido o cuenta desactivada: también
  p.model = d.model || "";
  return p;
}

/* ---------------- Planes, acceso y cobro (Mercado Pago) ---------------- */
// Una cuenta tiene acceso si NO está desactivada, tiene plan y además:
//   - su cobro automático está autorizado (u.sub.status === "authorized"), o
//   - le quedan días pagados por adelantado o regalados por el admin (u.until > ahora).

const planOk = (p) => typeof p === "string" && Object.prototype.hasOwnProperty.call(PLANS, p);
const monthly = (u) => (PLANS[u.plan] ? PLANS[u.plan].price + EXTRA_PRICE * (u.extra || 0) : 0);
const maxDevices = (u) => (PLANS[u.plan] ? PLANS[u.plan].devices + (u.extra || 0) : 0);
const subActive = (u) => !!(u && u.sub && u.sub.status === "authorized");
const manualActive = (u) => !!(u && u.until && u.until > Date.now());
const isActive = (u) => !!(u && !u.off && PLANS[u.plan] && (subActive(u) || manualActive(u)));
const ascii = (t) => t.normalize("NFD").replace(/[̀-ͯ]/g, "");
const emailRef = (e) => b64u(enc.encode(e));
const refEmail = (ref) => { try { return normEmail(new TextDecoder().decode(unb64u(String(ref)))); } catch { return ""; } };

// Metadata del usuario en KV: el panel de admin lista a todos con un solo list() sin leer cada registro.
const userMeta = (u) => ({ p: u.plan || "", x: u.extra || 0, ut: u.until || 0, s: (u.sub && u.sub.status) || "", nx: (u.sub && u.sub.next) || "", o: u.off ? 1 : 0, nd: u.nd || 0, np: u.np || 0, at: u.at || 0 });
const putUser = (env, e, u) => env.KV.put("user:" + e, JSON.stringify(u), { metadata: userMeta(u) });
const userFromMeta = (e, m) => ({ email: e, plan: m.p || null, extra: m.x || 0, until: m.ut || 0, off: !!m.o, nd: m.nd || 0, np: m.np || 0, at: m.at || 0, sub: m.s ? { status: m.s, next: m.nx || null } : null });

// Hasta cuándo tiene acceso (ms) o null.
function endsAt(u) {
  let t = 0;
  if (u.until && u.until > Date.now()) t = u.until;
  if (subActive(u) && u.sub.next) { const n = Date.parse(u.sub.next); if (n > t) t = n; }
  return t || null;
}
const daysLeft = (u) => { const t = endsAt(u); return t ? Math.max(0, Math.ceil((t - Date.now()) / DAY)) : 0; };
function stateOf(u) {                                      // active | expired | none | off
  if (u.off) return "off";
  if (isActive(u)) return "active";
  const history = u.until || (u.sub && u.sub.status && u.sub.status !== "pending");
  return history && PLANS[u.plan] ? "expired" : "none";
}

const summary = (u, used) => ({
  active: isActive(u), state: stateOf(u), status: (u.sub && u.sub.status) || "none",
  auto: subActive(u), off: !!u.off,
  plan: u.plan || null, plan_name: PLANS[u.plan] ? PLANS[u.plan].name : null,
  extra: u.extra || 0, extra_price: EXTRA_PRICE,
  devices_used: used, devices_max: maxDevices(u), profiles_max: maxDevices(u),
  price: monthly(u), next_payment: (u.sub && u.sub.next) || null,
  until: u.until || 0, ends_at: endsAt(u), days_left: daysLeft(u),
});

async function webUser(req, env) {
  const s = await readToken(env, bearer(req));
  if (!s || s.t !== "web") return null;
  const u = await env.KV.get("user:" + s.e, "json");
  return u ? { e: s.e, u } : null;
}

async function mp(env, method, path, data) {
  if (!env.MP_ACCESS_TOKEN) return { ok: false, status: 500, d: { message: "falta MP_ACCESS_TOKEN en Cloudflare" } };
  const r = await fetch("https://api.mercadopago.com" + path, {
    method,
    headers: { Authorization: "Bearer " + env.MP_ACCESS_TOKEN, "Content-Type": "application/json" },
    body: data ? JSON.stringify(data) : undefined,
  });
  return { ok: r.ok, status: r.status, d: await r.json().catch(() => ({})) };
}

const plansInfo = () => json({ plans: Object.entries(PLANS).map(([id, p]) => ({ id, ...p })), extra_price: EXTRA_PRICE, months: MONTH_OPTIONS, max_extras: MAX_EXTRAS });

async function billingGet(req, env) {
  const w = await webUser(req, env);
  if (!w) return json({ error: "Sesión no válida" }, 401);
  if (w.u.sub && w.u.sub.status === "pending") {          // no dependemos solo del webhook al volver del pago
    await syncPreapproval(env, w.u.sub.id);
    w.u = (await env.KV.get("user:" + w.e, "json")) || w.u;
  }
  const used = ((await env.KV.get("ud:" + w.e, "json")) || []).length;
  return json(summary(w.u, used));
}

// Crea la suscripción y devuelve el link de Mercado Pago donde el cliente autoriza el cobro mensual.
async function billingSubscribe(req, env, url) {
  const w = await webUser(req, env);
  if (!w) return json({ error: "Sesión no válida" }, 401);
  if (!(await limit(env, "sub:" + w.e, 10, 3600))) return json({ error: "Demasiados intentos. Espera un poco." }, 429);
  const b = await body(req);
  const plan = b.plan;
  if (!planOk(plan)) return json({ error: "Plan no válido" }, 400);
  if (w.u.off) return json({ error: "Tu cuenta está desactivada. Contacta al administrador." }, 403);
  if (subActive(w.u)) return json({ error: "Ya tienes cobro automático activo. Cámbialo desde tu cuenta." }, 409);
  const back = b.back === "account" ? "/account?paid=1" : "/activate?paid=1";
  const r = await mp(env, "POST", "/preapproval", {
    reason: "Fenix TV plan " + ascii(PLANS[plan].name),   // solo ASCII: MP rechaza acentos/símbolos en algunos campos
    external_reference: emailRef(w.e),                     // sin @ ni puntos: solo letras, números, - y _
    payer_email: w.e,                                     // Mercado Pago lo exige en suscripciones sin plan
    back_url: url.origin + back,
    auto_recurring: { frequency: 1, frequency_type: "months", transaction_amount: PLANS[plan].price, currency_id: "MXN" },
    status: "pending",
  });
  if (!r.ok || !r.d.init_point) {
    console.log("MP preapproval error", r.status, JSON.stringify(r.d));  // se ve en Logs de Cloudflare
    // Detalle de Mercado Pago visible en pantalla mientras pruebas (quítalo al salir a producción)
    const why = (r.d && (r.d.message || r.d.error)) || "";
    return json({ error: "No se pudo iniciar el pago (Mercado Pago " + r.status + (why ? ": " + String(why).slice(0, 160) : "") + ")" }, 502);
  }
  w.u.plan = plan; w.u.extra = 0; w.u.sub = { id: r.d.id, status: "pending" };
  await putUser(env, w.e, w.u);
  return json({ url: r.d.init_point });
}

// Cambia de plan y/o agrega conexiones extra (+$25 c/u). El nuevo monto se cobra desde el siguiente pago.
// Solo para cuentas con cobro automático; las demás pagan sus extras al renovar (/api/orders/create).
async function billingChange(req, env) {
  const w = await webUser(req, env);
  if (!w) return json({ error: "Sesión no válida" }, 401);
  if (!subActive(w.u)) return json({ error: "Tu cuenta no tiene cobro automático. Agrega conexiones extra al pagar tus meses desde Mi cuenta." }, 409);
  const b = await body(req);
  const plan = b.plan === undefined ? w.u.plan : b.plan;
  const extra = b.extra === undefined ? (w.u.extra || 0) : b.extra;
  if (!planOk(plan) || !Number.isInteger(extra) || extra < 0 || extra > MAX_EXTRAS) return json({ error: "Datos no válidos" }, 400);
  const used = ((await env.KV.get("ud:" + w.e, "json")) || []).length;
  const max = PLANS[plan].devices + extra;
  if (used > max) return json({ error: "Tienes " + used + " dispositivos activados. Quita " + (used - max) + " antes de bajar a " + max + "." }, 409);
  const profs = (await getProfiles(env, w.e)).length;
  if (profs > max) return json({ error: "Tienes " + profs + " perfiles. Quita " + (profs - max) + " antes de bajar a " + max + "." }, 409);
  const amount = PLANS[plan].price + EXTRA_PRICE * extra;
  if (amount !== monthly(w.u)) {
    const r = await mp(env, "PUT", "/preapproval/" + encodeURIComponent(w.u.sub.id), {
      auto_recurring: { transaction_amount: amount, currency_id: "MXN" },
    });
    if (!r.ok) return json({ error: "No se pudo actualizar el cobro. Intenta de nuevo." }, 502);
  }
  w.u.plan = plan; w.u.extra = extra;
  await putUser(env, w.e, w.u);
  return json(summary(w.u, used));
}

async function billingCancel(req, env) {
  const w = await webUser(req, env);
  if (!w) return json({ error: "Sesión no válida" }, 401);
  if (!w.u.sub || !w.u.sub.id || w.u.sub.status === "cancelled") return json({ error: "No tienes cobro automático" }, 409);
  const r = await mp(env, "PUT", "/preapproval/" + encodeURIComponent(w.u.sub.id), { status: "cancelled" });
  if (!r.ok) return json({ error: "No se pudo cancelar. Intenta de nuevo." }, 502);
  w.u.sub.status = "cancelled";
  await putUser(env, w.e, w.u);
  return json({ ok: true });
}

// Pago único por adelantado (1, 2, 3, 6 o 12 meses): crea la orden y devuelve el link de Mercado Pago.
// Los días se suman cuando Mercado Pago avisa por webhook que el pago fue aprobado (creditPayment).
async function orderCreate(req, env, url) {
  const w = await webUser(req, env);
  if (!w) return json({ error: "Sesión no válida" }, 401);
  if (!(await limit(env, "ord:" + w.e, 15, 3600))) return json({ error: "Demasiados intentos. Espera un poco." }, 429);
  if (w.u.off) return json({ error: "Tu cuenta está desactivada. Contacta al administrador." }, 403);
  const b = await body(req);
  const months = b.months;
  if (MONTH_OPTIONS.indexOf(months) < 0) return json({ error: "Elige cuántos meses quieres pagar" }, 400);
  // con cobro automático activo no se cambia plan ni extras aquí (eso se hace con "Cambiar plan / conexiones")
  const auto = subActive(w.u);
  const plan = auto || b.plan === undefined ? w.u.plan : b.plan;
  const extra = auto || b.extra === undefined ? (w.u.extra || 0) : b.extra;
  if (!planOk(plan) || !Number.isInteger(extra) || extra < 0 || extra > MAX_EXTRAS) return json({ error: "Elige un plan" }, 400);
  const max = PLANS[plan].devices + extra;
  const used = ((await env.KV.get("ud:" + w.e, "json")) || []).length;
  if (used > max) return json({ error: "Tienes " + used + " dispositivos activados. Quita " + (used - max) + " o agrega conexiones extra." }, 409);
  const profs = (await getProfiles(env, w.e)).length;
  if (profs > max) return json({ error: "Tienes " + profs + " perfiles. Quita " + (profs - max) + " o agrega conexiones extra." }, 409);
  const amount = (PLANS[plan].price + EXTRA_PRICE * extra) * months;
  const id = hex(12);
  await env.KV.put("ord:" + id, JSON.stringify({ e: w.e, plan, extra, months, amount, at: Date.now() }), { expirationTtl: 30 * DAY / 1000 });
  const r = await mp(env, "POST", "/checkout/preferences", {
    items: [{ id: plan, title: "Fenix TV " + ascii(PLANS[plan].name) + " - " + months + (months === 1 ? " mes" : " meses"), quantity: 1, currency_id: "MXN", unit_price: amount }],
    payer: { email: w.e },
    external_reference: id,
    notification_url: url.origin + "/api/webhooks/mercadopago",
    back_urls: { success: url.origin + "/account?paid=1", pending: url.origin + "/account?paid=1", failure: url.origin + "/account" },
    auto_return: "approved",
  });
  if (!r.ok || !r.d.init_point) {
    console.log("MP preference error", r.status, JSON.stringify(r.d));
    const why = (r.d && (r.d.message || r.d.error)) || "";
    return json({ error: "No se pudo iniciar el pago (Mercado Pago " + r.status + (why ? ": " + String(why).slice(0, 160) : "") + ")" }, 502);
  }
  return json({ url: r.d.init_point });
}

// Suma los días de una orden cuando Mercado Pago confirma el pago. Es idempotente por id de pago.
async function creditPayment(env, pay) {
  if (!pay || pay.status !== "approved" || !pay.external_reference) return;
  const ord = await env.KV.get("ord:" + pay.external_reference, "json");
  if (!ord) return;                                        // pago que no viene de una orden (p. ej. cobro de suscripción)
  const mark = "paid:" + pay.id;
  if (await env.KV.get(mark)) return;                      // ya acreditado
  if (Number(pay.transaction_amount) + 0.001 < ord.amount) { console.log("Pago menor a la orden", pay.id, pay.transaction_amount, ord.amount); return; }
  await env.KV.put(mark, "1", { expirationTtl: 60 * DAY / 1000 });
  const u = await env.KV.get("user:" + ord.e, "json");
  if (!u) return;
  u.until = Math.max(Date.now(), u.until || 0) + ord.months * 30 * DAY;
  if (!subActive(u)) { u.plan = ord.plan; u.extra = ord.extra; }
  await putUser(env, ord.e, u);
  await logPayment(env, { e: ord.e, amt: ord.amount, kind: "mp", months: ord.months, plan: ord.plan });
}

// Historial de pagos: uno general (pay:, el más nuevo primero) y uno por cliente (pu:).
async function logPayment(env, p) {
  const at = Date.now();
  const rev = String(9999999999999 - at).padStart(13, "0") + ":" + hex(4);
  const meta = { e: p.e, a: p.amt || 0, k: p.kind, m: p.months || 0, d: p.days || 0, pl: p.plan || "", at, n: str(p.note || "", 60) };
  await env.KV.put("pay:" + rev, "1", { metadata: meta });
  await env.KV.put("pu:" + emailRef(p.e) + ":" + rev, "1", { metadata: meta });
}
const payRow = (k) => { const m = k.metadata || {}; return { at: m.at || 0, email: m.e || "", amount: m.a || 0, kind: m.k || "", months: m.m || 0, days: m.d || 0, plan: m.pl || "", note: m.n || "" }; };

// Cobro mensual de una suscripción: solo se registra en el historial (el acceso lo da el estado de la suscripción).
async function recordAuthorizedPayment(env, id) {
  const r = await mp(env, "GET", "/authorized_payments/" + encodeURIComponent(id));
  if (!r.ok) return false;
  const d = r.d || {};
  const paid = d.status === "processed" || (d.payment && d.payment.status === "approved");
  if (!paid || !d.preapproval_id) return true;
  const mark = "paid:a" + d.id;
  if (await env.KV.get(mark)) return true;
  await env.KV.put(mark, "1", { expirationTtl: 400 * DAY / 1000 });
  await syncPreapproval(env, d.preapproval_id);
  const pre = await mp(env, "GET", "/preapproval/" + encodeURIComponent(d.preapproval_id));
  const e = pre.ok ? refEmail(pre.d.external_reference) : "";
  if (!e) { console.log("Cobro automático sin cliente", d.id); return true; }
  await logPayment(env, { e, amt: Number(d.transaction_amount) || 0, kind: "auto", months: 1 });
  return true;
}

// Lee la suscripción en Mercado Pago (fuente de verdad) y actualiza al usuario.
async function syncPreapproval(env, id) {
  const r = await mp(env, "GET", "/preapproval/" + encodeURIComponent(id));
  if (!r.ok) return false;
  const e = refEmail(r.d.external_reference);
  const u = e && (await env.KV.get("user:" + e, "json"));
  if (!u || !u.sub || u.sub.id !== r.d.id) return true;   // suscripción vieja o ajena: se ignora
  u.sub.status = r.d.status;                              // authorized | pending | paused | cancelled
  u.sub.next = r.d.next_payment_date || null;
  await putUser(env, e, u);
  return true;
}

async function mpWebhook(req, env, url) {
  if (!env.MP_WEBHOOK_SECRET || !env.MP_ACCESS_TOKEN) return json({ error: "Falta configurar Mercado Pago" }, 500);
  const b = await body(req);
  const dataId = String(url.searchParams.get("data.id") || (b.data && b.data.id) || "").toLowerCase();
  const sig = req.headers.get("x-signature") || "";
  const ts = (sig.match(/ts=([^,]+)/) || [])[1];
  const v1 = (sig.match(/v1=([a-f0-9]+)/) || [])[1];
  const manifest = "id:" + dataId + ";request-id:" + (req.headers.get("x-request-id") || "") + ";ts:" + ts + ";";
  if (!dataId || !ts || !v1 || !same(await hmacHex(env.MP_WEBHOOK_SECRET, manifest), v1)) return json({ error: "Firma no válida" }, 401);
  const type = b.type || url.searchParams.get("type") || url.searchParams.get("topic");
  if (type === "subscription_preapproval") {
    if (!(await syncPreapproval(env, dataId))) return json({ error: "Reintenta" }, 500);  // MP reintenta solo
  } else if (type === "payment") {
    const r = await mp(env, "GET", "/v1/payments/" + encodeURIComponent(dataId));    // se confirma con Mercado Pago, no con el aviso
    if (!r.ok) return json({ error: "Reintenta" }, 500);
    await creditPayment(env, r.d);
  } else if (type === "subscription_authorized_payment") {
    if (!(await recordAuthorizedPayment(env, dataId))) return json({ error: "Reintenta" }, 500);
  }
  return json({ ok: true });
}

async function hmacHex(secret, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return [...new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(msg)))].map((x) => x.toString(16).padStart(2, "0")).join("");
}

/* ---------------- Perfiles y "viendo ahora" ---------------- */
// Los perfiles por cuenta son tantos como conexiones tenga el plan (plan + extras).

const getProfiles = async (env, e) => (await env.KV.get("pf:" + e, "json")) || [];

// Lo que se enseña de un perfil: nunca la huella del PIN, solo si lo tiene (lock).
const pubP = (p) => ({ id: p.id, name: p.name, av: p.av, at: p.at, lock: !!p.pin });
const isPin = (v) => typeof v === "string" && /^\d{4}$/.test(v);
const pinRec = async (pin) => { const salt = crypto.getRandomValues(new Uint8Array(16)); return { s: b64u(salt), h: await hashPw(pin, salt) }; };

// Comprueba el PIN de un perfil. Devuelve null si está bien (o si el perfil no tiene PIN) o la respuesta de error.
// 5 fallos seguidos bloquean el perfil 60 s, en todas las TVs.
async function pinCheck(env, e, p, pin) {
  if (!p.pin) return null;
  const k = "pinf:" + e + ":" + p.id;
  const n = parseInt((await env.KV.get(k)) || "0", 10);
  if (n >= 5) return json({ error: "locked", wait: 60 }, 429);
  if (isPin(pin) && (await hashPw(pin, unb64u(p.pin.s))) === p.pin.h) { if (n) await env.KV.delete(k); return null; }
  await env.KV.put(k, String(n + 1), { expirationTtl: 60 });
  return n + 1 >= 5 ? json({ error: "locked", wait: 60 }, 429) : json({ error: "pin" }, 403);
}

async function saveProfiles(env, e, list, u) {
  await env.KV.put("pf:" + e, JSON.stringify(list));
  u = u || (await env.KV.get("user:" + e, "json"));
  if (u) { u.np = list.length; await putUser(env, e, u); }
}

// Acepta el token web (panel de clientes) o el de dispositivo (app de TV).
async function anyUser(req, env) {
  const s = await readToken(env, bearer(req));
  if (!s) return null;
  if (s.t === "web") {
    const u = await env.KV.get("user:" + s.e, "json");
    return u ? { e: s.e, u } : null;
  }
  if (s.t === "dev") {
    const p = await verifyDevice(req, env);
    if (!p) return null;
    const u = await env.KV.get("user:" + p.e, "json");
    return u ? { e: p.e, u, dev: p.id } : null;
  }
  return null;
}

async function profilesGet(req, env) {
  const a = await anyUser(req, env);
  if (!a) return json({ error: "Sesión no válida" }, 401);
  return json({ profiles: (await getProfiles(env, a.e)).map(pubP), max: isActive(a.u) ? maxDevices(a.u) : 0 });
}

async function profilesCreate(req, env) {
  const a = await anyUser(req, env);
  if (!a) return json({ error: "Sesión no válida" }, 401);
  if (!isActive(a.u)) return json({ error: "plan" }, 402);
  const b = await body(req);
  const name = str(b.name, 24).trim().replace(/\s+/g, " ");
  if (!name) return json({ error: "Escribe un nombre para el perfil" }, 400);
  const list = await getProfiles(env, a.e);
  const max = maxDevices(a.u);
  if (list.length >= max) return json({ error: "limit", max, extra: a.u.extra || 0, extra_price: EXTRA_PRICE, can_extend: (a.u.extra || 0) < MAX_EXTRAS, auto: subActive(a.u) }, 403);
  if (list.some((p) => p.name.toLowerCase() === name.toLowerCase())) return json({ error: "Ya tienes un perfil con ese nombre" }, 409);
  const p = { id: hex(6), name, av: Number.isInteger(b.av) && b.av >= 0 && b.av < 20 ? b.av : 0, at: Date.now() };
  if (b.pin !== undefined && b.pin !== "") {
    if (!isPin(b.pin)) return json({ error: "El PIN debe tener 4 dígitos" }, 400);
    p.pin = await pinRec(b.pin);
  }
  list.push(p);
  await saveProfiles(env, a.e, list, a.u);
  return json({ ok: true, profile: pubP(p), profiles: list.map(pubP), max });
}

async function profilesDelete(req, env) {
  const a = await anyUser(req, env);
  if (!a) return json({ error: "Sesión no válida" }, 401);
  const b = await body(req);
  const id = str(b.id, 20);
  const list = await getProfiles(env, a.e);
  const p = list.find((x) => x.id === id);
  if (!p) return json({ error: "No encontrado" }, 404);
  if (a.dev) { const bad = await pinCheck(env, a.e, p, b.pin); if (bad) return bad; }   // desde la TV, un perfil con PIN lo pide
  const rest = list.filter((x) => x.id !== id);
  await saveProfiles(env, a.e, rest, a.u);
  await env.KV.delete("pd:" + a.e + ":" + id);
  return json({ ok: true, profiles: rest.map(pubP) });
}

/* ---------------- Datos de cada perfil: Continuar viendo y favoritos ---------------- */
const MAX_CONT = 30, MAX_FAV = 300;
const numOrStr = (v) => (typeof v === "number" && isFinite(v) ? Math.trunc(v) : str(v, 12));
const cleanCont = (a) => (Array.isArray(a) ? a : []).slice(0, MAX_CONT)
  .filter((c) => c && typeof c === "object" && typeof c.k === "string" && c.k)
  .map((c) => ({ k: str(c.k, 160), kind: c.kind === "series" ? "series" : "movie", t: str(c.t, 160), sn: numOrStr(c.sn), en: numOrStr(c.en), at: numOrStr(c.at), dur: numOrStr(c.dur) }));
const cleanFav = (a) => [...new Set((Array.isArray(a) ? a : []).filter((x) => typeof x === "string" && x).map((x) => x.slice(0, 160)))].slice(0, MAX_FAV);

async function profileOf(req, env, id) {
  const a = await anyUser(req, env);
  if (!a) return { err: json({ error: "Sesión no válida" }, 401) };
  const p = (await getProfiles(env, a.e)).find((x) => x.id === str(id, 20));
  if (!p) return { err: json({ error: "No encontrado" }, 404) };
  return { a, p, key: "pd:" + a.e + ":" + p.id };
}

async function profileDataGet(req, env, url) {
  const r = await profileOf(req, env, url.searchParams.get("id"));
  if (r.err) return r.err;
  const d = (await env.KV.get(r.key, "json")) || {};
  return json({ id: r.p.id, cont: d.cont || [], fav: d.fav || [] });
}

async function profileDataPut(req, env) {
  const b = await body(req);
  const r = await profileOf(req, env, b.id);
  if (r.err) return r.err;
  const d = (await env.KV.get(r.key, "json")) || {};
  if (b.cont !== undefined) d.cont = cleanCont(b.cont);
  if (b.fav !== undefined) d.fav = cleanFav(b.fav);
  d.at = Date.now();
  await env.KV.put(r.key, JSON.stringify(d));
  return json({ ok: true, id: r.p.id, cont: d.cont || [], fav: d.fav || [] });
}

// Cambia el nombre y/o el avatar. Un perfil con PIN lo pide cuando viene de una TV.
async function profilesUpdate(req, env) {
  const a = await anyUser(req, env);
  if (!a) return json({ error: "Sesión no válida" }, 401);
  const b = await body(req);
  const list = await getProfiles(env, a.e);
  const p = list.find((x) => x.id === str(b.id, 20));
  if (!p) return json({ error: "No encontrado" }, 404);
  if (a.dev) { const bad = await pinCheck(env, a.e, p, b.pin); if (bad) return bad; }
  if (b.name !== undefined) {
    const name = str(b.name, 24).trim().replace(/\s+/g, " ");
    if (!name) return json({ error: "Escribe un nombre para el perfil" }, 400);
    if (list.some((x) => x !== p && x.name.toLowerCase() === name.toLowerCase())) return json({ error: "Ya tienes un perfil con ese nombre" }, 409);
    p.name = name;
  }
  if (b.av !== undefined && Number.isInteger(b.av) && b.av >= 0 && b.av < 20) p.av = b.av;
  await saveProfiles(env, a.e, list, a.u);
  return json({ ok: true, profile: pubP(p), profiles: list.map(pubP) });
}

// Comprueba el PIN de un perfil (la TV lo usa al entrar a un perfil protegido).
async function profilesVerify(req, env) {
  const a = await anyUser(req, env);
  if (!a) return json({ error: "Sesión no válida" }, 401);
  const b = await body(req);
  const p = (await getProfiles(env, a.e)).find((x) => x.id === str(b.id, 20));
  if (!p) return json({ error: "No encontrado" }, 404);
  const bad = await pinCheck(env, a.e, p, b.pin);
  return bad || json({ ok: true });
}

// Pone, cambia o quita (pin = "") el PIN. Desde una TV con PIN puesto hay que mandar el actual (current); desde la web, el dueño no.
async function profilesPin(req, env) {
  const a = await anyUser(req, env);
  if (!a) return json({ error: "Sesión no válida" }, 401);
  const b = await body(req);
  const list = await getProfiles(env, a.e);
  const p = list.find((x) => x.id === str(b.id, 20));
  if (!p) return json({ error: "No encontrado" }, 404);
  if (a.dev) { const bad = await pinCheck(env, a.e, p, b.current); if (bad) return bad; }
  if (b.pin === "" || b.pin === null) delete p.pin;
  else if (isPin(b.pin)) p.pin = await pinRec(b.pin);
  else return json({ error: "El PIN debe tener 4 dígitos" }, 400);
  await env.KV.delete("pinf:" + a.e + ":" + p.id);
  await saveProfiles(env, a.e, list, a.u);
  return json({ ok: true, profile: pubP(p), profiles: list.map(pubP) });
}

// La app de TV avisa qué se está reproduciendo. KV borra solo el aviso si deja de llegar (WATCH_TTL).
// Amigos (app Roku). Cada perfil tiene un código; solo cuenta como amistad si los dos se agregan.
async function friends(req, env) {
  const a = await anyUser(req, env);
  if (!a) return json({ error: "Sesión no válida" }, 401);
  const b = await body(req);
  const prof = (await getProfiles(env, a.e)).find((p) => p.id === b.profile);
  if (!prof) return json({ error: "Perfil no encontrado" }, 404);
  const id = a.e + "|" + prof.id;
  let me = await env.KV.get("fp:" + id, "json");
  if (!me) {
    const abc = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
    const code = Array.from(crypto.getRandomValues(new Uint8Array(6)), (n) => abc[n % abc.length]).join("");
    me = { code, share: false, add: [], inbox: [] };
    await env.KV.put("fc:" + code, id);
    await env.KV.put("fp:" + id, JSON.stringify(me));
  }
  me.name = prof.name;
  const find = async (code) => { const fid = await env.KV.get("fc:" + code); const f = fid && (await env.KV.get("fp:" + fid, "json")); return f ? { fid, f } : null; };
  if (b.action === "now") {
    const t = str(b.title, 80).trim();
    if (me.share && t) await env.KV.put("fn:" + id, t, { expirationTtl: WATCH_TTL });
    else if (!t) await env.KV.delete("fn:" + id);
    return json({ ok: true });
  }
  if (b.action === "add") {
    const code = str(b.code, 6).toUpperCase();
    if (code === me.code || !(await find(code))) return json({ error: "Código no encontrado" }, 404);
    me.add = me.add.includes(code) ? me.add.filter((c) => c !== code) : [...me.add, code].slice(-20);
  }
  if (b.action === "share") {
    me.share = !!b.share;
    if (!me.share) await env.KV.delete("fn:" + id);
  }
  await env.KV.put("fp:" + id, JSON.stringify(me));
  const list = [];
  for (const code of me.add) {
    const x = await find(code);
    if (!x) continue;
    const ok = x.f.add.includes(me.code);
    if (b.action === "rec" && ok) {
      const t = str(b.title, 80).trim();
      x.f.inbox = [{ n: me.name, t }, ...x.f.inbox.filter((i) => i.t !== t || i.n !== me.name)].slice(0, 6);
      await env.KV.put("fp:" + x.fid, JSON.stringify(x.f));
    }
    list.push({ name: x.f.name, ok, watching: (ok && x.f.share && (await env.KV.get("fn:" + x.fid))) || "" });
  }
  return json({ code: me.code, share: me.share, friends: list, inbox: me.inbox });
}

async function watchPing(req, env) {
  const p = await verifyDevice(req, env);
  if (!p) return json({ error: "No autorizado" }, 401);
  const b = await body(req);
  const title = str(b.title, 80).trim();
  if (b.state === "stop" || !title) {
    await env.KV.delete("nw:" + p.id);
    return json({ ok: true, every: HEARTBEAT_EVERY });
  }
  const kind = ["movie", "series", "live"].indexOf(b.kind) >= 0 ? b.kind : "movie";
  const m = { e: p.e, d: p.id, m: str(p.model, 30), p: str(b.profile, 24), t: title, k: kind, at: Date.now() };
  await env.KV.put("nw:" + p.id, "1", { expirationTtl: WATCH_TTL, metadata: m });
  return json({ ok: true, every: HEARTBEAT_EVERY });
}

const watchRow = (m) => (m ? { email: m.e, device: m.d, model: m.m || "", profile: m.p || "", title: m.t || "", kind: m.k || "", at: m.at || 0 } : null);

/* ---------------- Reportes de problemas (desde la app de TV) ---------------- */
// La llave lleva la fecha al revés, así KV.list() los devuelve del más nuevo al más viejo.
// El resumen va en la metadata (la lista del admin no lee cada reporte); el registro completo, en el valor.
const reportRow = (name, m) => (m ? { id: name.slice(3), at: m.at || 0, email: m.e || "", model: m.m || "", problem: m.pr || "", note: m.n || "", build: m.b || "" } : null);

async function reportPost(req, env) {
  const p = await verifyDevice(req, env);
  if (!p) return json({ error: "No autorizado" }, 401);
  if (Number(req.headers.get("Content-Length") || 0) > 200000) return json({ error: "Reporte demasiado grande" }, 413);
  if (!(await limit(env, "rep:" + p.id, 10, 3600))) return json({ error: "Demasiados reportes. Intenta más tarde." }, 429);
  const b = await body(req);
  const pick = (...v) => { for (const x of v) if (typeof x === "string" && x.trim()) return x.trim(); return ""; };
  const problem = str(pick(b.problem, b.issue, b.category, b.type), 80);
  const note = str(pick(b.note, b.message, b.comment, b.text), 1000);
  const rawLog = Array.isArray(b.log) ? b.log.join("\n") : pick(b.log, b.logs);
  const log = rawLog.slice(-REPORT_LOG_MAX);                 // si es muy largo, se queda lo último (lo más reciente)
  const build = str(pick(b.build, b.version, b.app_version), 12);
  if (!problem && !note) return json({ error: "Falta describir el problema" }, 400);
  const at = Date.now();
  const id = String(9999999999999 - at).padStart(13, "0") + ":" + hex(4);
  const rec = { at, email: p.e, device: p.id, model: p.model || "", profile: str(b.profile, 24), problem, note, build, log };
  const meta = { at, e: p.e, m: str(p.model, 30), pr: problem.slice(0, 60), n: note.slice(0, 120), b: build };
  await env.KV.put("rp:" + id, JSON.stringify(rec), { expirationTtl: REPORT_TTL, metadata: meta });
  return json({ ok: true });
}

/* ---------------- Panel de clientes (/account) ---------------- */

async function devicesWithWatch(env, devs) {
  const w = await Promise.all(devs.map((d) => env.KV.getWithMetadata("nw:" + d.id)));
  return devs.map((d, i) => ({ id: d.id, model: d.model || "", at: d.at, watching: watchRow(w[i].metadata) }));
}

async function paymentsOf(env, e, limitN) {
  const r = await env.KV.list({ prefix: "pu:" + emailRef(e) + ":", limit: limitN });
  return r.keys.map(payRow);
}

async function accountGet(req, env) {
  const w = await webUser(req, env);
  if (!w) return json({ error: "Sesión no válida" }, 401);
  if (w.u.sub && w.u.sub.status === "pending") {
    await syncPreapproval(env, w.u.sub.id);
    w.u = (await env.KV.get("user:" + w.e, "json")) || w.u;
  }
  const devs = (await env.KV.get("ud:" + w.e, "json")) || [];
  const profiles = (await getProfiles(env, w.e)).map(pubP);
  return json({
    email: w.e,
    ...summary(w.u, devs.length),
    devices: await devicesWithWatch(env, devs),
    profiles,
    payments: await paymentsOf(env, w.e, 30),
    plans: Object.entries(PLANS).map(([id, p]) => ({ id, ...p })),
    months: MONTH_OPTIONS, max_extras: MAX_EXTRAS,
  });
}

/* ---------------- Panel de administración (/admin) ---------------- */

const isAdmin = async (req, env) => { const p = await readToken(env, bearer(req)); return !!(p && p.t === "adm"); };

async function adminLogin(req, env) {
  if (!env.ADMIN_EMAIL || !env.ADMIN_PASSWORD) return json({ error: "Falta configurar ADMIN_EMAIL y ADMIN_PASSWORD en Cloudflare" }, 500);
  if (!(await limit(env, "adm:" + ip(req), 8, 900))) return json({ error: "Demasiados intentos. Espera unos minutos." }, 429);
  const { email, password } = await body(req);
  const okE = same(await digest(normEmail(email) || "-"), await digest(normEmail(env.ADMIN_EMAIL) || "-"));
  const okP = same(await digest(typeof password === "string" ? password : ""), await digest(String(env.ADMIN_PASSWORD)));
  if (!(okE && okP)) return json({ error: "Correo o contraseña incorrectos" }, 401);
  return json({ token: await signToken(env, { t: "adm", exp: Math.floor(Date.now() / 1000) + ADMIN_TTL }) });
}

const adminRow = (u) => (u.pending
  ? { email: u.email, state: "none", pending: true, days_left: 0, devices_used: 0, devices_max: 0, profiles: 0 }
  : { email: u.email, ...summary(u, u.nd || 0), profiles: u.np || 0, created: u.at || 0 });

// Registros creados antes del panel no tienen metadata: se completan poco a poco (máx. 12 por consulta).
async function migrateUser(env, e) {
  const u = await env.KV.get("user:" + e, "json");
  if (!u) return null;
  u.nd = ((await env.KV.get("ud:" + e, "json")) || []).length;
  u.np = (await getProfiles(env, e)).length;
  await putUser(env, e, u);
  return userMeta(u);
}

async function listUsers(env) {
  const out = [];
  let cursor, migrated = 0;
  for (let page = 0; page < 5; page++) {
    const r = await env.KV.list({ prefix: "user:", limit: 1000, cursor });
    for (const k of r.keys) {
      const e = k.name.slice(5);
      let m = k.metadata;
      if (!m && migrated < 12) { migrated++; m = await migrateUser(env, e); }
      out.push(m ? userFromMeta(e, m) : { email: e, pending: true });
    }
    if (r.list_complete) break;
    cursor = r.cursor;
  }
  return out;
}

async function adminGet(req, env, url, path) {
  if (!(await isAdmin(req, env))) return json({ error: "No autorizado" }, 401);

  if (path === "/api/admin/overview") {
    const users = (await listUsers(env)).map(adminRow);
    const c = { users: users.length, active: 0, expired: 0, none: 0, off: 0, soon: 0, devices: 0, profiles: 0 };
    for (const u of users) {
      c[u.state]++; c.devices += u.devices_used; c.profiles += u.profiles;
      if (u.state === "active" && !u.auto && u.days_left <= 7) c.soon++;
    }
    c.watching = (await env.KV.list({ prefix: "nw:", limit: 1000 })).keys.length;
    const local = new Date(Date.now() - 6 * 3600000);        // el mes se cuenta en hora de México (UTC-6)
    const start = Date.UTC(local.getUTCFullYear(), local.getUTCMonth(), 1) + 6 * 3600000;
    c.income_month = 0; c.payments_month = 0; c.manual_month = 0;
    for (const k of (await env.KV.list({ prefix: "pay:", limit: 1000 })).keys) {
      const p = payRow(k);
      if (p.at < start) break;                                // vienen del más nuevo al más viejo
      if (p.kind === "manual") c.manual_month++; else { c.income_month += p.amount; c.payments_month++; }
    }
    return json(c);
  }

  if (path === "/api/admin/users") return json({ users: (await listUsers(env)).map(adminRow) });

  if (path === "/api/admin/user") {
    const e = normEmail(url.searchParams.get("email"));
    const u = e && (await env.KV.get("user:" + e, "json"));
    if (!u) return json({ error: "Cliente no encontrado" }, 404);
    const devs = (await env.KV.get("ud:" + e, "json")) || [];
    const profiles = await getProfiles(env, e);
    return json({
      email: e, created: u.at || 0, ...summary(u, devs.length),
      profiles_used: profiles.length,
      devices: await devicesWithWatch(env, devs),
      profiles: profiles.map(pubP),
      payments: await paymentsOf(env, e, 50),
    });
  }

  if (path === "/api/admin/payments") {
    const r = await env.KV.list({ prefix: "pay:", limit: 50, cursor: url.searchParams.get("cursor") || undefined });
    return json({ items: r.keys.map(payRow), cursor: r.list_complete ? null : r.cursor });
  }

  if (path === "/api/admin/reports") {
    const r = await env.KV.list({ prefix: "rp:", limit: 50, cursor: url.searchParams.get("cursor") || undefined });
    return json({ items: r.keys.map((k) => reportRow(k.name, k.metadata)).filter(Boolean), cursor: r.list_complete ? null : r.cursor });
  }

  if (path === "/api/admin/report") {
    const id = str(url.searchParams.get("id"), 40);
    const rec = REPORT_ID.test(id) && (await env.KV.get("rp:" + id, "json"));
    if (!rec) return json({ error: "Reporte no encontrado" }, 404);
    return json({ id, ...rec });
  }

  if (path === "/api/admin/watching") {
    const r = await env.KV.list({ prefix: "nw:", limit: 1000 });
    const items = r.keys.map((k) => watchRow(k.metadata)).filter(Boolean).sort((a, b) => b.at - a.at);
    return json({ items, now: Date.now() });
  }
  return json({ error: "No encontrado" }, 404);
}

function setPlan(u, b) {                                      // devuelve un texto de error o ""
  if (b.plan !== undefined) { if (!planOk(b.plan)) return "Plan no válido"; u.plan = b.plan; }
  if (b.extra !== undefined) {
    if (!Number.isInteger(b.extra) || b.extra < 0 || b.extra > MAX_EXTRAS) return "Conexiones extra no válidas";
    u.extra = b.extra;
  }
  return "";
}

async function adminPost(req, env, path) {
  if (path === "/api/admin/login") return adminLogin(req, env);
  if (!(await isAdmin(req, env))) return json({ error: "No autorizado" }, 401);
  const b = await body(req);
  if (path === "/api/admin/report/delete") {
    const id = str(b.id, 40);
    if (!REPORT_ID.test(id)) return json({ error: "Reporte no válido" }, 400);
    await env.KV.delete("rp:" + id);
    return json({ ok: true });
  }
  const e = normEmail(b.email);
  if (!e) return json({ error: "Correo no válido" }, 400);
  const u = await env.KV.get("user:" + e, "json");
  if (!u) return json({ error: "Cliente no encontrado" }, 404);
  const used = () => env.KV.get("ud:" + e, "json").then((l) => (l || []).length);

  switch (path) {
    case "/api/admin/grant": {                                // suma (o resta, con negativo) días de acceso sin que pague
      const days = b.days;
      if (!Number.isInteger(days) || days === 0 || Math.abs(days) > GRANT_MAX_DAYS) return json({ error: "Escribe un número de días válido (hasta " + GRANT_MAX_DAYS + ")" }, 400);
      if (!subActive(u)) { const er = setPlan(u, b); if (er) return json({ error: er }, 400); }
      if (!planOk(u.plan)) u.plan = "individual";
      u.until = days > 0 ? Math.max(Date.now(), u.until || 0) + days * DAY : Math.max(0, (u.until || 0) + days * DAY);
      await putUser(env, e, u);
      await logPayment(env, { e, amt: 0, kind: "manual", days, plan: u.plan, note: b.note });
      return json(summary(u, await used()));
    }
    case "/api/admin/plan": {                                 // cambia plan / conexiones extra sin cobrar
      if (subActive(u)) return json({ error: "Tiene cobro automático en Mercado Pago: el plan se cambia desde su cuenta o cancelando su suscripción." }, 409);
      const er = setPlan(u, b);
      if (er) return json({ error: er }, 400);
      await putUser(env, e, u);
      return json(summary(u, await used()));
    }
    case "/api/admin/toggle": {                               // desactiva / reactiva la cuenta
      u.off = !!b.off;
      if (u.off && b.cancel_sub && u.sub && u.sub.id && u.sub.status !== "cancelled") {
        const r = await mp(env, "PUT", "/preapproval/" + encodeURIComponent(u.sub.id), { status: "cancelled" });
        if (!r.ok) return json({ error: "No se pudo cancelar su cobro automático en Mercado Pago. No se desactivó." }, 502);
        u.sub.status = "cancelled";
      }
      await putUser(env, e, u);
      return json(summary(u, await used()));
    }
    case "/api/admin/device/remove":
      return (await removeDevice(env, e, str(b.id, 40))) ? json({ ok: true }) : json({ error: "No encontrado" }, 404);
    case "/api/admin/profile/delete": {
      const list = await getProfiles(env, e);
      const id = str(b.id, 20);
      if (!list.some((p) => p.id === id)) return json({ error: "No encontrado" }, 404);
      await saveProfiles(env, e, list.filter((p) => p.id !== id), u);
      await env.KV.delete("pd:" + e + ":" + id);
      return json({ ok: true });
    }
    case "/api/admin/password":
      if (typeof b.password !== "string" || b.password.length < 8) return json({ error: "La contraseña debe tener al menos 8 caracteres" }, 400);
      await setPassword(env, e, u, b.password);
      return json({ ok: true });
  }
  return json({ error: "No encontrado" }, 404);
}

/* ---------------- Utilidades ---------------- */

const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
const html = (s) => new Response(s, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY" } });
const body = async (req) => { try { const b = await req.json(); return b && typeof b === "object" ? b : {}; } catch { return {}; } };
const ip = (req) => req.headers.get("CF-Connecting-IP") || "0";
const bearer = (req) => (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
const str = (v, n) => (typeof v === "string" ? v.slice(0, n) : "");
const clean = (v) => (typeof v === "string" ? v.toUpperCase().replace(/[^A-Z0-9]/g, "") : "");
const normEmail = (v) => { const e = typeof v === "string" ? v.trim().toLowerCase() : ""; return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e) && e.length <= 120 ? e : ""; };
const hex = (n) => [...crypto.getRandomValues(new Uint8Array(n))].map((x) => x.toString(16).padStart(2, "0")).join("");
const randomCode = (n) => [...crypto.getRandomValues(new Uint8Array(n))].map((x) => ALPHABET[x % ALPHABET.length]).join("");
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const same = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };

async function limit(env, key, max, ttl) {
  const k = "rl:" + key;
  const n = parseInt((await env.KV.get(k)) || "0", 10);
  if (n >= max) return false;
  await env.KV.put(k, String(n + 1), { expirationTtl: Math.max(60, ttl) });
  return true;
}

async function hashPw(pw, salt) {
  const k = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return b64u(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 100000 }, k, 256));
}

const hmacKey = (env) => crypto.subtle.importKey("raw", enc.encode(env.AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
const webToken = (env, e) => signToken(env, { t: "web", e, exp: Math.floor(Date.now() / 1000) + 30 * 86400 });

async function signToken(env, payload) {
  const b = b64u(enc.encode(JSON.stringify(payload)));
  return b + "." + b64u(await crypto.subtle.sign("HMAC", await hmacKey(env), enc.encode(b)));
}

async function readToken(env, tok) {
  if (!tok || tok.indexOf(".") < 0) return null;
  const [b, sig] = tok.split(".");
  try {
    if (!(await crypto.subtle.verify("HMAC", await hmacKey(env), unb64u(sig), enc.encode(b)))) return null;
    const p = JSON.parse(new TextDecoder().decode(unb64u(b)));
    return p.exp && p.exp < Date.now() / 1000 ? null : p;
  } catch { return null; }
}
const digest = async (s) => b64u(await crypto.subtle.digest("SHA-256", enc.encode(String(s))));


/* ---------------- Página /activate ---------------- */
// Página /activate: código -> cuenta (correo y contraseña) -> TV activada.
const PAGE = `<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Activa Fénix TV</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22><text y=%22.9em%22 font-size=%2290%22>🔥</text></svg>">
<link href="https://fonts.googleapis.com/css2?family=Poppins:wght@500;600;700&display=swap" rel="stylesheet">
<style>
:root{--bg:#0A0B14;--card:#12142A;--line:#2A2F4D;--or:#FF8A3D;--mut:#9AA3C7;--err:#FF6B7A}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:var(--bg);color:#fff;font:500 16px/1.5 Poppins,system-ui,sans-serif;overflow-x:hidden}
.g{position:fixed;border-radius:50%;filter:blur(100px);z-index:0;pointer-events:none}
.g1{width:520px;height:520px;background:#3B4BFF;opacity:.22;left:-180px;bottom:-160px}
.g2{width:560px;height:560px;background:#FF7A3A;opacity:.16;right:-160px;top:-200px}
main{position:relative;z-index:1;width:100%;max-width:440px}
.logo{text-align:center;font-weight:700;font-size:26px;margin-bottom:22px;letter-spacing:.3px}
.logo b{color:var(--or)}
.card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:32px 28px;box-shadow:0 20px 60px rgba(0,0,0,.45)}
.dots{display:flex;gap:8px;justify-content:center;margin-bottom:22px}
.dots i{width:28px;height:4px;border-radius:2px;background:var(--line);transition:.3s}
.dots i.on{background:var(--or)}
h1{font-size:24px;margin:0 0 6px;text-align:center;font-weight:700}
p.s{color:var(--mut);text-align:center;margin:0 0 24px;font-size:15px}
.codes{display:flex;gap:8px;justify-content:center;margin-bottom:8px}
.codes input{width:100%;max-width:52px;height:64px;text-align:center;font:700 28px Poppins,sans-serif;color:#fff;background:#0D0F22;border:2px solid var(--line);border-radius:12px;text-transform:uppercase;outline:0;padding:0;transition:border-color .2s}
.codes input:focus{border-color:var(--or)}
.codes .sp{width:10px;flex:none}
input.f{width:100%;height:52px;margin-bottom:12px;padding:0 16px;font:500 16px Poppins,sans-serif;color:#fff;background:#0D0F22;border:2px solid var(--line);border-radius:12px;outline:0}
input.f:focus{border-color:var(--or)}
button{width:100%;height:54px;border:0;border-radius:27px;background:linear-gradient(90deg,#FF8A3D,#F0475A);color:#fff;font:700 16px Poppins,sans-serif;cursor:pointer;margin-top:8px;transition:opacity .2s,transform .1s}
button:active{transform:scale(.98)}
button:disabled{opacity:.4;cursor:default}
button.o{background:none;border:2px solid var(--line);color:var(--mut)}
.tabs{display:flex;background:#0D0F22;border-radius:14px;padding:4px;margin-bottom:18px}
.tabs a{flex:1;text-align:center;padding:10px;border-radius:10px;color:var(--mut);cursor:pointer;font-weight:600;font-size:15px}
.tabs a.on{background:var(--line);color:#fff}
.pwr{position:relative}
#pw{padding-right:88px}
button.eye{position:absolute;right:6px;top:6px;width:76px;height:40px;margin:0;border-radius:10px;background:none;color:var(--mut);font-size:14px;font-weight:600}
.row{display:flex;align-items:center;justify-content:space-between;gap:10px;background:#0D0F22;border:1px solid var(--line);border-radius:12px;padding:8px 8px 8px 16px;margin-bottom:10px;font-size:15px}
.row small{display:block;color:var(--mut);font-size:12px}
.row button{width:auto;height:38px;margin:0;padding:0 18px;font-size:14px}
.e{color:var(--err);font-size:14px;text-align:center;min-height:21px;margin:8px 0 0}
.dev{display:inline-block;background:#0D0F22;border:1px solid var(--line);border-radius:20px;padding:4px 14px;color:#FFB27A;font-size:14px;margin-bottom:14px}
.who{font-weight:600;color:#FFB27A;text-align:center;margin:0 0 6px;word-break:break-all}
.ok{width:84px;height:84px;margin:0 auto 18px;border-radius:50%;background:linear-gradient(135deg,#FF8A3D,#F0475A);display:grid;place-items:center;animation:pop .5s cubic-bezier(.2,1.4,.4,1)}
.ok svg{width:42px;height:42px}
@keyframes pop{from{transform:scale(0)}}
.c{text-align:center}
.plan{background:#0D0F22;border:1px solid var(--line);border-radius:14px;padding:14px 16px;margin-bottom:10px}
.plan .ph{display:flex;justify-content:space-between;align-items:baseline;gap:8px}
.plan .ph span{color:#FFB27A;font-weight:700}
.plan small{display:block;color:var(--mut);font-size:13px}
.plan button{height:42px;font-size:14px;margin-top:10px}
.e.g{color:#6FE3A1}
[hidden]{display:none!important}
</style></head><body>
<div class="g g1"></div><div class="g g2"></div>
<main>
<div class="logo">🔥 Fénix <b>TV</b></div>
<div class="card">
<div class="dots"><i class="on"></i><i></i><i></i></div>

<section id="v-code">
<h1>Activa tu TV</h1>
<p class="s">Escribe el código que aparece en la pantalla de tu televisor.</p>
<div class="codes">
<input class="cb" maxlength="1" autocomplete="off" autocapitalize="characters" aria-label="Carácter 1">
<input class="cb" maxlength="1" autocomplete="off" autocapitalize="characters" aria-label="Carácter 2">
<input class="cb" maxlength="1" autocomplete="off" autocapitalize="characters" aria-label="Carácter 3">
<span class="sp"></span>
<input class="cb" maxlength="1" autocomplete="off" autocapitalize="characters" aria-label="Carácter 4">
<input class="cb" maxlength="1" autocomplete="off" autocapitalize="characters" aria-label="Carácter 5">
<input class="cb" maxlength="1" autocomplete="off" autocapitalize="characters" aria-label="Carácter 6">
</div>
<p class="e" id="e1"></p>
<button id="go" disabled>Continuar</button>
</section>

<section id="v-auth" hidden>
<div class="c"><span class="dev" id="dev1"></span></div>
<div class="tabs"><a id="t-login" class="on">Iniciar sesión</a><a id="t-register">Crear cuenta</a></div>
<input class="f" id="em" type="email" placeholder="Correo electrónico" autocomplete="email" inputmode="email">
<div class="pwr"><input class="f" id="pw" type="password" placeholder="Contraseña" autocomplete="current-password"><button type="button" class="eye" id="eye">Ver</button></div>
<p class="e" id="e2"></p>
<button id="sub">Iniciar sesión y activar</button>
<button class="o" id="back1">Cambiar código</button>
</section>

<section id="v-confirm" hidden>
<div class="c"><span class="dev" id="dev2"></span></div>
<h1>¿Activar esta TV?</h1>
<p class="s">Se vinculará con la cuenta</p>
<p class="who" id="who"></p>
<p class="e" id="e3"></p>
<button id="yes">Activar</button>
<button class="o" id="other">Usar otra cuenta</button>
</section>

<section id="v-limit" hidden>
<h1>Límite de dispositivos</h1>
<p class="s" id="limtxt"></p>
<div id="devlist"></div>
<p class="e" id="e4"></p>
<button class="o" id="back2">Cancelar</button>
</section>

<section id="v-plans" hidden>
<h1>Elige tu plan</h1>
<p class="s">Cobro mensual automático con Mercado Pago.</p>
<div id="planlist"></div>
<p class="s" id="extranote" style="margin:4px 0 0;font-size:13px"></p>
<p class="e" id="e5"></p>
<a href="/account" style="display:block;text-align:center;color:#FFB27A;margin:10px 0 0;font-size:14px">Prefiero pagar por meses (sin cobro automático)</a>
<button class="o" id="back3">Cancelar</button>
</section>

<section id="v-wait" hidden>
<h1>Confirmando tu pago</h1>
<p class="s">Son unos segundos. No cierres esta página.</p>
</section>

<section id="v-ok" hidden>
<div class="ok"><svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg></div>
<h1>¡Listo!</h1>
<p class="s">Tu TV ya está activada. En unos segundos empezará Fénix TV.</p>
<p class="s" id="goacc" style="margin:-8px 0 14px">Entrando a tu cuenta…</p>
<button id="toacc">Entrar a mi cuenta</button>
</section>
</div>
</main>
<script>
var $=function(s){return document.querySelector(s)},$$=function(s){return Array.prototype.slice.call(document.querySelectorAll(s))};
var code='',sess=localStorage.getItem('ftv_s')||'',mail=localStorage.getItem('ftv_e')||'',mode='login',boxes=$$('.cb');
function show(id){
  $$('section').forEach(function(s){s.hidden=s.id!=='v-'+id});
  var n={code:0,auth:1,confirm:1,limit:1,plans:1,wait:1,ok:2}[id];
  $$('.dots i').forEach(function(d,i){d.className=i<=n?'on':''});
}
function err(id,t){var x=$('#'+id);x.textContent=t||'';x.className='e'}
function busy(sel,on){var b=$(sel);b.disabled=on;if(sel==='#go'&&!on)upd()}
function api(path,data,tok){
  var h={'Content-Type':'application/json'};if(tok)h.Authorization='Bearer '+tok;
  return fetch(path,{method:'POST',headers:h,body:JSON.stringify(data||{})}).then(function(r){
    return r.json().catch(function(){return {}}).then(function(d){return {ok:r.ok,status:r.status,d:d}});
  }).catch(function(){return {ok:false,status:0,d:{error:'Sin conexión. Revisa tu internet.'}}});
}
function upd(){code=boxes.map(function(b){return b.value}).join('');$('#go').disabled=code.length<6}
function fill(t){
  t=(t||'').toUpperCase().replace(/[^A-Z0-9]/g,'').slice(0,6);
  boxes.forEach(function(b,i){b.value=t[i]||''});
  boxes[Math.min(t.length,5)].focus();upd();
}
boxes.forEach(function(b,i){
  b.addEventListener('input',function(){
    b.value=b.value.toUpperCase().replace(/[^A-Z0-9]/g,'').slice(-1);
    if(b.value&&i<5)boxes[i+1].focus();upd();
  });
  b.addEventListener('keydown',function(e){
    if(e.key==='Backspace'&&!b.value&&i>0){boxes[i-1].focus();boxes[i-1].value='';upd()}
    if(e.key==='Enter')go();
  });
  b.addEventListener('paste',function(e){e.preventDefault();fill((e.clipboardData||window.clipboardData).getData('text'))});
  b.addEventListener('focus',function(){b.select()});
});
function go(){
  if(code.length<6)return;err('e1');busy('#go',true);
  api('/api/device/lookup',{user_code:code}).then(function(r){
    busy('#go',false);
    if(!r.ok){err('e1',r.d.error||'No pudimos verificar el código');return}
    var m=r.d.model?'Roku '+r.d.model:'Tu TV';
    $('#dev1').textContent=m;$('#dev2').textContent=m;
    if(sess){$('#who').textContent=mail;show('confirm')}else{show('auth');$('#em').focus()}
  });
}
function setMode(m){
  mode=m;
  $('#t-login').className=m==='login'?'on':'';$('#t-register').className=m==='register'?'on':'';
  $('#sub').textContent=m==='login'?'Iniciar sesión y activar':'Crear cuenta y activar';
  $('#pw').autocomplete=m==='login'?'current-password':'new-password';
  $('#pw').placeholder=m==='login'?'Contraseña':'Contraseña (mínimo 8 caracteres)';
  err('e2');
}
function auth(){
  var email=$('#em').value.trim(),pw=$('#pw').value;err('e2');
  if(!email||!pw){err('e2','Escribe tu correo y tu contraseña');return}
  busy('#sub',true);
  api('/api/auth/'+mode,{email:email,password:pw}).then(function(r){
    busy('#sub',false);
    if(r.status===409){setMode('login');err('e2','Ese correo ya tiene cuenta. Escribe tu contraseña para entrar.');return}
    if(!r.ok){err('e2',r.d.error||'No se pudo continuar');return}
    sess=r.d.token;mail=r.d.email;
    localStorage.setItem('ftv_s',sess);localStorage.setItem('ftv_e',mail);
    approve('#sub');
  });
}
function approve(btn){
  if(btn)busy(btn,true);
  api('/api/device/approve',{user_code:code},sess).then(function(r){
    if(btn)busy(btn,false);
    if(r.status===403&&r.d.error==='limit'){showLimit(r.d);return}
    if(r.status===402){showPlans();return}
    if(r.status===401){
      sess='';localStorage.removeItem('ftv_s');localStorage.removeItem('ftv_e');
      show('auth');err('e2','Tu sesión venció. Inicia sesión otra vez.');return;
    }
    if(!r.ok){show('code');err('e1',r.d.error||'No se pudo activar');return}
    show('ok');
    goAccount();
  });
}
// TV vinculada: la sesión ya está guardada en este navegador, así que se pasa sola a /account (datos de la cuenta y cerrar sesión)
function goAccount(){
  var t=setTimeout(function(){location.replace('/account?linked=1')},2200);
  $('#toacc').onclick=function(){clearTimeout(t);location.replace('/account?linked=1')};
}
$('#go').onclick=go;
$('#sub').onclick=auth;
$('#t-login').onclick=function(){setMode('login')};
$('#t-register').onclick=function(){setMode('register')};
$('#pw').addEventListener('keydown',function(e){if(e.key==='Enter')auth()});
$('#em').addEventListener('keydown',function(e){if(e.key==='Enter')$('#pw').focus()});
function showLimit(d){
  $('#limtxt').textContent='Tu plan ya usa sus '+d.max+' conexiones. Quita una o agrega una extra para activar esta TV.';
  var box=$('#devlist');box.innerHTML='';err('e4');
  d.devices.forEach(function(x){
    var row=document.createElement('div');row.className='row';
    var t=document.createElement('div');t.textContent=x.model?'Roku '+x.model:'Dispositivo';
    var sm=document.createElement('small');sm.textContent='Activado el '+new Date(x.at).toLocaleDateString('es-MX');t.appendChild(sm);
    var b=document.createElement('button');b.className='o';b.textContent='Quitar';
    b.onclick=function(){
      b.disabled=true;
      api('/api/devices/remove',{id:x.id},sess).then(function(r){
        if(!r.ok){b.disabled=false;err('e4',r.d.error||'No se pudo quitar');return}
        approve();
      });
    };
    row.appendChild(t);row.appendChild(b);box.appendChild(row);
  });
  if(d.can_extend&&d.auto){
    var x=document.createElement('button');x.textContent='Agregar conexión extra: +$'+d.extra_price+' MXN al mes';
    x.onclick=function(){
      x.disabled=true;
      api('/api/billing/change',{extra:d.extra+1},sess).then(function(r){
        if(!r.ok){x.disabled=false;err('e4',r.d.error||'No se pudo agregar');return}
        approve();
      });
    };
    box.appendChild(x);
  }
  if(!d.auto){var lk=document.createElement('a');lk.href='/account';lk.textContent='Administrar mi cuenta (conexiones extra)';lk.style.cssText='display:block;text-align:center;color:#FFB27A;margin-top:10px;font-size:14px';box.appendChild(lk)}
  show('limit');
}
$('#back2').onclick=function(){show('code');boxes[0].focus()};
$('#eye').onclick=function(){var p=$('#pw'),v=p.type==='password';p.type=v?'text':'password';$('#eye').textContent=v?'Ocultar':'Ver'};
$('#back1').onclick=function(){show('code');boxes[0].focus()};
$('#yes').onclick=function(){approve('#yes')};
$('#other').onclick=function(){sess='';localStorage.removeItem('ftv_s');localStorage.removeItem('ftv_e');show('auth');$('#em').focus()};
var PL=null;
function showPlans(msg){
  err('e5',msg);
  var box=$('#planlist');box.textContent='';show('plans');
  var get=PL?Promise.resolve(PL):fetch('/api/plans').then(function(r){return r.json()});
  get.then(function(d){
    PL=d;box.textContent='';
    d.plans.forEach(function(p){
      var c=document.createElement('div');c.className='plan';
      var h=document.createElement('div');h.className='ph';
      var n=document.createElement('b');n.textContent=p.name;
      var pr=document.createElement('span');pr.textContent='$'+p.price+' MXN/mes';
      h.appendChild(n);h.appendChild(pr);
      var s=document.createElement('small');s.textContent=p.devices===1?'1 conexión':p.devices+' conexiones';
      var b=document.createElement('button');b.textContent='Elegir '+p.name;
      b.onclick=function(){choose(p.id,b)};
      c.appendChild(h);c.appendChild(s);c.appendChild(b);box.appendChild(c);
    });
    $('#extranote').textContent='Conexión extra: +$'+d.extra_price+' MXN al mes por cada una.';
  }).catch(function(){err('e5','Sin conexión. Revisa tu internet.')});
}
function choose(id,b){
  err('e5');b.disabled=true;
  localStorage.setItem('ftv_c',code);
  api('/api/billing/subscribe',{plan:id},sess).then(function(r){
    if(r.status===401){sess='';localStorage.removeItem('ftv_s');show('auth');err('e2','Tu sesión venció. Inicia sesión otra vez.');return}
    if(!r.ok||!r.d.url){b.disabled=false;err('e5',r.d.error||'No se pudo iniciar el pago');return}
    location.href=r.d.url;
  });
}
function afterPay(){
  code=localStorage.getItem('ftv_c')||'';localStorage.removeItem('ftv_c');
  history.replaceState(null,'','/activate');
  show('wait');var tries=0;
  (function chk(){
    fetch('/api/billing',{headers:{Authorization:'Bearer '+sess}}).then(function(r){
      return r.json().catch(function(){return {}}).then(function(d){return {status:r.status,d:d}});
    }).then(function(r){
      if(r.status===401){sess='';localStorage.removeItem('ftv_s');show('auth');err('e2','Inicia sesión para continuar.');return}
      if(r.d.active){
        if(code.length===6){fill(code);approve()}
        else{show('code');err('e1','¡Pago confirmado! Escribe el código de tu TV.');$('#e1').className='e g'}
        return;
      }
      if(++tries<10){setTimeout(chk,3000);return}
      show('code');err('e1','Aún no vemos tu pago. Espera un minuto e intenta activar de nuevo.');
    }).catch(function(){if(++tries<10)setTimeout(chk,3000)});
  })();
}
$('#back3').onclick=function(){show('code');boxes[0].focus()};
var qs=new URLSearchParams(location.search),q=qs.get('code');
if(qs.get('paid')&&sess)afterPay();
else if(q){fill(q);if(code.length===6)go()}else boxes[0].focus();
</script></body></html>`;

/* ---------------- Estilos compartidos de /account y /admin ---------------- */
const PANEL_HEAD = `<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<link rel="icon" href="data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 100 100%22><text y=%22.9em%22 font-size=%2290%22>🔥</text></svg>">
<link href="https://fonts.googleapis.com/css2?family=Poppins:wght@500;600;700&display=swap" rel="stylesheet">
<style>
:root{--bg:#0A0B14;--card:#12142A;--card2:#0D0F22;--line:#2A2F4D;--or:#FF8A3D;--mut:#9AA3C7;--err:#FF6B7A;--ok:#6FE3A1;--warn:#FFC857}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;background:var(--bg);color:#fff;font:500 15px/1.5 Poppins,system-ui,sans-serif;overflow-x:hidden}
.g{position:fixed;border-radius:50%;filter:blur(110px);z-index:0;pointer-events:none}
.g1{width:520px;height:520px;background:#3B4BFF;opacity:.2;left:-200px;bottom:-180px}
.g2{width:560px;height:560px;background:#FF7A3A;opacity:.14;right:-180px;top:-220px}
.wrap{position:relative;z-index:1;max-width:1040px;margin:0 auto;padding:20px 16px 60px}
.wrap.narrow{max-width:720px}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:18px;flex-wrap:wrap}
.logo{font-weight:700;font-size:22px}
.logo b{color:var(--or)}
.logo small{color:var(--mut);font-weight:500;font-size:14px;margin-left:8px}
.who{color:#FFB27A;font-weight:600;font-size:14px;word-break:break-all}
.card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:20px;margin-bottom:14px}
.card h2{font-size:17px;margin:0 0 4px}
.card h3{font-size:15px;margin:18px 0 8px}
.card p.s{color:var(--mut);margin:0 0 14px;font-size:14px}
.login{max-width:400px;margin:36px auto 0}
.login h1{font-size:22px;margin:0 0 16px;text-align:center}
.spread{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px}
.stat{background:var(--card2);border:1px solid var(--line);border-radius:14px;padding:14px}
.stat b{display:block;font-size:26px;line-height:1.15}
.stat span{color:var(--mut);font-size:13px}
.kv{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:10px;margin:12px 0}
.kv div{background:var(--card2);border:1px solid var(--line);border-radius:12px;padding:10px 12px}
.kv small{display:block;color:var(--mut);font-size:12px}
.kv span{font-weight:600;word-break:break-word}
.big{font-size:40px;font-weight:700;line-height:1.1;color:#FFB27A}
.big small{font-size:15px;color:var(--mut);font-weight:500;margin-left:6px}
input.f,select.f{width:100%;height:46px;margin:0 0 10px;padding:0 14px;font:500 15px Poppins,sans-serif;color:#fff;background:var(--card2);border:2px solid var(--line);border-radius:12px;outline:0}
input.f:focus,select.f:focus{border-color:var(--or)}
select.f option{background:#12142A}
.btn{display:inline-block;height:46px;line-height:46px;padding:0 22px;border:0;border-radius:23px;background:linear-gradient(90deg,#FF8A3D,#F0475A);color:#fff;font:700 15px/46px Poppins,sans-serif;cursor:pointer;text-decoration:none;text-align:center;transition:opacity .2s,transform .1s}
.btn:active{transform:scale(.98)}
.btn:disabled{opacity:.4;cursor:default}
.btn.full{display:block;width:100%}
.btn.o{background:none;border:2px solid var(--line);color:var(--mut);line-height:42px}
.btn.d{background:none;border:2px solid var(--err);color:var(--err);line-height:42px}
.btn.g{background:none;border:2px solid var(--ok);color:var(--ok);line-height:42px}
.btn.sm{height:36px;line-height:32px;padding:0 16px;font-size:13px;border-radius:18px}
.btn.o.sm,.btn.d.sm,.btn.g.sm{line-height:32px}
.tabs{display:flex;background:var(--card2);border-radius:14px;padding:4px;margin-bottom:18px;gap:4px;overflow-x:auto}
.tabs a{flex:1;white-space:nowrap;text-align:center;padding:10px 14px;border-radius:10px;color:var(--mut);cursor:pointer;font-weight:600;font-size:14px}
.tabs a.on{background:var(--line);color:#fff}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 12px}
.chip{height:38px;padding:0 16px;border-radius:19px;border:2px solid var(--line);background:none;color:var(--mut);font:600 14px Poppins,sans-serif;cursor:pointer}
.chip.on{border-color:var(--or);color:#fff;background:rgba(255,138,61,.12)}
.badge{display:inline-block;padding:2px 12px;border-radius:14px;font-size:12px;font-weight:700;border:1px solid var(--line);white-space:nowrap}
.b-ok{color:var(--ok);border-color:var(--ok)}
.b-err{color:var(--err);border-color:var(--err)}
.b-warn{color:var(--warn);border-color:var(--warn)}
.b-mut{color:var(--mut)}
.row{display:flex;align-items:center;justify-content:space-between;gap:10px;background:var(--card2);border:1px solid var(--line);border-radius:12px;padding:10px 12px 10px 16px;margin-bottom:8px}
.row small{display:block;color:var(--mut);font-size:12px}
.row div.t{min-width:0;word-break:break-word}
.tw{overflow-x:auto;border:1px solid var(--line);border-radius:14px}
table{border-collapse:collapse;width:100%;font-size:14px}
th{color:var(--mut);font-weight:600;text-align:left;font-size:12px;padding:10px 12px;border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:middle}
tr:last-child td{border-bottom:0}
tr.clk{cursor:pointer}
tr.clk:hover td{background:rgba(255,255,255,.03)}
td.em{word-break:break-all;min-width:170px}
.msg{min-height:20px;font-size:14px;margin:8px 0;color:var(--err)}
.msg.ok{color:var(--ok)}
.note{background:rgba(255,200,87,.08);border:1px solid var(--warn);color:var(--warn);border-radius:12px;padding:10px 14px;font-size:14px;margin:10px 0}
.plans{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px;margin-bottom:12px}
.pc{background:var(--card2);border:2px solid var(--line);border-radius:14px;padding:12px;cursor:pointer;text-align:left;color:#fff;font-family:inherit}
.pc.on{border-color:var(--or);background:rgba(255,138,61,.1)}
.pc b{display:block}
.pc span{color:#FFB27A;font-weight:700}
.pc small{display:block;color:var(--mut);font-size:12px}
.step{display:flex;align-items:center;gap:12px;margin:0 0 12px}
.step button{width:40px;height:40px;border-radius:20px;border:2px solid var(--line);background:none;color:#fff;font:700 20px Poppins,sans-serif;cursor:pointer}
.step button:disabled{opacity:.35}
.step b{min-width:24px;text-align:center;font-size:18px}
.tot{font-size:18px;font-weight:700;margin:4px 0 12px}
.tot span{color:#FFB27A}
.flt{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:10px}
.flt input.f{flex:2;min-width:180px}
.flt select.f{flex:1;min-width:140px}
.muted{color:var(--mut);font-size:13px}
[hidden]{display:none!important}
</style>`;

/* ---------------- Página /account (panel del cliente) ---------------- */
const ACCOUNT_PAGE = PANEL_HEAD + `
<title>Mi cuenta · Fénix TV</title>
</head><body>
<div class="g g1"></div><div class="g g2"></div>
<main class="wrap narrow">
<div class="top"><div class="logo">🔥 Fénix <b>TV</b><small>Mi cuenta</small></div><div class="who" id="who"></div></div>

<section id="v-login" class="card login">
<h1>Entra a tu cuenta</h1>
<div class="tabs"><a id="t-login" class="on">Iniciar sesión</a><a id="t-register">Crear cuenta</a></div>
<input class="f" id="em" type="email" placeholder="Correo electrónico" autocomplete="email" inputmode="email">
<input class="f" id="pw" type="password" placeholder="Contraseña" autocomplete="current-password">
<p class="msg" id="e0"></p>
<button class="btn full" id="go">Iniciar sesión</button>
</section>

<section id="v-app" hidden>
<div class="note" id="banner" hidden></div>
<div class="card" id="c-status"></div>
<div class="card" id="c-renew"></div>
<div class="card" id="c-auto"></div>
<div class="card" id="c-dev"></div>
<div class="card" id="c-prof"></div>
<div class="card" id="c-pay"></div>
<div class="card" id="c-pw"></div>
<button class="btn o full" id="out">Cerrar sesión</button>
</section>
</main>
<script>
var $=function(s){return document.querySelector(s)};
function h(t,c,x){var e=document.createElement(t);if(c)e.className=c;if(x!==undefined&&x!==null)e.textContent=x;return e}
function add(p){for(var i=1;i<arguments.length;i++){if(arguments[i])p.appendChild(arguments[i])}return p}
function clr(n){while(n.firstChild)n.removeChild(n.firstChild)}
function fd(ms){return ms?new Date(ms).toLocaleDateString('es-MX',{day:'numeric',month:'short',year:'numeric'}):'—'}
function mx(n){return '$'+Number(n||0).toLocaleString('es-MX')+' MXN'}
var sess=localStorage.getItem('ftv_s')||'',mail=localStorage.getItem('ftv_e')||'',mode='login',D=null,selPlan='',selExtra=0,selMonths=1,inited=false;
function api(m,path,data){
  var o={method:m,headers:{}};
  if(sess)o.headers.Authorization='Bearer '+sess;
  if(m==='POST'){o.headers['Content-Type']='application/json';o.body=JSON.stringify(data||{})}
  return fetch(path,o).then(function(r){
    return r.json().catch(function(){return {}}).then(function(d){return {ok:r.ok,status:r.status,d:d}});
  }).catch(function(){return {ok:false,status:0,d:{error:'Sin conexión. Revisa tu internet.'}}});
}
function logout(msg){
  sess='';localStorage.removeItem('ftv_s');localStorage.removeItem('ftv_e');D=null;inited=false;
  $('#v-app').hidden=true;$('#v-login').hidden=false;$('#who').textContent='';
  $('#e0').textContent=msg||'';$('#e0').className='msg';
}
function setMode(m){
  mode=m;$('#t-login').className=m==='login'?'on':'';$('#t-register').className=m==='register'?'on':'';
  $('#go').textContent=m==='login'?'Iniciar sesión':'Crear cuenta';
  $('#pw').autocomplete=m==='login'?'current-password':'new-password';
  $('#pw').placeholder=m==='login'?'Contraseña':'Contraseña (mínimo 8 caracteres)';
  $('#e0').textContent='';
}
$('#t-login').onclick=function(){setMode('login')};
$('#t-register').onclick=function(){setMode('register')};
function login(){
  var email=$('#em').value.trim(),pw=$('#pw').value;
  if(!email||!pw){$('#e0').textContent='Escribe tu correo y tu contraseña';return}
  $('#go').disabled=true;
  api('POST','/api/auth/'+mode,{email:email,password:pw}).then(function(r){
    $('#go').disabled=false;
    if(r.status===409){setMode('login');$('#e0').textContent='Ese correo ya tiene cuenta. Escribe tu contraseña para entrar.';return}
    if(!r.ok){$('#e0').textContent=r.d.error||'No se pudo continuar';return}
    sess=r.d.token;mail=r.d.email;
    localStorage.setItem('ftv_s',sess);localStorage.setItem('ftv_e',mail);
    $('#pw').value='';load();
  });
}
$('#go').onclick=login;
$('#pw').addEventListener('keydown',function(e){if(e.key==='Enter')login()});
$('#em').addEventListener('keydown',function(e){if(e.key==='Enter')$('#pw').focus()});
$('#out').onclick=function(){logout('')};

var ST={active:['Activa','ok'],expired:['Vencida','err'],none:['Sin plan','mut'],off:['Desactivada','err']};
function badge(s){var x=ST[s]||['—','mut'];return h('span','badge b-'+x[1],x[0])}
function load(){
  return api('GET','/api/account').then(function(r){
    if(r.status===401){logout('Inicia sesión para continuar.');return null}
    if(!r.ok){$('#banner').hidden=false;$('#banner').textContent=r.d.error||'No se pudo cargar tu cuenta';return null}
    D=r.d;
    if(!inited||D.auto){selPlan=D.plan||selPlan||'individual';selExtra=D.extra||0}
    if(!inited&&!D.plan){selPlan='individual';selExtra=0}
    inited=true;
    $('#v-login').hidden=true;$('#v-app').hidden=false;$('#who').textContent=D.email;
    render();return D;
  });
}
function planOf(id){for(var i=0;i<D.plans.length;i++)if(D.plans[i].id===id)return D.plans[i];return null}
function render(){rStatus();rRenew();rAuto();rDevices();rProfiles();rPayments();pwcard()}
function msgBox(){var m=h('p','msg');return m}
function say(m,t,ok){m.textContent=t||'';m.className=ok?'msg ok':'msg'}

function rStatus(){
  var c=$('#c-status');clr(c);
  var top=h('div','spread');add(top,h('h2',null,'Estado de tu cuenta'),badge(D.state));c.appendChild(top);
  if(D.off){add(c,h('div','note','Tu cuenta está desactivada. Contacta al administrador para reactivarla.'))}
  else if(D.active){
    var b=h('div','big');
    if(D.ends_at){b.textContent=String(D.days_left);add(b,h('small',null,D.days_left===1?'día restante':'días restantes'))}
    else b.textContent='Activa';
    c.appendChild(b);
    add(c,h('p','s',D.auto?('Cobro automático activo'+(D.next_payment?'. Próximo cobro: '+fd(Date.parse(D.next_payment)):'')):('Tu acceso vence el '+fd(D.ends_at))));
  }else if(D.state==='expired'){add(c,h('div','note','Tu plan venció'+(D.until?' el '+fd(D.until):'')+'. Renueva abajo para volver a ver Fénix TV.'))}
  else{add(c,h('p','s','Aún no tienes un plan. Elige uno abajo para empezar.'))}
  var kv=h('div','kv');
  function item(k,v){var d=h('div');add(d,h('small',null,k),h('span',null,v));kv.appendChild(d)}
  item('Plan',D.plan_name?(D.plan_name+' · '+mx(D.price)+'/mes'):'—');
  item('Conexiones (TVs)',D.devices_used+' de '+D.devices_max);
  item('Perfiles',D.profiles.length+' de '+D.profiles_max);
  c.appendChild(kv);
  var a=h('a','btn sm','Activar una TV');a.href='/activate';c.appendChild(a);
}

function rRenew(){
  var c=$('#c-renew');clr(c);
  if(D.off){c.hidden=true;return}
  c.hidden=false;
  add(c,h('h2',null,'Pagar meses por adelantado'),h('p','s',D.auto?'Los meses que pagues aquí se suman a tu cobro automático.':'Pago único con Mercado Pago. Sin cobros automáticos.'));
  if(!D.auto){
    var pl=h('div','plans');
    D.plans.forEach(function(p){
      var b=h('button','pc'+(selPlan===p.id?' on':''));b.type='button';
      add(b,h('b',null,p.name),h('span',null,'$'+p.price+'/mes'),h('small',null,p.devices===1?'1 conexión':p.devices+' conexiones'));
      b.onclick=function(){selPlan=p.id;rRenew()};pl.appendChild(b);
    });
    c.appendChild(pl);
    add(c,h('p','muted','Conexión / perfil extra: +$'+D.extra_price+' MXN al mes cada una'));
    var st=h('div','step');
    var mi=h('button',null,'−');mi.type='button';mi.disabled=selExtra<=0;mi.onclick=function(){selExtra--;rRenew()};
    var pa=h('button',null,'+');pa.type='button';pa.disabled=selExtra>=D.max_extras;pa.onclick=function(){selExtra++;rRenew()};
    add(st,mi,h('b',null,String(selExtra)),pa,h('span','muted','extras'));c.appendChild(st);
  }
  var ch=h('div','chips');
  D.months.forEach(function(n){
    var b=h('button','chip'+(selMonths===n?' on':''),n===12?'1 año':n+(n===1?' mes':' meses'));b.type='button';
    b.onclick=function(){selMonths=n;rRenew()};ch.appendChild(b);
  });
  c.appendChild(ch);
  var p=planOf(D.auto?D.plan:selPlan),ex=D.auto?D.extra:selExtra;
  var total=p?(p.price+D.extra_price*ex)*selMonths:0;
  var tot=h('div','tot','Total: ');add(tot,h('span',null,mx(total)));c.appendChild(tot);
  var m=msgBox();
  var go=h('button','btn full','Pagar con Mercado Pago');go.disabled=!p;
  go.onclick=function(){
    go.disabled=true;say(m,'');
    api('POST','/api/orders/create',{months:selMonths,plan:selPlan,extra:selExtra}).then(function(r){
      if(r.status===401){logout('Tu sesión venció. Inicia sesión otra vez.');return}
      if(!r.ok||!r.d.url){go.disabled=false;say(m,r.d.error||'No se pudo iniciar el pago');return}
      location.href=r.d.url;
    });
  };
  add(c,go,m);
}

function rAuto(){
  var c=$('#c-auto');clr(c);
  if(D.off){c.hidden=true;return}
  c.hidden=false;
  var m=msgBox();
  if(D.auto){
    add(c,h('h2',null,'Cobro mensual automático'),h('p','s','Se te cobran '+mx(D.price)+' cada mes'+(D.next_payment?'. Próximo cobro: '+fd(Date.parse(D.next_payment)):'')+'.'));
    var row=h('div','spread');
    var mas=h('button','btn sm','Agregar conexión extra (+$'+D.extra_price+'/mes)');mas.disabled=D.extra>=D.max_extras;
    mas.onclick=function(){change(D.extra+1,mas)};
    add(row,mas);
    if(D.extra>0){var men=h('button','btn o sm','Quitar una extra');men.onclick=function(){change(D.extra-1,men)};row.appendChild(men)}
    c.appendChild(row);
    var cn=h('button','btn d sm','Cancelar cobro automático');cn.style.marginTop='12px';
    cn.onclick=function(){
      if(!confirm('¿Cancelar el cobro automático? Perderás el acceso cuando termine el periodo ya pagado.'))return;
      cn.disabled=true;
      api('POST','/api/billing/cancel',{}).then(function(r){if(!r.ok){cn.disabled=false;say(m,r.d.error||'No se pudo cancelar');return}load()});
    };
    add(c,h('div'),cn,m);
  }else{
    add(c,h('h2',null,'Cobro mensual automático'),h('p','s','Si prefieres no preocuparte por renovar, Mercado Pago te cobra cada mes y tu acceso sigue sin interrupciones.'));
    var pl=h('div','plans');
    D.plans.forEach(function(p){
      var b=h('button','pc');b.type='button';
      add(b,h('b',null,p.name),h('span',null,'$'+p.price+'/mes'),h('small',null,p.devices===1?'1 conexión':p.devices+' conexiones'));
      b.onclick=function(){
        b.disabled=true;say(m,'');
        api('POST','/api/billing/subscribe',{plan:p.id,back:'account'}).then(function(r){
          if(!r.ok||!r.d.url){b.disabled=false;say(m,r.d.error||'No se pudo iniciar el pago');return}
          location.href=r.d.url;
        });
      };
      pl.appendChild(b);
    });
    add(c,pl,m);
  }
}
function change(extra,btn){
  btn.disabled=true;
  api('POST','/api/billing/change',{extra:extra}).then(function(r){
    if(!r.ok){btn.disabled=false;alert(r.d.error||'No se pudo cambiar');return}
    load();
  });
}

function rDevices(){
  var c=$('#c-dev');clr(c);
  add(c,h('h2',null,'Mis dispositivos'),h('p','s',D.devices_used+' de '+D.devices_max+' conexiones en uso'));
  if(!D.devices.length)c.appendChild(h('p','muted','Todavía no activas ninguna TV.'));
  D.devices.forEach(function(d){
    var row=h('div','row'),t=h('div','t',d.model?'Roku '+d.model:'Dispositivo');
    t.appendChild(h('small',null,'Activado el '+fd(d.at)));
    if(d.watching)t.appendChild(h('small',null,'Viendo ahora: '+d.watching.title));
    var b=h('button','btn o sm','Quitar');
    b.onclick=function(){
      if(!confirm('¿Quitar este dispositivo? Dejará de ver Fénix TV.'))return;
      b.disabled=true;
      api('POST','/api/devices/remove',{id:d.id}).then(function(r){if(!r.ok){b.disabled=false;alert(r.d.error||'No se pudo quitar');return}load()});
    };
    add(row,t,b);c.appendChild(row);
  });
  var a=h('a','btn sm','Activar otra TV');a.href='/activate';c.appendChild(a);
}

function rProfiles(){
  var c=$('#c-prof');clr(c);
  add(c,h('h2',null,'Perfiles'),h('p','s',D.profiles.length+' de '+D.profiles_max+' perfiles'));
  D.profiles.forEach(function(p){
    var row=h('div','row'),t=h('div','t',p.name);t.appendChild(h('small',null,'Creado el '+fd(p.at)));
    if(p.lock){
      var kp=h('button','btn o sm','Quitar PIN');
      kp.onclick=function(){
        if(!confirm('¿Quitar el PIN del perfil '+p.name+'?'))return;
        kp.disabled=true;
        api('POST','/api/profiles/pin',{id:p.id,pin:''}).then(function(r){if(!r.ok){kp.disabled=false;alert(r.d.error||'No se pudo quitar el PIN');return}load()});
      };
      t.appendChild(h('small',null,'Protegido con PIN'));
      row.appendChild(kp);
    }
    var b=h('button','btn o sm','Quitar');
    b.onclick=function(){
      if(!confirm('¿Quitar el perfil '+p.name+'?'))return;
      b.disabled=true;
      api('POST','/api/profiles/delete',{id:p.id}).then(function(r){if(!r.ok){b.disabled=false;alert(r.d.error||'No se pudo quitar');return}load()});
    };
    add(row,t,b);c.appendChild(row);
  });
  var m=msgBox();
  if(!D.active){add(c,h('p','muted','Activa tu plan para crear perfiles.'));return}
  if(D.profiles.length>=D.profiles_max){
    add(c,h('p','muted',D.auto?'Llegaste al límite. Agrega una conexión extra en "Cobro mensual automático" (+$'+D.extra_price+'/mes) para tener un perfil más.':'Llegaste al límite. Agrega una conexión extra al pagar tus meses (+$'+D.extra_price+'/mes cada una) para tener un perfil más.'));
    return;
  }
  var inp=h('input','f');inp.placeholder='Nombre del perfil';inp.maxLength=24;
  var go=h('button','btn sm','Agregar perfil');
  go.onclick=function(){
    var n=inp.value.trim();if(!n){say(m,'Escribe un nombre');return}
    go.disabled=true;
    api('POST','/api/profiles/create',{name:n}).then(function(r){
      if(!r.ok){go.disabled=false;say(m,r.d.error==='limit'?'Llegaste al límite de perfiles':(r.d.error||'No se pudo crear'));return}
      load();
    });
  };
  add(c,inp,go,m);
}

function rPayments(){
  var c=$('#c-pay');clr(c);
  add(c,h('h2',null,'Mis pagos'));
  if(!D.payments.length){add(c,h('p','s','Aún no hay pagos registrados.'));return}
  var w=h('div','tw'),t=h('table'),hd=h('tr');
  ['Fecha','Concepto','Monto'].forEach(function(x){hd.appendChild(h('th',null,x))});t.appendChild(hd);
  D.payments.forEach(function(p){
    var tr=h('tr'),what;
    if(p.kind==='manual')what='Activación del administrador · '+p.days+' días';
    else if(p.kind==='auto')what='Cobro automático mensual';
    else what='Pago con Mercado Pago · '+(p.months===12?'1 año':p.months+(p.months===1?' mes':' meses'));
    add(tr,h('td',null,fd(p.at)),h('td',null,what),h('td',null,p.kind==='manual'?'—':mx(p.amount)));t.appendChild(tr);
  });
  w.appendChild(t);c.appendChild(w);
}

function pwcard(){
  var c=$('#c-pw');clr(c);
  add(c,h('h2',null,'Cambiar contraseña'));
  var o=h('input','f');o.type='password';o.placeholder='Contraseña actual';o.autocomplete='current-password';
  var n=h('input','f');n.type='password';n.placeholder='Contraseña nueva (mínimo 8 caracteres)';n.autocomplete='new-password';
  var m=msgBox(),b=h('button','btn sm','Guardar contraseña');
  b.onclick=function(){
    b.disabled=true;say(m,'');
    api('POST','/api/auth/password',{old:o.value,password:n.value}).then(function(r){
      b.disabled=false;
      if(!r.ok){say(m,r.d.error||'No se pudo cambiar');return}
      o.value='';n.value='';say(m,'Contraseña actualizada',true);
    });
  };
  add(c,o,n,b,m);
}

var qs=new URLSearchParams(location.search);
if(!sess){$('#em').focus()}
else if(qs.get('linked')){
  history.replaceState(null,'','/account');
  load().then(function(d0){
    if(!d0)return;
    var ban=$('#banner');ban.hidden=false;ban.textContent='¡Tu TV quedó vinculada! Ya estás dentro de tu cuenta.';
    setTimeout(function(){ban.hidden=true},8000);
  });
}else if(qs.get('paid')){
  history.replaceState(null,'','/account');
  var ban=$('#banner');ban.hidden=false;ban.textContent='Estamos confirmando tu pago con Mercado Pago…';
  load().then(function(d0){
    if(!d0)return;
    var n0=d0.payments.length,was=d0.auto,tries=0;
    (function chk(){
      if(D.payments.length>n0||(D.auto&&!was)){ban.textContent='¡Pago confirmado! Ya quedó registrado en tu cuenta.';return}
      if(++tries>=10){ban.textContent='Si ya pagaste y todavía no se ve, espera un minuto y recarga la página.';return}
      setTimeout(function(){load().then(chk)},3000);
    })();
  });
}else load();
</script></body></html>`;

/* ---------------- Página /admin (panel del administrador) ---------------- */
const ADMIN_PAGE = PANEL_HEAD + `
<title>Administración · Fénix TV</title>
</head><body>
<div class="g g1"></div><div class="g g2"></div>
<main class="wrap">
<div class="top"><div class="logo">🔥 Fénix <b>TV</b><small>Administración</small></div><button class="btn o sm" id="out" hidden>Cerrar sesión</button></div>

<section id="v-login" class="card login">
<h1>Panel de administración</h1>
<input class="f" id="em" type="email" placeholder="Correo del administrador" autocomplete="username" inputmode="email">
<input class="f" id="pw" type="password" placeholder="Contraseña" autocomplete="current-password">
<p class="msg" id="e0"></p>
<button class="btn full" id="go">Entrar</button>
</section>

<section id="v-app" hidden>
<div class="tabs" id="tabs">
<a data-t="sum" class="on">Resumen</a><a data-t="cli">Clientes</a><a data-t="pay">Pagos</a><a data-t="live">En vivo</a><a data-t="rep">Reportes</a>
</div>

<div id="t-sum"></div>

<div id="t-cli" hidden>
<div id="cli-list">
<div class="flt">
<input class="f" id="q" placeholder="Buscar por correo">
<select class="f" id="flt">
<option value="all">Todos</option><option value="active">Activos</option><option value="soon">Vencen en 7 días</option>
<option value="expired">Vencidos</option><option value="none">Sin plan</option><option value="off">Desactivados</option>
</select>
</div>
<p class="muted" id="cnt"></p>
<div class="tw"><table id="tbl"></table></div>
</div>
<div id="cli-det" hidden></div>
</div>

<div id="t-pay" hidden></div>
<div id="t-live" hidden></div>
<div id="t-rep" hidden><div id="rep-list"></div><div id="rep-det" hidden></div></div>
</section>
</main>
<script>
var $=function(s){return document.querySelector(s)};
function h(t,c,x){var e=document.createElement(t);if(c)e.className=c;if(x!==undefined&&x!==null)e.textContent=x;return e}
function add(p){for(var i=1;i<arguments.length;i++){if(arguments[i])p.appendChild(arguments[i])}return p}
function clr(n){while(n.firstChild)n.removeChild(n.firstChild)}
function fd(ms){return ms?new Date(ms).toLocaleDateString('es-MX',{day:'numeric',month:'short',year:'numeric'}):'—'}
function fdt(ms){return ms?new Date(ms).toLocaleString('es-MX',{day:'numeric',month:'short',hour:'2-digit',minute:'2-digit'}):'—'}
function mn(n){return '$'+Number(n||0).toLocaleString('es-MX')}
function ago(ms){var s=Math.max(0,Math.round((Date.now()-ms)/1000));if(s<60)return 'hace '+s+' s';var m=Math.round(s/60);if(m<60)return 'hace '+m+' min';return 'hace '+Math.round(m/60)+' h'}
var ST={active:['Activa','ok'],expired:['Vencida','err'],none:['Sin plan','mut'],off:['Desactivada','err']};
function badge(s){var x=ST[s]||['—','mut'];return h('span','badge b-'+x[1],x[0])}
var KIND={mp:'Mercado Pago',auto:'Cobro automático',manual:'Activación manual'};
function payDetail(p){
  if(p.kind==='manual')return (p.days>0?'+':'')+p.days+' días'+(p.note?' · '+p.note:'');
  return p.months===12?'1 año':p.months+(p.months===1?' mes':' meses');
}
function daysText(u){return u.state==='active'?(u.days_left+' d'+(u.auto?' (auto)':'')):'—'}

var tok=sessionStorage.getItem('ftv_a')||'',PL=[],ALL=[],curEmail='',flash='',liveT=null;
function api(m,path,data){
  var o={method:m,headers:{}};
  if(tok)o.headers.Authorization='Bearer '+tok;
  if(m==='POST'){o.headers['Content-Type']='application/json';o.body=JSON.stringify(data||{})}
  return fetch(path,o).then(function(r){
    return r.json().catch(function(){return {}}).then(function(d){
      if(r.status===401&&tok)logout('Tu sesión venció. Entra otra vez.');
      return {ok:r.ok,status:r.status,d:d};
    });
  }).catch(function(){return {ok:false,status:0,d:{error:'Sin conexión. Revisa tu internet.'}}});
}
function logout(msg){
  tok='';sessionStorage.removeItem('ftv_a');clearInterval(liveT);
  $('#v-app').hidden=true;$('#v-login').hidden=false;$('#out').hidden=true;
  $('#e0').textContent=msg||'';
}
function enter(){
  $('#v-login').hidden=true;$('#v-app').hidden=false;$('#out').hidden=false;
  fetch('/api/plans').then(function(r){return r.json()}).then(function(d){PL=d.plans||[]}).catch(function(){});
  goTab('sum');
}
function doLogin(){
  var email=$('#em').value.trim(),pw=$('#pw').value;
  if(!email||!pw){$('#e0').textContent='Escribe tu correo y tu contraseña';return}
  $('#go').disabled=true;
  api('POST','/api/admin/login',{email:email,password:pw}).then(function(r){
    $('#go').disabled=false;
    if(!r.ok){$('#e0').textContent=r.d.error||'No se pudo entrar';return}
    tok=r.d.token;sessionStorage.setItem('ftv_a',tok);$('#pw').value='';$('#e0').textContent='';enter();
  });
}
$('#go').onclick=doLogin;
$('#pw').addEventListener('keydown',function(e){if(e.key==='Enter')doLogin()});
$('#em').addEventListener('keydown',function(e){if(e.key==='Enter')$('#pw').focus()});
$('#out').onclick=function(){logout('')};

function goTab(n){
  clearInterval(liveT);
  Array.prototype.forEach.call(document.querySelectorAll('#tabs a'),function(a){a.className=a.getAttribute('data-t')===n?'on':''});
  ['sum','cli','pay','live','rep'].forEach(function(x){$('#t-'+x).hidden=x!==n});
  if(n==='sum')loadSum();
  if(n==='cli'){backToList();loadCli()}
  if(n==='pay')loadPay(false);
  if(n==='live'){loadLive();liveT=setInterval(loadLive,30000)}
  if(n==='rep'){$('#rep-det').hidden=true;$('#rep-list').hidden=false;loadRep(false)}
}
Array.prototype.forEach.call(document.querySelectorAll('#tabs a'),function(a){a.onclick=function(){goTab(a.getAttribute('data-t'))}});

/* ---- Resumen ---- */
function loadSum(){
  var box=$('#t-sum');box.textContent='Cargando…';
  api('GET','/api/admin/overview').then(function(r){
    if(!r.ok){box.textContent=r.d.error||'Error';return}
    var d=r.d;clr(box);
    var g=h('div','grid');
    [['Clientes',d.users],['Activos',d.active],['Vencidos',d.expired],['Sin plan',d.none],['Desactivados',d.off],['Vencen en 7 días',d.soon],
     ['TVs activadas',d.devices],['Perfiles creados',d.profiles],['Viendo ahora',d.watching],
     ['Ingresos del mes',mn(d.income_month)],['Pagos del mes',d.payments_month],['Activaciones manuales (mes)',d.manual_month]].forEach(function(x){
      var s=h('div','stat');add(s,h('b',null,String(x[1])),h('span',null,x[0]));g.appendChild(s);
    });
    box.appendChild(g);
  });
}

/* ---- Clientes ---- */
function loadCli(){
  api('GET','/api/admin/users').then(function(r){
    if(!r.ok){$('#cnt').textContent=r.d.error||'Error';return}
    ALL=r.d.users;
    ALL.sort(function(a,b){
      var o={active:0,expired:1,none:2,off:3};
      if(o[a.state]!==o[b.state])return o[a.state]-o[b.state];
      if(a.state==='active')return a.days_left-b.days_left;
      return a.email<b.email?-1:1;
    });
    renderCli();
  });
}
function renderCli(){
  var q=$('#q').value.trim().toLowerCase(),f=$('#flt').value;
  var rows=ALL.filter(function(u){
    if(q&&u.email.indexOf(q)<0)return false;
    if(f==='soon')return u.state==='active'&&!u.auto&&u.days_left<=7;
    if(f!=='all')return u.state===f;
    return true;
  });
  $('#cnt').textContent=rows.length+' de '+ALL.length+' clientes';
  var t=$('#tbl');clr(t);
  var hd=h('tr');['Cliente','Plan','Estado','Días','TVs','Perfiles'].forEach(function(x){hd.appendChild(h('th',null,x))});t.appendChild(hd);
  rows.forEach(function(u){
    var tr=h('tr','clk');
    var st=h('td');st.appendChild(badge(u.state));
    add(tr,h('td','em',u.email),h('td',null,u.plan_name?u.plan_name+(u.extra?' +'+u.extra:''):'—'),st,h('td',null,daysText(u)),
      h('td',null,u.pending?'—':u.devices_used+'/'+u.devices_max),h('td',null,u.pending?'—':String(u.profiles)));
    tr.onclick=function(){openCli(u.email)};
    t.appendChild(tr);
  });
  if(!rows.length){var e=h('tr');e.appendChild(h('td',null,'Sin resultados'));t.appendChild(e)}
}
$('#q').addEventListener('input',renderCli);
$('#flt').addEventListener('change',renderCli);

function backToList(){$('#cli-list').hidden=false;$('#cli-det').hidden=true}
function openCli(email){
  curEmail=email;$('#cli-list').hidden=true;
  var box=$('#cli-det');box.hidden=false;clr(box);box.textContent='Cargando…';
  api('GET','/api/admin/user?email='+encodeURIComponent(email)).then(function(r){
    if(!r.ok){box.textContent=r.d.error||'Error';return}
    renderDet(r.d);
  });
}
function reopen(msg){flash=msg||'';openCli(curEmail)}
function act(path,data,okMsg,btn){
  if(btn)btn.disabled=true;
  api('POST',path,data).then(function(r){
    if(btn)btn.disabled=false;
    if(!r.ok){alert(r.d.error||'No se pudo completar');return}
    reopen(okMsg);
  });
}
function renderDet(d){
  var box=$('#cli-det');clr(box);
  var back=h('button','btn o sm','← Volver a clientes');back.onclick=function(){backToList();loadCli()};
  box.appendChild(back);
  var c=h('div','card');c.style.marginTop='12px';
  var top=h('div','spread');add(top,h('h2',null,d.email),badge(d.state));c.appendChild(top);
  if(flash){var fm=h('p','msg ok',flash);c.appendChild(fm);flash=''}
  if(d.off)c.appendChild(h('div','note','Cuenta desactivada: sus TVs no tienen acceso aunque le queden días.'));
  var kv=h('div','kv');
  function item(k,v){var x=h('div');add(x,h('small',null,k),h('span',null,v));kv.appendChild(x)}
  item('Plan',d.plan_name?d.plan_name+(d.extra?' + '+d.extra+' extra':'')+' · '+mn(d.price)+'/mes':'—');
  item('Días restantes',d.state==='active'?String(d.days_left):'0');
  item('Vence',d.ends_at?fd(d.ends_at):'—');
  item('Cobro automático',d.auto?'Sí'+(d.next_payment?' · próximo '+fd(Date.parse(d.next_payment)):''):'No');
  item('Dispositivos',d.devices_used+' de '+d.devices_max);
  item('Perfiles',d.profiles_used+' de '+d.profiles_max);
  item('Cuenta creada',fd(d.created));
  c.appendChild(kv);
  box.appendChild(c);

  /* activar tiempo */
  var g=h('div','card');
  add(g,h('h2',null,'Activar tiempo'),h('p','s','Suma días de acceso aunque no haya pagado. Un mes cuenta como 30 días. Usa un número negativo para quitar días.'));
  var gd=h('input','f');gd.type='number';gd.placeholder='Días';gd.step='1';
  var chips=h('div','chips');
  [['1 mes',30],['2 meses',60],['3 meses',90],['6 meses',180],['1 año',365],['2 años',730]].forEach(function(x){
    var b=h('button','chip',x[0]);b.type='button';
    b.onclick=function(){gd.value=x[1];Array.prototype.forEach.call(chips.children,function(k){k.className='chip'});b.className='chip on'};
    chips.appendChild(b);
  });
  add(g,chips,gd);
  var ps=h('select','f'),es=h('select','f');
  PL.forEach(function(p){var o=h('option',null,p.name+' · $'+p.price+'/mes · '+p.devices+(p.devices===1?' conexión':' conexiones'));o.value=p.id;ps.appendChild(o)});
  ps.value=d.plan||'individual';
  for(var i=0;i<=6;i++){var o=h('option',null,i===0?'Sin conexiones extra':i+' conexión(es) extra');o.value=String(i);es.appendChild(o)}
  es.value=String(d.extra||0);
  if(d.auto){add(g,h('p','muted','Tiene cobro automático en Mercado Pago: el plan no se cambia desde aquí.'))}
  else{add(g,h('p','muted','Plan y conexiones extra de la cuenta'),ps,es)}
  var note=h('input','f');note.placeholder='Nota (opcional, ej. regalo, cortesía)';note.maxLength=60;g.appendChild(note);
  var ap=h('button','btn',"Aplicar");
  ap.onclick=function(){
    var days=parseInt(gd.value,10);
    if(!days){alert('Escribe o elige los días');return}
    if(!confirm((days>0?'¿Sumar ':'¿Quitar ')+Math.abs(days)+' días a '+d.email+'?'))return;
    var data={email:d.email,days:days,note:note.value};
    if(!d.auto){data.plan=ps.value;data.extra=parseInt(es.value,10)}
    act('/api/admin/grant',data,(days>0?'Se sumaron ':'Se quitaron ')+Math.abs(days)+' días.',ap);
  };
  g.appendChild(ap);
  if(!d.auto){
    var sp=h('button','btn o sm','Guardar solo el plan');sp.style.marginLeft='10px';
    sp.onclick=function(){act('/api/admin/plan',{email:d.email,plan:ps.value,extra:parseInt(es.value,10)},'Plan actualizado.',sp)};
    g.appendChild(sp);
  }
  box.appendChild(g);

  /* acciones de cuenta */
  var a=h('div','card');
  a.appendChild(h('h2',null,'Cuenta'));
  var row=h('div','spread');row.style.marginTop='10px';
  var ob=h('button','btn sm '+(d.off?'g':'d'),d.off?'Reactivar cuenta':'Desactivar cuenta');
  ob.onclick=function(){
    if(d.off){
      if(!confirm('¿Reactivar la cuenta de '+d.email+'?'))return;
      act('/api/admin/toggle',{email:d.email,off:false},'Cuenta reactivada.',ob);return;
    }
    if(!confirm('¿Desactivar la cuenta de '+d.email+'? Sus TVs pierden el acceso de inmediato.'))return;
    var cs=d.auto?confirm('Tiene cobro automático en Mercado Pago. ¿Cancelarlo también? Aceptar = cancelar su cobro. Cancelar = dejarlo como está.'):false;
    act('/api/admin/toggle',{email:d.email,off:true,cancel_sub:cs},'Cuenta desactivada.',ob);
  };
  var pb=h('button','btn o sm','Restablecer contraseña');
  pb.onclick=function(){
    var p=prompt('Nueva contraseña para '+d.email+' (mínimo 8 caracteres):');
    if(!p)return;
    act('/api/admin/password',{email:d.email,password:p},'Contraseña cambiada.',pb);
  };
  add(row,ob,pb);a.appendChild(row);
  box.appendChild(a);

  /* dispositivos */
  var dv=h('div','card');
  add(dv,h('h2',null,'Dispositivos conectados'),h('p','s',d.devices.length+' de '+d.devices_max+' · viendo ahora: '+d.devices.filter(function(x){return x.watching}).length));
  d.devices.forEach(function(x){
    var r=h('div','row'),t=h('div','t',x.model?'Roku '+x.model:'Dispositivo');
    t.appendChild(h('small',null,'Activado el '+fd(x.at)));
    if(x.watching){
      var w=x.watching;
      t.appendChild(h('small',null,'Viendo: '+w.title+(w.profile?' · perfil '+w.profile:'')+' · '+ago(w.at)));
    }
    var b=h('button','btn o sm','Quitar');
    b.onclick=function(){if(confirm('¿Quitar este dispositivo? Pierde el acceso de inmediato.'))act('/api/admin/device/remove',{email:d.email,id:x.id},'Dispositivo quitado.',b)};
    add(r,t,b);dv.appendChild(r);
  });
  if(!d.devices.length)dv.appendChild(h('p','muted','Sin dispositivos activados.'));
  box.appendChild(dv);

  /* perfiles */
  var pf=h('div','card');
  add(pf,h('h2',null,'Perfiles'),h('p','s',d.profiles.length+' de '+d.profiles_max));
  d.profiles.forEach(function(x){
    var r=h('div','row'),t=h('div','t',x.name);t.appendChild(h('small',null,'Creado el '+fd(x.at)));
    var b=h('button','btn o sm','Quitar');
    b.onclick=function(){if(confirm('¿Quitar el perfil '+x.name+'?'))act('/api/admin/profile/delete',{email:d.email,id:x.id},'Perfil quitado.',b)};
    add(r,t,b);pf.appendChild(r);
  });
  if(!d.profiles.length)pf.appendChild(h('p','muted','Sin perfiles creados.'));
  box.appendChild(pf);

  /* pagos */
  var py=h('div','card');py.appendChild(h('h2',null,'Pagos y activaciones'));
  if(!d.payments.length)py.appendChild(h('p','muted','Todavía no hay pagos.'));
  else py.appendChild(payTable(d.payments,false));
  box.appendChild(py);
}

/* ---- Pagos ---- */
function payTable(items,withEmail){
  var w=h('div','tw'),t=h('table'),hd=h('tr');
  (withEmail?['Fecha','Cliente','Tipo','Detalle','Monto']:['Fecha','Tipo','Detalle','Monto']).forEach(function(x){hd.appendChild(h('th',null,x))});
  t.appendChild(hd);
  items.forEach(function(p){
    var tr=h('tr');
    tr.appendChild(h('td',null,fdt(p.at)));
    if(withEmail)tr.appendChild(h('td','em',p.email));
    add(tr,h('td',null,KIND[p.kind]||p.kind),h('td',null,payDetail(p)),h('td',null,p.kind==='manual'?'—':mn(p.amount)+' MXN'));
    t.appendChild(tr);
  });
  w.appendChild(t);return w;
}
var payCursor=null,payBox=null;
function loadPay(more){
  var box=$('#t-pay');
  if(!more){clr(box);payBox=h('div');payCursor=null;add(box,h('p','muted','Cargando…'));}
  api('GET','/api/admin/payments'+(more&&payCursor?'?cursor='+encodeURIComponent(payCursor):'')).then(function(r){
    if(!r.ok){clr(box);box.textContent=r.d.error||'Error';return}
    if(!more)clr(box);
    var old=box.querySelector('.more');if(old)old.remove();
    if(!r.d.items.length&&!more){box.appendChild(h('p','muted','Todavía no hay pagos registrados.'));return}
    box.appendChild(payTable(r.d.items,true));
    payCursor=r.d.cursor;
    if(payCursor){
      var b=h('button','btn o sm more','Cargar más');b.style.marginTop='12px';
      b.onclick=function(){b.disabled=true;loadPay(true)};box.appendChild(b);
    }
  });
}

/* ---- En vivo ---- */
function loadLive(){
  var box=$('#t-live');
  api('GET','/api/admin/watching').then(function(r){
    if(!r.ok){box.textContent=r.d.error||'Error';return}
    clr(box);
    var n=r.d.items.length;
    add(box,h('p','muted',n+(n===1?' dispositivo viendo ahora':' dispositivos viendo ahora')+' · se actualiza cada 30 segundos'));
    if(!n)return;
    var w=h('div','tw'),t=h('table'),hd=h('tr');
    ['Cliente','Perfil','Está viendo','Tipo','Dispositivo','Último aviso'].forEach(function(x){hd.appendChild(h('th',null,x))});t.appendChild(hd);
    var K={movie:'Película',series:'Serie',live:'TV en vivo'};
    r.d.items.forEach(function(x){
      var tr=h('tr');
      add(tr,h('td','em',x.email),h('td',null,x.profile||'—'),h('td',null,x.title),h('td',null,K[x.kind]||'—'),h('td',null,x.model?'Roku '+x.model:'—'),h('td',null,ago(x.at)));
      t.appendChild(tr);
    });
    w.appendChild(t);box.appendChild(w);
  });
}

/* ---- Reportes ---- */
var repCursor=null;
function loadRep(more){
  var box=$('#rep-list');
  if(!more){clr(box);repCursor=null;add(box,h('p','muted','Cargando…'));}
  api('GET','/api/admin/reports'+(more&&repCursor?'?cursor='+encodeURIComponent(repCursor):'')).then(function(r){
    if(!r.ok){clr(box);box.textContent=r.d.error||'Error';return}
    if(!more)clr(box);
    var old=box.querySelector('.more');if(old)old.remove();
    if(!r.d.items.length&&!more){box.appendChild(h('p','muted','Todavía no hay reportes. Se borran solos a los 30 días.'));return}
    var w=h('div','tw'),t=h('table'),hd=h('tr');
    ['Fecha','Problema','Nota','TV','Cliente',''].forEach(function(x){hd.appendChild(h('th',null,x))});t.appendChild(hd);
    r.d.items.forEach(function(x){
      var tr=h('tr');
      var b=h('button','btn o sm','Ver');b.onclick=function(){openRep(x.id)};
      var td=h('td');td.appendChild(b);
      add(tr,h('td',null,fdt(x.at)),h('td',null,x.problem||'—'),h('td',null,x.note||'—'),h('td',null,x.model?'Roku '+x.model:'—'),h('td','em',x.email),td);
      t.appendChild(tr);
    });
    w.appendChild(t);box.appendChild(w);
    repCursor=r.d.cursor;
    if(repCursor){
      var m=h('button','btn o sm more','Cargar más');m.style.marginTop='12px';
      m.onclick=function(){m.disabled=true;loadRep(true)};box.appendChild(m);
    }
  });
}
function openRep(id){
  var det=$('#rep-det');
  $('#rep-list').hidden=true;det.hidden=false;clr(det);det.textContent='Cargando…';
  api('GET','/api/admin/report?id='+encodeURIComponent(id)).then(function(r){
    clr(det);
    var back=h('button','btn o sm','← Volver');
    back.onclick=function(){det.hidden=true;$('#rep-list').hidden=false};
    det.appendChild(back);
    if(!r.ok){det.appendChild(h('p','muted',r.d.error||'Error'));return}
    var d=r.d,c=h('div','card');c.style.marginTop='14px';
    add(c,h('h2',null,d.problem||'Reporte'),h('p','s',fdt(d.at)+' · '+(d.model?'Roku '+d.model:'TV sin modelo')+(d.build?' · build '+d.build:'')));
    add(c,h('p','muted','Cliente: '+d.email+(d.profile?' · perfil '+d.profile:'')));
    if(d.note){var n=h('p',null,d.note);n.style.margin='12px 0';n.style.whiteSpace='pre-wrap';c.appendChild(n)}
    c.appendChild(h('p','muted','Registro'));
    var pre=h('pre',null,d.log||'(sin registro)');
    pre.style.cssText='white-space:pre-wrap;word-break:break-all;max-height:420px;overflow:auto;font-size:12px;background:#0D0F22;border:1px solid var(--line);border-radius:12px;padding:12px;margin:8px 0 14px';
    c.appendChild(pre);
    var row=h('div','spread');
    var cp=h('button','btn o sm','Copiar registro');
    cp.onclick=function(){
      var txt=d.problem+' | '+d.note+' | Roku '+d.model+' | build '+d.build+' | '+d.email+' | '+fdt(d.at)+'  '+d.log;
      if(navigator.clipboard)navigator.clipboard.writeText(txt).then(function(){cp.textContent='Copiado'},function(){cp.textContent='No se pudo copiar'});
    };
    var del=h('button','btn d sm','Eliminar');
    del.onclick=function(){
      if(!confirm('¿Eliminar este reporte?'))return;
      del.disabled=true;
      api('POST','/api/admin/report/delete',{id:d.id}).then(function(x){
        if(!x.ok){del.disabled=false;alert(x.d.error||'Error');return}
        det.hidden=true;$('#rep-list').hidden=false;loadRep(false);
      });
    };
    add(row,cp,del);c.appendChild(row);det.appendChild(c);
  });
}

if(tok)enter();else $('#em').focus();
</script></body></html>`;