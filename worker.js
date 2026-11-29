// Fénix TV - activación de dispositivos por código (estilo Disney+) + cuentas con correo y contraseña.
// Requiere: un KV con el nombre de variable KV y un secreto llamado AUTH_SECRET (ver instrucciones).
//
//  TV (Roku)                         Web (/activate)
//  POST /api/device/code     ->      el usuario escribe el código
//  POST /api/device/poll  (cada 3s)  POST /api/device/lookup
//                                    POST /api/auth/login | register
//                                    POST /api/device/approve   -> el poll de la TV recibe el token

const CODE_TTL = 900;          // el código dura 15 min
const DEFAULT_DEVICES = 2;   // dispositivos por cuenta (luego lo fijará el pago: 2 o 4)
const POLL_EVERY = 3;          // la TV pregunta cada 3 s
const ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789"; // sin 0/O, 1/I/L, U/V confusos
const enc = new TextEncoder();

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    try {
      if (req.method === "GET" && (path === "/activate" || path === "/")) return html(PAGE);
      if (path.startsWith("/api/") && !env.AUTH_SECRET) return json({ error: "Falta configurar AUTH_SECRET en Cloudflare" }, 500);
      if (req.method === "GET" && path === "/api/me") return me(req, env);
      if (req.method !== "POST") return json({ error: "No encontrado" }, 404);

      switch (path) {
        case "/api/device/code": return deviceCode(req, env, url);
        case "/api/device/poll": return devicePoll(req, env);
        case "/api/device/lookup": return deviceLookup(req, env);
        case "/api/device/approve": return deviceApprove(req, env);
        case "/api/devices/remove": return deviceRemove(req, env);
        case "/api/auth/register": return register(req, env);
        case "/api/auth/login": return login(req, env);
        default: return json({ error: "No encontrado" }, 404);
      }
    } catch (e) {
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
  const max = u.max_devices || DEFAULT_DEVICES;
  let list = (await env.KV.get("ud:" + sess.e, "json")) || [];
  // la misma TV que se vuelve a activar reemplaza su registro anterior (no cuenta doble)
  const old = rec.device_id ? list.filter((d) => d.device_id === rec.device_id) : [];
  for (const o of old) await env.KV.delete("dev:" + o.id);
  list = list.filter((d) => old.indexOf(d) < 0);
  if (list.length >= max) {
    await env.KV.put("ud:" + sess.e, JSON.stringify(list));
    return json({ error: "limit", max, devices: list.map((d) => ({ id: d.id, model: d.model, at: d.at })) }, 403);
  }
  const id = hex(12);
  const token = await signToken(env, { t: "dev", id, e: sess.e });
  await env.KV.put("dev:" + id, JSON.stringify({ email: sess.e, device_id: rec.device_id, model: rec.model, at: Date.now() }));
  list.push({ id, device_id: rec.device_id, model: rec.model, at: Date.now() });
  await env.KV.put("ud:" + sess.e, JSON.stringify(list));
  rec.status = "authorized"; rec.token = token; rec.email = sess.e;
  await env.KV.put("dc:" + dcode, JSON.stringify(rec), { expirationTtl: 120 });
  return json({ ok: true });
}

async function deviceRemove(req, env) {
  const sess = await readToken(env, bearer(req));
  if (!sess || sess.t !== "web") return json({ error: "Sesión no válida" }, 401);
  const id = str((await body(req)).id, 40);
  const list = (await env.KV.get("ud:" + sess.e, "json")) || [];
  if (!list.some((d) => d.id === id)) return json({ error: "No encontrado" }, 404);
  await env.KV.delete("dev:" + id); // la TV pierde acceso
  await env.KV.put("ud:" + sess.e, JSON.stringify(list.filter((d) => d.id !== id)));
  return json({ ok: true });
}

async function findByUserCode(env, raw) {
  const code = clean(raw);
  const dcode = code && (await env.KV.get("uc:" + code));
  const rec = dcode && (await env.KV.get("dc:" + dcode, "json"));
  return rec && rec.status === "pending" ? rec : null;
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
  await env.KV.put("user:" + e, JSON.stringify({ email: e, salt: b64u(salt), hash: await hashPw(password, salt), max_devices: DEFAULT_DEVICES, at: Date.now() }));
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

async function me(req, env) {
  const p = await verifyDevice(req, env);
  return p ? json({ email: p.e }) : json({ error: "No autorizado" }, 401);
}

// Úsalo en tu panel para proteger /vod.json y /channels.json: if (!(await verifyDevice(request, env))) return 401
export async function verifyDevice(req, env) {
  const p = await readToken(env, bearer(req));
  if (!p || p.t !== "dev") return null;
  return (await env.KV.get("dev:" + p.id)) ? p : null; // si se borra dev:<id>, la TV pierde acceso
}

/* ---------------- Utilidades ---------------- */

const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
const html = (s) => new Response(s, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff" } });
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

<section id="v-ok" hidden>
<div class="ok"><svg viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg></div>
<h1>¡Listo!</h1>
<p class="s">Tu TV ya está activada. En unos segundos empezará Fénix TV; puedes cerrar esta página.</p>
</section>
</div>
</main>
<script>
var $=function(s){return document.querySelector(s)},$$=function(s){return Array.prototype.slice.call(document.querySelectorAll(s))};
var code='',sess=localStorage.getItem('ftv_s')||'',mail=localStorage.getItem('ftv_e')||'',mode='login',boxes=$$('.cb');
function show(id){
  $$('section').forEach(function(s){s.hidden=s.id!=='v-'+id});
  var n={code:0,auth:1,confirm:1,limit:1,ok:2}[id];
  $$('.dots i').forEach(function(d,i){d.className=i<=n?'on':''});
}
function err(id,t){$('#'+id).textContent=t||''}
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
    if(r.status===401){
      sess='';localStorage.removeItem('ftv_s');localStorage.removeItem('ftv_e');
      show('auth');err('e2','Tu sesión venció. Inicia sesión otra vez.');return;
    }
    if(!r.ok){show('code');err('e1',r.d.error||'No se pudo activar');return}
    show('ok');
  });
}
$('#go').onclick=go;
$('#sub').onclick=auth;
$('#t-login').onclick=function(){setMode('login')};
$('#t-register').onclick=function(){setMode('register')};
$('#pw').addEventListener('keydown',function(e){if(e.key==='Enter')auth()});
$('#em').addEventListener('keydown',function(e){if(e.key==='Enter')$('#pw').focus()});
function showLimit(d){
  $('#limtxt').textContent='Tu cuenta ya usa sus '+d.max+' dispositivos. Quita uno para activar esta TV.';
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
  show('limit');
}
$('#back2').onclick=function(){show('code');boxes[0].focus()};
$('#eye').onclick=function(){var p=$('#pw'),v=p.type==='password';p.type=v?'text':'password';$('#eye').textContent=v?'Ocultar':'Ver'};
$('#back1').onclick=function(){show('code');boxes[0].focus()};
$('#yes').onclick=function(){approve('#yes')};
$('#other').onclick=function(){sess='';localStorage.removeItem('ftv_s');localStorage.removeItem('ftv_e');show('auth');$('#em').focus()};
var q=new URLSearchParams(location.search).get('code');
if(q){fill(q);if(code.length===6)go()}else boxes[0].focus();
</script></body></html>`;
