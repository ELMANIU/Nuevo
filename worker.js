const APP_NAME = "Fénix TV";
const APP_VERSION = "1.2.0";
const PRICE_MXN = 35;
const ACCESS_DAYS = 30;
const TRIAL_DAYS = 1;
const DEVICE_LIMIT = 1;
const SESSION_DAYS = 365;
const ADMIN_SESSION_HOURS = 12;
const CUSTOMER_SESSION_DAYS = 7;
// Cloudflare Workers Web Crypto rejects PBKDF2 iteration counts above 100000.
const PASSWORD_ITERATIONS = 100000;
const MAX_JSON_BYTES = 16 * 1024;
const ACCOUNT_HANDOFF_MINUTES = 60; // da tiempo de pagar en Mercado Pago antes de que la TV tome la sesión
const TRIAL_COOKIE_MAX_AGE = 5 * 365 * 86_400;
const PASSWORD_RESET_MINUTES = 30;
const trialSchemaPromises = new WeakMap();
const passwordResetSchemaPromises = new WeakMap();

class HttpError extends Error {
  constructor(status, message, code = "request_error") {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.code = code;
  }
}

export default {
  async fetch(request, env, ctx) {
    try {
      return await routeRequest(request, env, ctx);
    } catch (error) {
      if (error instanceof HttpError) {
        return jsonResponse({ success: false, error: error.message, code: error.code }, error.status, new URL(request.url).pathname.startsWith("/api/trial/app/") ? APP_TRIAL_CORS : {});
      }
      console.error("Unhandled Fenix TV Worker error", error);
      return jsonResponse(
        { success: false, error: "Ocurrió un error interno. Inténtalo nuevamente.", code: "internal_error" },
        500,
      );
    }
  },
};

async function routeRequest(request, env, ctx) {
  const url = new URL(request.url);
  const path = normalizePath(url.pathname);
  const method = request.method.toUpperCase();

  if (method === "OPTIONS") {
    if (path === "/api/trial/app/start" || path === "/api/trial/app/status") {
      return new Response(null, { status: 204, headers: { ...APP_TRIAL_CORS, "Cache-Control": "no-store" } });
    }
    return new Response(null, {
      status: 204,
      headers: { Allow: "GET, POST, PATCH, DELETE, OPTIONS", "Cache-Control": "no-store" },
    });
  }

  if (method === "GET" && path === "/health") return handleHealth(env);
  if (method === "GET" && path === "/") return redirectResponse("/activar");
  if (method === "GET" && path === "/activar") return activationPageResponse(request, env);
  if (method === "GET" && path === "/panel") return customerPageResponse();
  if (method === "GET" && path === "/restablecer") return passwordResetPageResponse(request);
  if (method === "GET" && path === "/admin") return adminPageResponse();

  requireDatabase(env);

  if (method === "POST" && path === "/api/account/register") return handleAccountRegister(request, env);
  if (method === "POST" && path === "/api/account/password/forgot") {
    return handlePasswordForgot(request, env, ctx);
  }
  if (method === "POST" && path === "/api/account/password/reset") {
    return handlePasswordReset(request, env, ctx);
  }
  if (method === "POST" && path === "/api/account/login") return handleAccountLogin(request, env);
  if (method === "POST" && path === "/api/account/status") return handleAccountStatus(request, env);
  if (method === "POST" && path === "/api/account/logout") return handleAccountLogout(request, env);
  if (method === "POST" && path === "/api/account/exchange") return handleAccountExchange(request, env);
  if (method === "POST" && path === "/api/account/sync") return handleAccountDataSync(request, env);
  if (method === "POST" && path === "/api/trial/start") return handleTrialStart(request, env);
  if (method === "POST" && path === "/api/trial/app/start") return handleAppTrialStart(request, env);
  if (method === "POST" && path === "/api/trial/app/status") return handleAppTrialStatus(request, env);
  if (method === "POST" && path === "/api/billing/subscribe") return handleBillingSubscribe(request, env);
  if (method === "POST" && path === "/api/device/register") return handleDeviceRegister(request, env);
  if (method === "POST" && path === "/api/device/status") return handleDeviceStatus(request, env);
  if (method === "POST" && path === "/api/device/claim") return handleDeviceClaim(request, env);
  if (method === "POST" && path === "/api/activation/status") return handleActivationStatus(request, env);
  if (method === "POST" && path === "/api/webhooks/mercadopago") {
    return handleMercadoPagoWebhook(request, env, ctx);
  }

  if (path.startsWith("/api/customer/")) return handleCustomerApi(request, env, path, method);
  if (path.startsWith("/api/admin/")) return handleAdminApi(request, env, path, method);

  throw new HttpError(404, "Ruta no encontrada.", "not_found");
}

function normalizePath(pathname) {
  if (pathname === "/") return pathname;
  return pathname.replace(/\/+$/, "") || "/";
}

function requireDatabase(env) {
  if (!env?.DB || typeof env.DB.prepare !== "function") {
    throw new HttpError(503, "Falta enlazar la base D1 con el nombre DB.", "database_not_configured");
  }
}

async function ensureTrialSchema(env) {
  let pending = trialSchemaPromises.get(env.DB);
  if (!pending) {
    pending = env.DB.batch([
      env.DB.prepare(
        `CREATE TABLE IF NOT EXISTS trial_claims (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL UNIQUE,
          browser_hash TEXT NOT NULL UNIQUE,
          started_at TEXT NOT NULL,
          expires_at TEXT NOT NULL,
          created_at TEXT NOT NULL
        )`,
      ),
      env.DB.prepare(
        `CREATE TABLE IF NOT EXISTS trial_devices (
          device_hash TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          claimed_at TEXT NOT NULL
        )`,
      ),
    ]).catch((error) => {
      trialSchemaPromises.delete(env.DB);
      throw error;
    });
    trialSchemaPromises.set(env.DB, pending);
  }
  return pending;
}

async function ensurePasswordResetSchema(env) {
  let pending = passwordResetSchemaPromises.get(env.DB);
  if (!pending) {
    pending = env.DB.batch([
      env.DB.prepare(
        `CREATE TABLE IF NOT EXISTS password_reset_tokens (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          token_hash TEXT NOT NULL UNIQUE,
          created_at TEXT NOT NULL,
          expires_at TEXT NOT NULL,
          used_at TEXT,
          used_nonce TEXT,
          requested_ip_hash TEXT
        )`,
      ),
      env.DB.prepare(
        `CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_user
         ON password_reset_tokens (user_id, created_at DESC)`,
      ),
    ]).catch((error) => {
      passwordResetSchemaPromises.delete(env.DB);
      throw error;
    });
    passwordResetSchemaPromises.set(env.DB, pending);
  }
  return pending;
}

async function handleHealth(env) {
  const config = {
    database: Boolean(env?.DB),
    mercadoPago: Boolean(env?.MERCADOPAGO_ACCESS_TOKEN),
    webhookSecret: Boolean(env?.MERCADOPAGO_WEBHOOK_SECRET),
    adminPassword: Boolean(env?.ADMIN_PASSWORD),
    passwordRecovery: Boolean(
      env?.RESEND_API_KEY && env?.PASSWORD_RESET_FROM && env?.PUBLIC_BASE_URL,
    ),
  };
  let databaseReady = false;
  let schemaReady = false;
  if (config.database) {
    try {
      const ping = await env.DB.prepare("SELECT 1 AS ok").first();
      databaseReady = Number(ping?.ok) === 1;
      const table = await env.DB.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'users'",
      ).first();
      schemaReady = table?.name === "users";
    } catch {
      databaseReady = false;
    }
  }
  const ready = databaseReady && schemaReady;
  return jsonResponse(
    {
      success: ready,
      service: "fenix-tv-activacion",
      version: APP_VERSION,
      databaseReady,
      schemaReady,
      configuration: config,
      serverTime: nowIso(),
    },
    ready ? 200 : 503,
  );
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store, max-age=0",
      "X-Content-Type-Options": "nosniff",
      "X-Fenix-Version": APP_VERSION,
      ...extraHeaders,
    },
  });
}

function htmlResponse(body, nonce, status = 200) {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store, max-age=0",
      "Content-Security-Policy": `default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; connect-src 'self'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'`,
      "Referrer-Policy": "no-referrer",
      "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "X-Fenix-Version": APP_VERSION,
    },
  });
}

function redirectResponse(location, status = 302) {
  return new Response(null, {
    status,
    headers: { Location: location, "Cache-Control": "no-store" },
  });
}

async function readJson(request, maxBytes = MAX_JSON_BYTES) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > maxBytes) throw new HttpError(413, "La solicitud es demasiado grande.", "payload_too_large");
  const text = await request.text();
  if (new TextEncoder().encode(text).byteLength > maxBytes) {
    throw new HttpError(413, "La solicitud es demasiado grande.", "payload_too_large");
  }
  if (!text) return {};
  try {
    const parsed = JSON.parse(text);
    if (!parsed || Array.isArray(parsed) || typeof parsed !== "object") throw new Error("invalid object");
    return parsed;
  } catch {
    throw new HttpError(400, "El cuerpo JSON no es válido.", "invalid_json");
  }
}

function nowIso() {
  return new Date().toISOString();
}

function addDays(value, days) {
  return new Date(new Date(value).getTime() + days * 86_400_000).toISOString();
}

function addHours(value, hours) {
  return new Date(new Date(value).getTime() + hours * 3_600_000).toISOString();
}

function addMinutes(value, minutes) {
  return new Date(new Date(value).getTime() + minutes * 60_000).toISOString();
}

function randomToken(byteLength = 32) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

function base64UrlEncode(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlDecode(value) {
  const padded = String(value).replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function sha256Bytes(value) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(value))));
}

async function sha256Hex(value) {
  return bytesToHex(await sha256Bytes(value));
}

function constantTimeEqualBytes(left, right) {
  if (!(left instanceof Uint8Array) || !(right instanceof Uint8Array) || left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) difference |= left[index] ^ right[index];
  return difference === 0;
}

function constantTimeEqualText(left, right) {
  const encoder = new TextEncoder();
  return constantTimeEqualBytes(encoder.encode(String(left)), encoder.encode(String(right)));
}

async function createPasswordRecord(password, iterations = PASSWORD_ITERATIONS) {
  const saltBytes = new Uint8Array(16);
  crypto.getRandomValues(saltBytes);
  const hash = await derivePassword(password, saltBytes, iterations);
  return {
    hash: base64UrlEncode(hash),
    salt: base64UrlEncode(saltBytes),
    iterations,
  };
}

async function derivePassword(password, saltBytes, iterations) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
    keyMaterial,
    256,
  );
  return new Uint8Array(bits);
}

async function verifyPassword(password, user) {
  try {
    const salt = base64UrlDecode(user.password_salt);
    const expected = base64UrlDecode(user.password_hash);
    const actual = await derivePassword(password, salt, Number(user.password_iterations || PASSWORD_ITERATIONS));
    return constantTimeEqualBytes(expected, actual);
  } catch {
    return false;
  }
}

function normalizeEmail(value) {
  return String(value || "").trim().toLowerCase();
}

function validateEmail(email) {
  return email.length >= 5 && email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function validateNewPassword(password) {
  return typeof password === "string" && password.length >= 8 && password.length <= 128;
}

function normalizeDeviceHash(value) {
  const deviceHash = String(value || "").trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(deviceHash) ? deviceHash : "";
}

function normalizeTrialDeviceId(value) {
  const deviceId = String(value || "").trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(deviceId) ? deviceId : "";
}

function normalizeActivationCode(value) {
  const clean = String(value || "").toUpperCase().replace(/[^0-9A-F]/g, "").slice(0, 10);
  if (clean.length !== 10) return "";
  return `${clean.slice(0, 5)}-${clean.slice(5)}`;
}

function activationCodeForHash(deviceHash) {
  return `${deviceHash.slice(0, 5)}-${deviceHash.slice(5, 10)}`.toUpperCase();
}

function publicBaseUrl(request, env) {
  try {
    const configured = new URL(String(env.PUBLIC_BASE_URL || ""));
    if (configured.protocol === "https:") return configured.origin;
  } catch {
    // Use the current Worker origin when a public URL was not configured yet.
  }
  return new URL(request.url).origin;
}

function clientAddress(request) {
  return request.headers.get("CF-Connecting-IP") || request.headers.get("x-forwarded-for") || "unknown";
}

async function enforceRateLimit(env, request, scope, identity, limit, windowSeconds) {
  const fingerprint = await sha256Hex(`${scope}|${clientAddress(request)}|${String(identity || "")}`);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare(
    "SELECT window_started_at, request_count FROM rate_limits WHERE rate_key = ?",
  ).bind(fingerprint).first();

  if (!row || nowSeconds - Number(row.window_started_at) >= windowSeconds) {
    await env.DB.prepare(
      `INSERT INTO rate_limits (rate_key, window_started_at, request_count, updated_at)
       VALUES (?, ?, 1, ?)
       ON CONFLICT(rate_key) DO UPDATE SET window_started_at = excluded.window_started_at,
         request_count = 1, updated_at = excluded.updated_at`,
    ).bind(fingerprint, nowSeconds, nowIso()).run();
    return;
  }

  if (Number(row.request_count) >= limit) {
    throw new HttpError(429, "Demasiados intentos. Espera unos minutos.", "rate_limited");
  }
  await env.DB.prepare(
    "UPDATE rate_limits SET request_count = request_count + 1, updated_at = ? WHERE rate_key = ?",
  ).bind(nowIso(), fingerprint).run();
}

async function findUserByEmail(env, email) {
  return env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
}

async function findUserById(env, userId) {
  return env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(userId).first();
}

async function findSubscriptionByUser(env, userId) {
  return env.DB.prepare("SELECT * FROM subscriptions WHERE user_id = ?").bind(userId).first();
}

async function trialAccessForUser(env, userId) {
  await ensureTrialSchema(env);
  const claim = await env.DB.prepare(
    "SELECT user_id, started_at, expires_at FROM trial_claims WHERE user_id = ?",
  ).bind(userId).first();
  if (!claim) return { hasTrial: false, trialOnly: false, claim: null };

  const nonTrialGrant = await env.DB.prepare(
    `SELECT id FROM access_grants
     WHERE user_id = ? AND revoked_at IS NULL AND source_id NOT LIKE 'trial:%'
     LIMIT 1`,
  ).bind(userId).first();
  return { hasTrial: true, trialOnly: !nonTrialGrant, claim };
}

async function reserveTrialDevice(env, userId, deviceHash) {
  const trial = await trialAccessForUser(env, userId);
  if (!trial.trialOnly) return false;

  const now = nowIso();
  await env.DB.prepare(
    `INSERT OR IGNORE INTO trial_devices (device_hash, user_id, claimed_at)
     VALUES (?, ?, ?)`,
  ).bind(deviceHash, userId, now).run();
  const owner = await env.DB.prepare(
    "SELECT user_id FROM trial_devices WHERE device_hash = ?",
  ).bind(deviceHash).first();
  if (!owner || String(owner.user_id) !== String(userId)) {
    throw new HttpError(
      409,
      "Esta TV ya utilizó una prueba gratuita. Puedes activar una suscripción mensual para continuar.",
      "trial_device_used",
    );
  }
  return true;
}

async function createUser(env, email, password, source = "web") {
  const now = nowIso();
  const userId = crypto.randomUUID();
  const subscriptionId = crypto.randomUUID();
  const passwordRecord = await createPasswordRecord(password);
  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO users
       (id, email, password_hash, password_salt, password_iterations, profile_name, avatar_index, access_blocked, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?, ?)`,
    ).bind(
      userId,
      email,
      passwordRecord.hash,
      passwordRecord.salt,
      passwordRecord.iterations,
      source === "admin" ? "Fenix" : "Mi perfil",
      now,
      now,
    ),
    env.DB.prepare(
      `INSERT INTO subscriptions
       (id, user_id, provider, provider_status, status, created_at, updated_at)
       VALUES (?, ?, 'mercadopago', 'none', 'inactive', ?, ?)`,
    ).bind(subscriptionId, userId, now, now),
  ]);
  return findUserById(env, userId);
}

function deriveAccessState(user, subscription, at = new Date()) {
  if (Number(user?.access_blocked || 0) === 1) {
    return { status: "revoked", active: false, error: "Esta cuenta fue suspendida por el administrador." };
  }
  const expiresAt = subscription?.expires_at || "";
  const expiresTime = expiresAt ? Date.parse(expiresAt) : Number.NaN;
  if (Number.isFinite(expiresTime) && expiresTime > at.getTime()) {
    return { status: "active", active: true, error: "" };
  }

  const providerStatus = String(subscription?.provider_status || "none").toLowerCase();
  const localStatus = String(subscription?.status || "inactive").toLowerCase();
  if (["paused", "recycling", "waiting_for_gateway", "past_due"].includes(providerStatus) || localStatus === "past_due") {
    return { status: "past_due", active: false, error: "No se recibió el pago de la mensualidad de $35 MXN." };
  }
  if (["cancelled", "canceled"].includes(providerStatus) || localStatus === "canceled") {
    return { status: "canceled", active: false, error: "La suscripción fue cancelada. Vuelve a suscribirte en la web." };
  }
  if (expiresAt) {
    if (providerStatus === "trial") {
      return {
        status: "expired",
        active: false,
        error: "Tu prueba gratuita de 1 día terminó. Suscríbete para continuar.",
      };
    }
    return { status: "expired", active: false, error: "Tu acceso venció. Renueva la mensualidad de $35 MXN." };
  }
  return { status: "inactive", active: false, error: "La cuenta todavía no tiene un pago aprobado." };
}

function daysRemaining(expiresAt, at = new Date()) {
  const expiration = Date.parse(expiresAt || "");
  if (!Number.isFinite(expiration) || expiration <= at.getTime()) return 0;
  return Math.ceil((expiration - at.getTime()) / 86_400_000);
}

async function handleAccountRegister(request, env) {
  const body = await readJson(request);
  const email = normalizeEmail(body.email);
  const password = String(body.password || "");
  await enforceRateLimit(env, request, "register", email, 5, 900);
  if (!validateEmail(email)) throw new HttpError(400, "Escribe un correo válido.", "invalid_email");
  if (!validateNewPassword(password)) {
    throw new HttpError(400, "La contraseña debe tener entre 8 y 128 caracteres.", "invalid_password");
  }
  if (await findUserByEmail(env, email)) {
    throw new HttpError(409, "Este correo ya está registrado. Inicia sesión o renueva.", "account_exists");
  }
  const user = await createUser(env, email, password);
  return jsonResponse({ success: true, userId: user.id, email: user.email, status: "inactive" }, 201);
}

function trialCookie(deviceId) {
  return `fenix_trial_device=${encodeURIComponent(deviceId)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${TRIAL_COOKIE_MAX_AGE}`;
}


// Prueba gratuita de 7 dias: independiente de las pruebas web de 24 horas.
// Identidad por equipo + secreto generado por la app. No guarda perfiles ni correos.
const APP_DEVICE_TRIAL_DAYS = 7;
const APP_TRIAL_PLATFORMS = new Set(["android", "androidtv", "webos", "roku"]);
const APP_TRIAL_CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin"
};
const appDeviceTrialSchemaPromises = new WeakMap();

async function ensureAppDeviceTrialSchema(env) {
  let pending = appDeviceTrialSchemaPromises.get(env.DB);
  if (!pending) {
    pending = env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS app_device_trials (
         device_hash TEXT PRIMARY KEY,
         secret_hash TEXT NOT NULL,
         platform TEXT NOT NULL,
         started_at TEXT NOT NULL,
         expires_at TEXT NOT NULL,
         last_seen_at TEXT NOT NULL,
         revoked_at TEXT
       )`
    ).run().catch(error => {
      appDeviceTrialSchemaPromises.delete(env.DB);
      throw error;
    });
    appDeviceTrialSchemaPromises.set(env.DB, pending);
  }
  return pending;
}

function appTrialInputs(body, requirePlatform = false) {
  const deviceHash = normalizeDeviceHash(body.deviceHash);
  const trialSecret = String(body.trialSecret || "").toLowerCase().trim();
  const platform = String(body.platform || "").toLowerCase().trim();
  if (!deviceHash || !/^[a-f0-9]{64}$/.test(trialSecret)) {
    throw new HttpError(400, "Identificador de prueba no valido.", "invalid_trial_credentials");
  }
  if (requirePlatform && !APP_TRIAL_PLATFORMS.has(platform)) {
    throw new HttpError(400, "Plataforma no admitida.", "invalid_platform");
  }
  return { deviceHash, trialSecret, platform };
}

function appTrialResponse(record) {
  const now = Date.now();
  const remaining = Math.max(0, Date.parse(record.expires_at) - now);
  const active = !record.revoked_at && remaining > 0;
  return jsonResponse({
    success: true,
    trial: true,
    status: active ? "active" : (record.revoked_at ? "revoked" : "expired"),
    active,
    platform: record.platform,
    startedAt: record.started_at,
    expiresAt: record.expires_at,
    daysTotal: APP_DEVICE_TRIAL_DAYS,
    daysRemaining: active ? Math.ceil(remaining / 86400000) : 0,
    secondsRemaining: active ? Math.ceil(remaining / 1000) : 0,
    serverTime: new Date(now).toISOString()
  }, 200, APP_TRIAL_CORS);
}

async function handleAppTrialStart(request, env) {
  const body = await readJson(request);
  const { deviceHash, trialSecret, platform } = appTrialInputs(body, true);
  await enforceRateLimit(env, request, "app-trial-start-device", deviceHash, 12, 3600);
  await enforceRateLimit(env, request, "app-trial-start-ip", "start", 60, 3600);
  await ensureAppDeviceTrialSchema(env);
  const secretHash = await sha256Hex(trialSecret);
  const now = nowIso();
  const expiresAt = addDays(now, APP_DEVICE_TRIAL_DAYS);
  await env.DB.prepare(
    `INSERT OR IGNORE INTO app_device_trials
      (device_hash, secret_hash, platform, started_at, expires_at, last_seen_at)
      VALUES (?, ?, ?, ?, ?, ?)`
  ).bind(deviceHash, secretHash, platform, now, expiresAt, now).run();
  const record = await env.DB.prepare(
    "SELECT * FROM app_device_trials WHERE device_hash = ?"
  ).bind(deviceHash).first();
  if (!record || !constantTimeEqualText(secretHash, record.secret_hash)) {
    throw new HttpError(409, "Este dispositivo ya tiene una prueba registrada.", "trial_already_used");
  }
  // No se renueva: el primer started_at y expires_at permanecen sin cambios.
  if (!record.revoked_at) {
    await env.DB.prepare("UPDATE app_device_trials SET last_seen_at = ? WHERE device_hash = ?")
      .bind(now, deviceHash).run();
  }
  return appTrialResponse(record);
}

async function handleAppTrialStatus(request, env) {
  const body = await readJson(request);
  const { deviceHash, trialSecret } = appTrialInputs(body);
  await ensureAppDeviceTrialSchema(env);
  const secretHash = await sha256Hex(trialSecret);
  const record = await env.DB.prepare(
    "SELECT * FROM app_device_trials WHERE device_hash = ?"
  ).bind(deviceHash).first();
  if (!record || !constantTimeEqualText(secretHash, record.secret_hash)) {
    throw new HttpError(401, "La prueba no esta autorizada para este dispositivo.", "invalid_trial_credentials");
  }
  const result = appTrialResponse(record);
  if (!record.revoked_at && Date.parse(record.expires_at) > Date.now()) {
    await env.DB.prepare("UPDATE app_device_trials SET last_seen_at = ? WHERE device_hash = ?")
      .bind(nowIso(), deviceHash).run();
  }
  return result;
}

async function handleTrialStart(request, env) {
  enforceSameOrigin(request);
  const body = await readJson(request);
  const email = normalizeEmail(body.email);
  const password = String(body.password || "");
  const cookieDeviceId = normalizeTrialDeviceId(parseCookies(request).fenix_trial_device);
  const trialDeviceId = cookieDeviceId || normalizeTrialDeviceId(body.trialDeviceId);

  if (!validateEmail(email)) throw new HttpError(400, "Escribe un correo válido.", "invalid_email");
  if (!validateNewPassword(password)) {
    throw new HttpError(400, "La contraseña debe tener entre 8 y 128 caracteres.", "invalid_password");
  }
  if (!trialDeviceId) {
    throw new HttpError(400, "No fue posible identificar este dispositivo.", "invalid_trial_device");
  }

  await enforceRateLimit(env, request, "trial-device", trialDeviceId, 3, 86_400);
  await enforceRateLimit(env, request, "trial-ip", "free-trial", 6, 3_600);
  await ensureTrialSchema(env);

  const browserHash = await sha256Hex(trialDeviceId);
  const [usedDevice, existingUser] = await Promise.all([
    env.DB.prepare("SELECT user_id FROM trial_claims WHERE browser_hash = ?").bind(browserHash).first(),
    findUserByEmail(env, email),
  ]);
  if (usedDevice) {
    throw new HttpError(
      409,
      "Este dispositivo ya utilizó su prueba gratuita de 1 día.",
      "trial_device_used",
    );
  }
  if (existingUser) {
    throw new HttpError(
      409,
      "Este correo ya tiene una cuenta. Inicia sesión o continúa con la suscripción mensual.",
      "trial_account_exists",
    );
  }

  const now = nowIso();
  const expiresAt = addDays(now, TRIAL_DAYS);
  const userId = crypto.randomUUID();
  const subscriptionId = crypto.randomUUID();
  const grantId = crypto.randomUUID();
  const claimId = crypto.randomUUID();
  const passwordRecord = await createPasswordRecord(password);

  try {
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO users
         (id, email, password_hash, password_salt, password_iterations, profile_name, avatar_index,
          access_blocked, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, 'Mi perfil', 1, 0, ?, ?)`,
      ).bind(
        userId,
        email,
        passwordRecord.hash,
        passwordRecord.salt,
        passwordRecord.iterations,
        now,
        now,
      ),
      env.DB.prepare(
        `INSERT INTO subscriptions
         (id, user_id, provider, provider_status, status, starts_at, expires_at, created_at, updated_at)
         VALUES (?, ?, 'mercadopago', 'trial', 'active', ?, ?, ?, ?)`,
      ).bind(subscriptionId, userId, now, expiresAt, now, now),
      env.DB.prepare(
        `INSERT INTO access_grants
         (id, user_id, source_type, source_id, days, granted_at, note, created_at)
         VALUES (?, ?, 'manual', ?, ?, ?, 'Prueba gratuita automática de 1 día', ?)`,
      ).bind(grantId, userId, `trial:${claimId}`, TRIAL_DAYS, now, now),
      env.DB.prepare(
        `INSERT INTO trial_claims (id, user_id, browser_hash, started_at, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      ).bind(claimId, userId, browserHash, now, expiresAt, now),
    ]);
  } catch (error) {
    const [claimedDevice, claimedEmail] = await Promise.all([
      env.DB.prepare("SELECT user_id FROM trial_claims WHERE browser_hash = ?").bind(browserHash).first(),
      findUserByEmail(env, email),
    ]);
    if (claimedDevice) {
      throw new HttpError(409, "Este dispositivo ya utilizó su prueba gratuita de 1 día.", "trial_device_used");
    }
    if (claimedEmail) {
      throw new HttpError(409, "Este correo ya tiene una cuenta.", "trial_account_exists");
    }
    throw error;
  }

  return jsonResponse(
    {
      success: true,
      trial: true,
      status: "active",
      email,
      startsAt: now,
      expiresAt,
      hours: TRIAL_DAYS * 24,
      deviceLimit: DEVICE_LIMIT,
      message: "Tu cuenta quedó activa por 24 horas. Ya puedes iniciar sesión en tu Roku.",
    },
    201,
    { "Set-Cookie": trialCookie(trialDeviceId) },
  );
}

const PASSWORD_RESET_GENERIC_MESSAGE =
  "Si existe una cuenta con ese correo, recibirás un enlace para restablecer tu contraseña.";

function passwordResetEmailConfig(env, requirePublicUrl = true) {
  const apiKey = String(env.RESEND_API_KEY || "").trim();
  const from = String(env.PASSWORD_RESET_FROM || "").trim();
  let baseUrl = "";

  if (requirePublicUrl) {
    try {
      const configured = new URL(String(env.PUBLIC_BASE_URL || ""));
      if (configured.protocol === "https:") baseUrl = configured.origin;
    } catch {
      baseUrl = "";
    }
  }

  if (!apiKey || !from || (requirePublicUrl && !baseUrl)) {
    throw new HttpError(
      503,
      "La recuperación de contraseña aún no está configurada. Inténtalo más tarde.",
      "password_recovery_not_configured",
    );
  }
  return { apiKey, from, baseUrl };
}

function passwordResetUrl(baseUrl, token) {
  const url = new URL("/restablecer", baseUrl);
  url.searchParams.set("token", token);
  return url.toString();
}

function emailHtmlEscape(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[character]);
}

async function sendResendEmail(config, message, idempotencyKey) {
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${config.apiKey}`,
      "Content-Type": "application/json",
      "Idempotency-Key": idempotencyKey,
    },
    body: JSON.stringify({
      from: config.from,
      to: [message.to],
      subject: message.subject,
      html: message.html,
      text: message.text,
    }),
  });
  if (!response.ok) {
    const details = (await response.text()).slice(0, 240);
    console.error("Password recovery email provider error", response.status, details);
    throw new Error(`email_provider_${response.status}`);
  }
}

function passwordResetEmail(email, resetUrl) {
  const safeUrl = emailHtmlEscape(resetUrl);
  return {
    to: email,
    subject: "Restablece tu contraseña de Fénix TV",
    text:
      `Solicitaste cambiar tu contraseña de Fénix TV. Abre este enlace dentro de ${PASSWORD_RESET_MINUTES} minutos:\n\n` +
      `${resetUrl}\n\nSi no hiciste esta solicitud, ignora este mensaje.`,
    html: `<!doctype html><html lang="es"><body style="margin:0;background:#070b13;color:#f8faff;font-family:Arial,sans-serif;padding:28px"><table role="presentation" width="100%" cellspacing="0" cellpadding="0"><tr><td align="center"><table role="presentation" width="100%" style="max-width:560px;background:#111a2a;border:1px solid #33445f;border-radius:22px;padding:32px"><tr><td><div style="font-weight:900;letter-spacing:.12em;color:#70e6ff">◆ FÉNIX TV</div><h1 style="margin:26px 0 12px;font-size:28px;color:#fff">Crea una nueva contraseña</h1><p style="margin:0 0 24px;color:#b5c0d2;line-height:1.65">Recibimos una solicitud para recuperar tu cuenta. Este enlace funciona una sola vez y vence en ${PASSWORD_RESET_MINUTES} minutos.</p><a href="${safeUrl}" style="display:block;text-align:center;padding:15px 20px;border-radius:13px;background:#6258ed;color:#fff;text-decoration:none;font-weight:900">RESTABLECER CONTRASEÑA</a><p style="margin:24px 0 0;color:#8290a5;font-size:12px;line-height:1.55">Si tú no pediste este cambio, puedes ignorar el correo. Tu contraseña actual seguirá funcionando.</p></td></tr></table></td></tr></table></body></html>`,
  };
}

function passwordChangedEmail(email) {
  return {
    to: email,
    subject: "Tu contraseña de Fénix TV fue actualizada",
    text:
      "La contraseña de tu cuenta de Fénix TV fue actualizada correctamente. Cerramos las sesiones anteriores. Si no reconoces este cambio, comunícate con soporte de inmediato.",
    html: `<!doctype html><html lang="es"><body style="margin:0;background:#070b13;color:#f8faff;font-family:Arial,sans-serif;padding:28px"><table role="presentation" width="100%" cellspacing="0" cellpadding="0"><tr><td align="center"><table role="presentation" width="100%" style="max-width:560px;background:#111a2a;border:1px solid #33445f;border-radius:22px;padding:32px"><tr><td><div style="font-weight:900;letter-spacing:.12em;color:#70e6ff">◆ FÉNIX TV</div><h1 style="margin:26px 0 12px;font-size:28px;color:#fff">Contraseña actualizada</h1><p style="margin:0;color:#b5c0d2;line-height:1.65">Tu nueva contraseña ya está activa y cerramos las sesiones anteriores de tu cuenta. Si no reconoces este cambio, comunícate con soporte de inmediato.</p></td></tr></table></td></tr></table></body></html>`,
  };
}

function schedulePasswordEmail(ctx, task, failureMessage) {
  const guarded = task.catch((error) => {
    console.error(failureMessage, String(error?.message || error));
  });
  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(guarded);
    return null;
  }
  return guarded;
}

async function handlePasswordForgot(request, env, ctx) {
  enforceSameOrigin(request);
  const config = passwordResetEmailConfig(env, true);
  const body = await readJson(request);
  const email = normalizeEmail(body.email);
  if (!validateEmail(email)) {
    throw new HttpError(400, "Escribe un correo válido.", "invalid_email");
  }

  await enforceRateLimit(env, request, "password-forgot-email", email, 3, 3_600);
  await enforceRateLimit(env, request, "password-forgot-ip", "request", 10, 3_600);
  await ensurePasswordResetSchema(env);

  const rawToken = randomToken(32);
  const tokenHash = await sha256Hex(rawToken);
  const user = await findUserByEmail(env, email);
  if (!user) {
    return jsonResponse({ success: true, message: PASSWORD_RESET_GENERIC_MESSAGE });
  }

  const now = nowIso();
  const resetId = crypto.randomUUID();
  const expiresAt = addMinutes(now, PASSWORD_RESET_MINUTES);
  const ipHash = await sha256Hex(clientAddress(request));
  await env.DB.batch([
    env.DB.prepare(
      "DELETE FROM password_reset_tokens WHERE expires_at < ?",
    ).bind(addDays(now, -7)),
    env.DB.prepare(
      "UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
    ).bind(now, user.id),
    env.DB.prepare(
      `INSERT INTO password_reset_tokens
       (id, user_id, token_hash, created_at, expires_at, requested_ip_hash)
       VALUES (?, ?, ?, ?, ?, ?)`,
    ).bind(resetId, user.id, tokenHash, now, expiresAt, ipHash),
  ]);

  const delivery = sendResendEmail(
    config,
    passwordResetEmail(user.email, passwordResetUrl(config.baseUrl, rawToken)),
    `password-reset-${resetId}`,
  ).catch(async (error) => {
    await env.DB.prepare(
      "DELETE FROM password_reset_tokens WHERE id = ? AND used_at IS NULL",
    ).bind(resetId).run();
    throw error;
  });
  const pending = schedulePasswordEmail(ctx, delivery, "Password reset email could not be delivered");
  if (pending) await pending;

  return jsonResponse({ success: true, message: PASSWORD_RESET_GENERIC_MESSAGE });
}

async function handlePasswordReset(request, env, ctx) {
  enforceSameOrigin(request);
  const body = await readJson(request);
  const token = String(body.token || "").trim();
  const password = String(body.password || "");
  const passwordConfirmation = String(body.passwordConfirmation || "");

  if (!/^[A-Za-z0-9_-]{40,128}$/.test(token)) {
    throw new HttpError(400, "El enlace no es válido o ya venció.", "invalid_reset_token");
  }
  if (!validateNewPassword(password)) {
    throw new HttpError(400, "La contraseña debe tener entre 8 y 128 caracteres.", "invalid_password");
  }
  if (password !== passwordConfirmation) {
    throw new HttpError(400, "Las contraseñas no coinciden.", "password_mismatch");
  }

  await enforceRateLimit(env, request, "password-reset-ip", "reset", 10, 900);
  await enforceRateLimit(env, request, "password-reset-token", token, 5, 900);
  await ensurePasswordResetSchema(env);

  const tokenHash = await sha256Hex(token);
  const resetRow = await env.DB.prepare(
    `SELECT r.*, u.email FROM password_reset_tokens r
     JOIN users u ON u.id = r.user_id WHERE r.token_hash = ?`,
  ).bind(tokenHash).first();
  const now = nowIso();
  if (!resetRow || resetRow.used_at || Date.parse(resetRow.expires_at) <= Date.now()) {
    throw new HttpError(400, "El enlace no es válido o ya venció.", "invalid_reset_token");
  }

  const passwordRecord = await createPasswordRecord(password);
  const consumeNonce = randomToken(18);
  const results = await env.DB.batch([
    env.DB.prepare(
      `UPDATE password_reset_tokens SET used_at = ?, used_nonce = ?
       WHERE id = ? AND used_at IS NULL AND expires_at > ?`,
    ).bind(now, consumeNonce, resetRow.id, now),
    env.DB.prepare(
      `UPDATE users SET password_hash = ?, password_salt = ?, password_iterations = ?, updated_at = ?
       WHERE id = ? AND EXISTS (
         SELECT 1 FROM password_reset_tokens WHERE id = ? AND used_nonce = ?
       )`,
    ).bind(
      passwordRecord.hash,
      passwordRecord.salt,
      passwordRecord.iterations,
      now,
      resetRow.user_id,
      resetRow.id,
      consumeNonce,
    ),
    env.DB.prepare(
      `UPDATE password_reset_tokens SET used_at = ?
       WHERE user_id = ? AND id <> ? AND used_at IS NULL AND EXISTS (
         SELECT 1 FROM password_reset_tokens WHERE id = ? AND used_nonce = ?
       )`,
    ).bind(now, resetRow.user_id, resetRow.id, resetRow.id, consumeNonce),
    env.DB.prepare(
      `UPDATE sessions SET revoked_at = ?
       WHERE user_id = ? AND revoked_at IS NULL AND EXISTS (
         SELECT 1 FROM password_reset_tokens WHERE id = ? AND used_nonce = ?
       )`,
    ).bind(now, resetRow.user_id, resetRow.id, consumeNonce),
    env.DB.prepare(
      `UPDATE activation_codes SET claimed_user_id = NULL, updated_at = ?
       WHERE claimed_user_id = ? AND EXISTS (
         SELECT 1 FROM password_reset_tokens WHERE id = ? AND used_nonce = ?
       )`,
    ).bind(now, resetRow.user_id, resetRow.id, consumeNonce),
  ]);

  if (Number(results[0]?.meta?.changes || 0) !== 1 || Number(results[1]?.meta?.changes || 0) !== 1) {
    throw new HttpError(400, "El enlace no es válido o ya venció.", "invalid_reset_token");
  }

  try {
    const config = passwordResetEmailConfig(env, false);
    const pending = schedulePasswordEmail(
      ctx,
      sendResendEmail(config, passwordChangedEmail(resetRow.email), `password-changed-${resetRow.id}`),
      "Password change confirmation email could not be delivered",
    );
    if (pending) await pending;
  } catch (error) {
    console.error("Password change confirmation is not configured", String(error?.code || error?.message || error));
  }

  return jsonResponse(
    {
      success: true,
      message: "Tu contraseña fue actualizada. Inicia sesión nuevamente en tu panel y en tus dispositivos.",
    },
    200,
    { "Set-Cookie": customerCookie("", 0) },
  );
}

async function authenticateUser(env, email, password) {
  const user = await findUserByEmail(env, email);
  if (!user || !(await verifyPassword(password, user))) return null;
  return user;
}

async function linkDevice(env, userId, deviceHash, platform, appVersion) {
  const existing = await env.DB.prepare("SELECT * FROM devices WHERE device_hash = ?").bind(deviceHash).first();
  const countRow = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM devices WHERE user_id = ? AND revoked_at IS NULL AND device_hash <> ?",
  ).bind(userId, deviceHash).first();
  if (Number(countRow?.total || 0) >= DEVICE_LIMIT && (!existing || existing.user_id !== userId || existing.revoked_at)) {
    throw new HttpError(
      403,
      "Esta cuenta ya tiene una TV vinculada. Elimínala desde Mi cuenta para usar otra.",
      "device_limit",
    );
  }
  if (existing && existing.user_id !== userId && !existing.revoked_at) {
    throw new HttpError(409, "Esta TV ya está vinculada con otra cuenta.", "device_already_linked");
  }

  const now = nowIso();
  const deviceId = existing?.id || crypto.randomUUID();
  if (existing) {
    await env.DB.prepare(
      `UPDATE devices SET user_id = ?, platform = ?, app_version = ?, last_seen_at = ?, revoked_at = NULL
       WHERE id = ?`,
    ).bind(userId, platform, appVersion, now, deviceId).run();
  } else {
    await env.DB.prepare(
      `INSERT INTO devices
       (id, user_id, device_hash, platform, app_version, first_seen_at, last_seen_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).bind(deviceId, userId, deviceHash, platform, appVersion, now, now).run();
  }

  await env.DB.prepare(
    "UPDATE activation_codes SET claimed_user_id = ?, updated_at = ? WHERE device_hash = ?",
  ).bind(userId, now, deviceHash).run();
  return { id: deviceId };
}

async function createAccountSession(env, userId, deviceId) {
  const token = randomToken(36);
  const tokenHash = await sha256Hex(token);
  const now = nowIso();
  await env.DB.batch([
    env.DB.prepare("UPDATE sessions SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL").bind(now, deviceId),
    env.DB.prepare(
      `INSERT INTO sessions
       (id, user_id, device_id, token_hash, created_at, expires_at, last_seen_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).bind(crypto.randomUUID(), userId, deviceId, tokenHash, now, addDays(now, SESSION_DAYS), now),
  ]);
  return token;
}

async function activeDeviceCount(env, userId) {
  const row = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM devices WHERE user_id = ? AND revoked_at IS NULL",
  ).bind(userId).first();
  return Number(row?.total || 0);
}

async function handleAccountLogin(request, env) {
  const body = await readJson(request);
  const email = normalizeEmail(body.email);
  const password = String(body.password || "");
  const deviceHash = normalizeDeviceHash(body.deviceHash);
  const platform = String(body.platform || "roku").slice(0, 24);
  const appVersion = String(body.appVersion || "").slice(0, 32);
  await enforceRateLimit(env, request, "login", email, 8, 900);
  if (!validateEmail(email) || !password) {
    throw new HttpError(401, "Correo o contraseña incorrectos.", "invalid_credentials");
  }
  if (!deviceHash) throw new HttpError(400, "El identificador de esta TV no es válido.", "invalid_device");
  const user = await authenticateUser(env, email, password);
  if (!user) throw new HttpError(401, "Correo o contraseña incorrectos.", "invalid_credentials");

  const subscription = await findSubscriptionByUser(env, user.id);
  const access = deriveAccessState(user, subscription);
  let device;
  try {
    if (access.active) await reserveTrialDevice(env, user.id, deviceHash);
    device = await linkDevice(env, user.id, deviceHash, platform, appVersion);
  } catch (error) {
    if (error instanceof HttpError && error.code === "device_limit") {
      return jsonResponse({ success: false, status: "device_limit", error: error.message }, 200);
    }
    throw error;
  }

  if (!access.active) {
    return jsonResponse({
      success: false,
      status: access.status,
      email: user.email,
      expiresAt: subscription?.expires_at || "",
      deviceLimit: DEVICE_LIMIT,
      devicesUsed: await activeDeviceCount(env, user.id),
      error: access.error,
    });
  }

  const sessionToken = await createAccountSession(env, user.id, device.id);
  return jsonResponse({
    success: true,
    status: "active",
    email: user.email,
    expiresAt: subscription.expires_at,
    daysRemaining: daysRemaining(subscription.expires_at),
    sessionToken,
    deviceLimit: DEVICE_LIMIT,
    devicesUsed: await activeDeviceCount(env, user.id),
  });
}

// FÉNIX TV - cierre de sesión del dispositivo autenticado.
// Mantiene intactas cuentas, pagos, suscripciones y perfiles.
async function handleAccountLogout(request, env) {
  const body = await readJson(request);
  const token = String(body.sessionToken || "");
  const deviceHash = normalizeDeviceHash(body.deviceHash);

  if (token.length < 24 || !deviceHash) {
    throw new HttpError(401, "La sesión no es válida.", "invalid_session");
  }

  const tokenHash = await sha256Hex(token);
  const session = await env.DB.prepare(
    `SELECT s.id AS session_id, s.user_id,
            s.revoked_at AS session_revoked_at,
            s.expires_at AS session_expires_at,
            d.id AS device_id, d.device_hash,
            d.revoked_at AS device_revoked_at
       FROM sessions s
       JOIN devices d ON d.id = s.device_id
      WHERE s.token_hash = ?`
  ).bind(tokenHash).first();

  if (!session || session.device_hash !== deviceHash) {
    throw new HttpError(401, "La sesión no pertenece a este dispositivo.", "invalid_session");
  }

  // Respuesta repetible si la primera confirmación se perdió.
  if (session.session_revoked_at && session.device_revoked_at) {
    return jsonResponse({
      success: true,
      status: "logged_out",
      revoked: true,
      devicesUsed: await activeDeviceCount(env, session.user_id),
      deviceLimit: DEVICE_LIMIT
    });
  }

  if (
    session.session_revoked_at ||
    session.device_revoked_at ||
    Date.parse(session.session_expires_at) <= Date.now()
  ) {
    throw new HttpError(401, "Esta sesión ya no está activa.", "invalid_session");
  }

  // Revoca únicamente este equipo y las sesiones vinculadas a él.
  await revokeDeviceAccess(env, {
    id: session.device_id,
    device_hash: session.device_hash
  });

  return jsonResponse({
    success: true,
    status: "logged_out",
    revoked: true,
    devicesUsed: await activeDeviceCount(env, session.user_id),
    deviceLimit: DEVICE_LIMIT
  });
}

async function handleAccountStatus(request, env) {
  const body = await readJson(request);
  const token = String(body.sessionToken || "");
  const deviceHash = normalizeDeviceHash(body.deviceHash);
  if (token.length < 24 || !deviceHash) {
    throw new HttpError(401, "La sesión guardada no es válida.", "invalid_session");
  }
  const tokenHash = await sha256Hex(token);
  const session = await env.DB.prepare(
    `SELECT s.*, d.device_hash, d.revoked_at AS device_revoked_at
     FROM sessions s JOIN devices d ON d.id = s.device_id
     WHERE s.token_hash = ?`,
  ).bind(tokenHash).first();
  if (
    !session ||
    session.revoked_at ||
    session.device_revoked_at ||
    session.device_hash !== deviceHash ||
    Date.parse(session.expires_at) <= Date.now()
  ) {
    throw new HttpError(401, "La sesión guardada ya no es válida.", "invalid_session");
  }

  const now = nowIso();
  await env.DB.batch([
    env.DB.prepare("UPDATE sessions SET last_seen_at = ? WHERE id = ?").bind(now, session.id),
    env.DB.prepare("UPDATE devices SET last_seen_at = ?, app_version = ? WHERE id = ?").bind(
      now,
      String(body.appVersion || "").slice(0, 32),
      session.device_id,
    ),
    env.DB.prepare(
      "UPDATE activation_codes SET claimed_user_id = NULL, updated_at = ? WHERE device_hash = ? AND claimed_user_id = ?",
    ).bind(now, deviceHash, session.user_id),
  ]);
  const user = await findUserById(env, session.user_id);
  const subscription = await findSubscriptionByUser(env, session.user_id);
  const access = deriveAccessState(user, subscription);
  return jsonResponse({
    success: true,
    status: access.status,
    email: user.email,
    expiresAt: subscription?.expires_at || "",
    daysRemaining: daysRemaining(subscription?.expires_at),
    deviceLimit: DEVICE_LIMIT,
    devicesUsed: await activeDeviceCount(env, user.id),
    error: access.error,
  });
}

function accountHandoffReady(codeRow, userId) {
  if (!codeRow || String(codeRow.claimed_user_id || "") !== String(userId || "")) return false;
  const claimedAt = Date.parse(String(codeRow.updated_at || ""));
  if (!Number.isFinite(claimedAt)) return false;
  return claimedAt >= Date.now() - ACCOUNT_HANDOFF_MINUTES * 60_000;
}

async function handleAccountExchange(request, env) {
  const body = await readJson(request);
  const deviceHash = normalizeDeviceHash(body.deviceHash);
  if (!deviceHash) throw new HttpError(400, "El identificador de esta TV no es válido.", "invalid_device");
  await enforceRateLimit(env, request, "account-exchange", deviceHash, 20, 300);

  const device = await env.DB.prepare(
    `SELECT d.*, a.claimed_user_id, a.updated_at AS claim_updated_at
     FROM devices d LEFT JOIN activation_codes a ON a.device_hash = d.device_hash
     WHERE d.device_hash = ?`,
  ).bind(deviceHash).first();

  if (!device || device.revoked_at) {
    throw new HttpError(403, "Esta TV no tiene una activación válida.", "device_not_active");
  }

  const handoffRow = { claimed_user_id: device.claimed_user_id, updated_at: device.claim_updated_at };
  if (!accountHandoffReady(handoffRow, device.user_id)) {
    throw new HttpError(409, "No hay una vinculación de cuenta pendiente para esta TV.", "handoff_not_ready");
  }

  const user = await findUserById(env, device.user_id);
  const subscription = await findSubscriptionByUser(env, device.user_id);
  const access = deriveAccessState(user, subscription);
  if (!access.active) {
    throw new HttpError(403, access.error || "La cuenta no tiene acceso activo.", "account_inactive");
  }

  // El marcador de activación no se consume aquí. Se elimina únicamente cuando
  // la Roku usa con éxito la sesión en /api/account/status o /api/account/sync.
  // Así, si la respuesta se pierde por red, la TV puede repetir el intercambio.
  const sessionToken = await createAccountSession(env, user.id, device.id);
  return jsonResponse({
    success: true,
    status: "active",
    email: user.email,
    expiresAt: subscription?.expires_at || "",
    daysRemaining: daysRemaining(subscription?.expires_at),
    sessionToken,
    deviceLimit: DEVICE_LIMIT,
    devicesUsed: await activeDeviceCount(env, user.id),
  });
}

const ACCOUNT_STATE_SECTIONS = [
  "FenixProfile",
  "FenixProfile2",
  "FenixProfile3",
  "FenixFavorites",
  "FenixContinue",
  "PlaybackProgress",
];

function emptyAccountState() {
  return Object.fromEntries(ACCOUNT_STATE_SECTIONS.map((section) => [section, {}]));
}

function normalizeAccountState(value) {
  const normalized = emptyAccountState();
  if (!value || Array.isArray(value) || typeof value !== "object") return normalized;

  for (const sectionName of ACCOUNT_STATE_SECTIONS) {
    const source = value[sectionName];
    if (!source || Array.isArray(source) || typeof source !== "object") continue;
    let accepted = 0;
    for (const [rawKey, rawValue] of Object.entries(source)) {
      if (accepted >= 250) break;
      const key = String(rawKey || "");
      if (!key || key.length > 256 || typeof rawValue !== "string") continue;
      if (new TextEncoder().encode(rawValue).byteLength > 8192) continue;
      normalized[sectionName][key] = rawValue;
      accepted += 1;
    }
  }
  return normalized;
}

function accountStateHasData(state) {
  return ACCOUNT_STATE_SECTIONS.some((sectionName) => Object.keys(state?.[sectionName] || {}).length > 0);
}

function parseStoredAccountState(payloadJson) {
  try {
    return normalizeAccountState(JSON.parse(String(payloadJson || "{}")));
  } catch {
    return emptyAccountState();
  }
}

async function requireAccountSyncSession(body, env) {
  const token = String(body.sessionToken || "");
  const deviceHash = normalizeDeviceHash(body.deviceHash);
  if (token.length < 24 || !deviceHash) {
    throw new HttpError(401, "La sesión guardada no es válida.", "invalid_session");
  }

  const tokenHash = await sha256Hex(token);
  const session = await env.DB.prepare(
    `SELECT s.*, d.device_hash, d.revoked_at AS device_revoked_at
     FROM sessions s JOIN devices d ON d.id = s.device_id
     WHERE s.token_hash = ?`,
  ).bind(tokenHash).first();

  if (
    !session ||
    session.revoked_at ||
    session.device_revoked_at ||
    session.device_hash !== deviceHash ||
    Date.parse(session.expires_at) <= Date.now()
  ) {
    throw new HttpError(401, "La sesión guardada ya no es válida.", "invalid_session");
  }

  const user = await findUserById(env, session.user_id);
  const subscription = await findSubscriptionByUser(env, session.user_id);
  const access = deriveAccessState(user, subscription);
  if (!access.active) {
    throw new HttpError(403, access.error || "La cuenta no tiene acceso activo.", "account_inactive");
  }

  const now = nowIso();
  await env.DB.batch([
    env.DB.prepare("UPDATE sessions SET last_seen_at = ? WHERE id = ?").bind(now, session.id),
    env.DB.prepare("UPDATE devices SET last_seen_at = ?, app_version = ? WHERE id = ?").bind(
      now,
      String(body.appVersion || "").slice(0, 32),
      session.device_id,
    ),
    env.DB.prepare(
      "UPDATE activation_codes SET claimed_user_id = NULL, updated_at = ? WHERE device_hash = ? AND claimed_user_id = ?",
    ).bind(now, deviceHash, session.user_id),
  ]);

  return { session, user, subscription };
}

async function handleAccountDataSync(request, env) {
  const body = await readJson(request, 64 * 1024);
  const mode = String(body.mode || "bootstrap").toLowerCase() === "push" ? "push" : "bootstrap";
  const auth = await requireAccountSyncSession(body, env);
  const state = normalizeAccountState(body.state);
  const payloadJson = JSON.stringify(state);
  if (new TextEncoder().encode(payloadJson).byteLength > 48 * 1024) {
    throw new HttpError(413, "Los datos guardados de la cuenta son demasiado grandes.", "account_state_too_large");
  }

  const current = await env.DB.prepare(
    "SELECT payload_json, revision, updated_at FROM account_state WHERE user_id = ?",
  ).bind(auth.user.id).first();

  if (mode === "push") {
    if (current && String(current.payload_json || "") === payloadJson) {
      return jsonResponse({
        success: true,
        direction: "unchanged",
        revision: Number(current.revision || 0),
        updatedAt: current.updated_at || "",
      });
    }

    const revision = current ? Number(current.revision || 0) + 1 : 1;
    const updatedAt = nowIso();
    await env.DB.prepare(
      `INSERT INTO account_state (user_id, payload_json, revision, updated_at, updated_by_device_id)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         payload_json = excluded.payload_json,
         revision = excluded.revision,
         updated_at = excluded.updated_at,
         updated_by_device_id = excluded.updated_by_device_id`,
    ).bind(auth.user.id, payloadJson, revision, updatedAt, auth.session.device_id).run();

    return jsonResponse({ success: true, direction: "uploaded", revision, updatedAt });
  }

  if (current) {
    return jsonResponse({
      success: true,
      direction: "downloaded",
      state: parseStoredAccountState(current.payload_json),
      revision: Number(current.revision || 0),
      updatedAt: current.updated_at || "",
    });
  }

  const allowMigration = body.allowMigration !== false;
  if (allowMigration && accountStateHasData(state)) {
    const updatedAt = nowIso();
    await env.DB.prepare(
      `INSERT INTO account_state (user_id, payload_json, revision, updated_at, updated_by_device_id)
       VALUES (?, ?, 1, ?, ?)`,
    ).bind(auth.user.id, payloadJson, updatedAt, auth.session.device_id).run();
    return jsonResponse({ success: true, direction: "uploaded", state, revision: 1, updatedAt });
  }

  return jsonResponse({ success: true, direction: "empty", state: emptyAccountState(), revision: 0, updatedAt: "" });
}

async function registerActivationCode(env, deviceHash) {
  const code = activationCodeForHash(deviceHash);
  const now = nowIso();
  await env.DB.prepare(
    `INSERT INTO activation_codes (device_hash, activation_code, created_at, updated_at)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(device_hash) DO UPDATE SET activation_code = excluded.activation_code, updated_at = excluded.updated_at`,
  ).bind(deviceHash, code, now, now).run();
  return code;
}

async function activationState(env, deviceHash) {
  const codeRow = await env.DB.prepare(
    "SELECT * FROM activation_codes WHERE device_hash = ?",
  ).bind(deviceHash).first();
  const device = await env.DB.prepare(
    "SELECT * FROM devices WHERE device_hash = ?",
  ).bind(deviceHash).first();
  if (!device) {
    return {
      status: codeRow ? "pending" : "unknown",
      registered: Boolean(codeRow),
      activationCode: codeRow?.activation_code || activationCodeForHash(deviceHash),
      expiresAt: "",
      accountReady: false,
    };
  }
  if (device.revoked_at) {
    return { status: "revoked", registered: true, activationCode: codeRow?.activation_code || "", expiresAt: "", accountReady: false };
  }
  const user = await findUserById(env, device.user_id);
  const subscription = await findSubscriptionByUser(env, device.user_id);
  const access = deriveAccessState(user, subscription);
  return {
    status: access.status,
    registered: true,
    activationCode: codeRow?.activation_code || activationCodeForHash(deviceHash),
    expiresAt: subscription?.expires_at || "",
    accountReady: Boolean(access.active && accountHandoffReady(codeRow, device.user_id)),
  };
}

async function handleDeviceRegister(request, env) {
  const body = await readJson(request);
  const deviceHash = normalizeDeviceHash(body.deviceHash);
  if (!deviceHash) throw new HttpError(400, "El identificador de esta TV no es válido.", "invalid_device");
  await enforceRateLimit(env, request, "device-register", deviceHash, 20, 300);
  await registerActivationCode(env, deviceHash);
  const state = await activationState(env, deviceHash);
  return jsonResponse({ success: true, ...state, serverTime: nowIso() });
}

async function handleDeviceStatus(request, env) {
  const body = await readJson(request);
  const deviceHash = normalizeDeviceHash(body.deviceHash);
  if (!deviceHash) throw new HttpError(400, "El identificador de esta TV no es válido.", "invalid_device");
  await enforceRateLimit(env, request, "device-status", deviceHash, 90, 300);
  const state = await activationState(env, deviceHash);
  return jsonResponse({ success: true, ...state, serverTime: nowIso() });
}

async function handleDeviceClaim(request, env) {
  const body = await readJson(request);
  const email = normalizeEmail(body.email);
  const password = String(body.password || "");
  const activationCode = normalizeActivationCode(body.activationCode);
  await enforceRateLimit(env, request, "device-claim", `${email}|${activationCode}`, 8, 900);
  if (!activationCode) throw new HttpError(400, "El código de activación no es válido.", "invalid_code");
  const user = await authenticateUser(env, email, password);
  if (!user) throw new HttpError(401, "Correo o contraseña incorrectos.", "invalid_credentials");
  const codeRow = await env.DB.prepare(
    "SELECT * FROM activation_codes WHERE activation_code = ?",
  ).bind(activationCode).first();
  if (!codeRow) throw new HttpError(404, "Ese código no está registrado. Actualiza la pantalla de la TV.", "code_not_found");

  const subscription = await findSubscriptionByUser(env, user.id);
  const access = deriveAccessState(user, subscription);
  if (access.active) await reserveTrialDevice(env, user.id, codeRow.device_hash);
  await linkDevice(env, user.id, codeRow.device_hash, "roku", "code-claim");
  return jsonResponse({
    success: true,
    status: access.status,
    activationCode,
    expiresAt: subscription?.expires_at || "",
    error: access.error,
  });
}

async function mercadoPagoRequest(env, path, options = {}) {
  if (!env.MERCADOPAGO_ACCESS_TOKEN) {
    throw new HttpError(503, "Falta configurar MERCADOPAGO_ACCESS_TOKEN.", "payment_not_configured");
  }
  const apiBase = String(env.MERCADOPAGO_API_BASE || "https://api.mercadopago.com").replace(/\/+$/, "");
  const headers = {
    Accept: "application/json",
    Authorization: `Bearer ${env.MERCADOPAGO_ACCESS_TOKEN}`,
  };
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (options.idempotencyKey) headers["X-Idempotency-Key"] = options.idempotencyKey;
  const response = await fetch(`${apiBase}${path}`, {
    method: options.method || "GET",
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  const responseText = await response.text();
  let data = {};
  if (responseText) {
    try {
      data = JSON.parse(responseText);
    } catch {
      data = { message: responseText.slice(0, 300) };
    }
  }
  if (!response.ok) {
    const providerMessage = String(data?.message || data?.error || "Error del proveedor de pago").slice(0, 300);
    console.error("Mercado Pago API error", response.status, providerMessage);
    throw new HttpError(502, "Mercado Pago no pudo iniciar o verificar el cobro.", "payment_provider_error");
  }
  return data;
}

async function handleActivationStatus(request, env) {
  const body = await readJson(request);
  const code = normalizeActivationCode(body.activationCode);
  if (!code) throw new HttpError(400, "El código de la TV no es válido.", "invalid_code");
  await enforceRateLimit(env, request, "activation-status", code, 400, 600);
  const codeRow = await env.DB.prepare("SELECT * FROM activation_codes WHERE activation_code = ?").bind(code).first();
  if (!codeRow) return jsonResponse({ success: true, status: "unknown" });
  const state = await activationState(env, codeRow.device_hash);
  return jsonResponse({ success: true, status: state.status });
}

async function handleBillingSubscribe(request, env) {
  const body = await readJson(request);
  const email = normalizeEmail(body.email);
  const password = String(body.password || "");
  await enforceRateLimit(env, request, "subscribe", email, 5, 900);
  if (!validateEmail(email)) throw new HttpError(400, "Escribe un correo válido.", "invalid_email");
  if (!validateNewPassword(password)) {
    throw new HttpError(400, "La contraseña debe tener entre 8 y 128 caracteres.", "invalid_password");
  }

  let codeRow = null;
  if (body.activationCode) {
    const activationCode = normalizeActivationCode(body.activationCode);
    if (!activationCode) throw new HttpError(400, "El código de la TV no es válido.", "invalid_code");
    codeRow = await env.DB.prepare("SELECT * FROM activation_codes WHERE activation_code = ?").bind(activationCode).first();
    if (!codeRow) throw new HttpError(404, "Ese código no está registrado. Actualiza la pantalla de la TV.", "code_not_found");
  }

  let user = await findUserByEmail(env, email);
  let created = false;
  if (user) {
    if (!(await verifyPassword(password, user))) {
      throw new HttpError(401, "La contraseña de esa cuenta no es correcta.", "invalid_credentials");
    }
  } else {
    user = await createUser(env, email, password);
    created = true;
  }
  if (Number(user.access_blocked) === 1) {
    throw new HttpError(403, "Esta cuenta fue suspendida. Comunícate con Fénix TV.", "account_blocked");
  }
  // la TV queda vinculada a la cuenta desde ahora; entra sola cuando se acredita el cobro
  if (codeRow) await linkDevice(env, user.id, codeRow.device_hash, "roku", "code-claim");

  const subscription = await findSubscriptionByUser(env, user.id);
  const access = deriveAccessState(user, subscription);
  const trial = access.active ? await trialAccessForUser(env, user.id) : { trialOnly: false };
  if (access.active && !trial.trialOnly) {
    return jsonResponse({
      success: true,
      alreadyActive: true,
      status: "active",
      email: user.email,
      expiresAt: subscription.expires_at,
      daysRemaining: daysRemaining(subscription.expires_at),
      message: "Tu cuenta ya está activa. Puedes iniciar sesión en la TV.",
    });
  }

  const providerStatus = String(subscription?.provider_status || "none").toLowerCase();
  if (providerStatus === "pending" && subscription?.init_point) {
    return jsonResponse({
      success: true,
      created,
      status: "pending",
      checkoutUrl: subscription.init_point,
      message: "Continúa el registro seguro en Mercado Pago.",
    });
  }
  if (providerStatus === "authorized") {
    return jsonResponse({
      success: true,
      created,
      status: "processing",
      message: "Mercado Pago está procesando el primer cobro. La TV se activará automáticamente al aprobarse.",
    });
  }

  const baseUrl = publicBaseUrl(request, env);
  const externalReference = `fenix-user:${user.id}`;
  const preapproval = await mercadoPagoRequest(env, "/preapproval", {
    method: "POST",
    idempotencyKey: crypto.randomUUID(),
    body: {
      reason: `${APP_NAME} - acceso mensual`,
      external_reference: externalReference,
      payer_email: user.email,
      auto_recurring: {
        frequency: 1,
        frequency_type: "months",
        transaction_amount: PRICE_MXN,
        currency_id: "MXN",
      },
      back_url: `${baseUrl}/activar?resultado=mercadopago${codeRow ? "&codigo=" + encodeURIComponent(codeRow.activation_code) : ""}`,
      status: "pending",
    },
  });
  const checkoutUrl = String(preapproval.init_point || preapproval.sandbox_init_point || "");
  if (!preapproval.id || !checkoutUrl.startsWith("https://")) {
    throw new HttpError(502, "Mercado Pago no devolvió un enlace de suscripción válido.", "invalid_checkout_url");
  }

  const now = nowIso();
  await env.DB.prepare(
    `UPDATE subscriptions SET provider_subscription_id = ?, provider_status = ?, status = 'pending',
       init_point = ?, updated_at = ? WHERE user_id = ?`,
  ).bind(String(preapproval.id), String(preapproval.status || "pending"), checkoutUrl, now, user.id).run();
  return jsonResponse({
    success: true,
    created,
    status: "pending",
    checkoutUrl,
    message: "Continúa el registro seguro en Mercado Pago.",
  });
}

function parseSignatureHeader(value) {
  const parts = {};
  for (const piece of String(value || "").split(",")) {
    const separator = piece.indexOf("=");
    if (separator > 0) parts[piece.slice(0, separator).trim()] = piece.slice(separator + 1).trim();
  }
  return parts;
}

async function hmacSha256Hex(secret, value) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return bytesToHex(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value))));
}

async function verifyMercadoPagoSignature(request, body, env) {
  const secret = String(env.MERCADOPAGO_WEBHOOK_SECRET || "");
  if (!secret) throw new HttpError(503, "Falta configurar la firma del webhook.", "webhook_not_configured");
  const signature = parseSignatureHeader(request.headers.get("x-signature"));
  if (!signature.ts || !signature.v1 || !/^[a-f0-9]{64}$/i.test(signature.v1)) {
    throw new HttpError(401, "Firma de webhook no válida.", "invalid_webhook_signature");
  }
  const url = new URL(request.url);
  const rawDataId =
    url.searchParams.get("data.id") ||
    url.searchParams.get("data_id") ||
    url.searchParams.get("id") ||
    body?.data?.id ||
    "";
  const dataId = String(rawDataId).toLowerCase();
  const requestId = String(request.headers.get("x-request-id") || "");
  let manifest = "";
  if (dataId) manifest += `id:${dataId};`;
  if (requestId) manifest += `request-id:${requestId};`;
  manifest += `ts:${signature.ts};`;
  const expected = await hmacSha256Hex(secret, manifest);
  if (!constantTimeEqualText(expected.toLowerCase(), signature.v1.toLowerCase())) {
    throw new HttpError(401, "Firma de webhook no válida.", "invalid_webhook_signature");
  }
  return { dataId, requestId };
}

function parseExternalUserId(reference) {
  const match = /^fenix-user:([0-9a-f-]{36})$/i.exec(String(reference || ""));
  return match ? match[1] : "";
}

async function resolveProviderUser(env, resource) {
  const directUserId =
    parseExternalUserId(resource?.external_reference) ||
    parseExternalUserId(resource?.metadata?.external_reference) ||
    String(resource?.metadata?.fenix_user_id || "");
  if (directUserId) {
    const user = await findUserById(env, directUserId);
    if (user) return user;
  }
  const preapprovalId = String(
    resource?.preapproval_id || resource?.subscription_id || resource?.metadata?.preapproval_id || "",
  );
  if (preapprovalId) {
    const row = await env.DB.prepare(
      `SELECT u.* FROM users u JOIN subscriptions s ON s.user_id = u.id
       WHERE s.provider_subscription_id = ?`,
    ).bind(preapprovalId).first();
    if (row) return row;
  }
  return null;
}

function normalizedProviderStatus(value) {
  return String(value || "unknown").trim().toLowerCase().replace(/\s+/g, "_").slice(0, 64);
}

async function recalculateAccess(env, userId) {
  const grantsResult = await env.DB.prepare(
    `SELECT * FROM access_grants WHERE user_id = ? AND revoked_at IS NULL
     ORDER BY granted_at ASC, created_at ASC, id ASC`,
  ).bind(userId).all();
  const grants = grantsResult.results || [];
  let cursor = null;
  let startsAt = null;
  for (const grant of grants) {
    const grantTime = Date.parse(grant.granted_at);
    if (!Number.isFinite(grantTime)) continue;
    const baseTime = cursor === null ? grantTime : Math.max(cursor, grantTime);
    if (startsAt === null) startsAt = new Date(baseTime).toISOString();
    cursor = baseTime + Number(grant.days) * 86_400_000;
  }

  const subscription = await findSubscriptionByUser(env, userId);
  const expiresAt = cursor === null ? null : new Date(cursor).toISOString();
  let status = "inactive";
  if (expiresAt && cursor > Date.now()) status = "active";
  else if (["cancelled", "canceled"].includes(normalizedProviderStatus(subscription?.provider_status))) status = "canceled";
  else if (expiresAt) status = "expired";
  else if (["paused", "recycling", "waiting_for_gateway"].includes(normalizedProviderStatus(subscription?.provider_status))) {
    status = "past_due";
  }
  await env.DB.prepare(
    "UPDATE subscriptions SET starts_at = ?, expires_at = ?, status = ?, updated_at = ? WHERE user_id = ?",
  ).bind(startsAt, expiresAt, status, nowIso(), userId).run();
  return { startsAt, expiresAt, status };
}

async function processSubscriptionResource(env, resource) {
  const user = await resolveProviderUser(env, resource);
  if (!user) return { ignored: true, reason: "unknown_user" };
  const providerId = String(resource.id || resource.preapproval_id || "");
  const providerStatus = normalizedProviderStatus(resource.status);
  const current = await findSubscriptionByUser(env, user.id);
  const currentAccess = deriveAccessState(user, current);
  let localStatus = currentAccess.active ? "active" : "pending";
  if (["cancelled", "canceled"].includes(providerStatus) && !currentAccess.active) localStatus = "canceled";
  if (["paused", "recycling", "waiting_for_gateway"].includes(providerStatus) && !currentAccess.active) {
    localStatus = "past_due";
  }
  const nextPaymentAt = resource?.auto_recurring?.next_payment_date || resource?.next_payment_date || null;
  const canceledAt = ["cancelled", "canceled"].includes(providerStatus) ? nowIso() : null;
  await env.DB.prepare(
    `UPDATE subscriptions SET provider_subscription_id = COALESCE(?, provider_subscription_id),
       provider_status = ?, status = ?, init_point = COALESCE(?, init_point), next_payment_at = ?,
       canceled_at = COALESCE(?, canceled_at), updated_at = ? WHERE user_id = ?`,
  ).bind(
    providerId || null,
    providerStatus,
    localStatus,
    resource.init_point || resource.sandbox_init_point || null,
    nextPaymentAt,
    canceledAt,
    nowIso(),
    user.id,
  ).run();
  return { userId: user.id, providerStatus, localStatus };
}

async function processPaymentResource(env, payment, authorizedPaymentId = null) {
  const user = await resolveProviderUser(env, payment);
  if (!user) return { ignored: true, reason: "unknown_user" };
  const subscription = await findSubscriptionByUser(env, user.id);
  const paymentId = String(payment.id || payment.payment_id || "");
  if (!paymentId) return { ignored: true, reason: "missing_payment_id" };
  const paymentStatus = normalizedProviderStatus(payment.status || payment.payment?.status);
  const amount = Number(payment.transaction_amount ?? payment.amount ?? payment.payment?.transaction_amount ?? 0);
  const amountCents = Math.round(amount * 100);
  const currency = String(payment.currency_id || payment.currency || payment.payment?.currency_id || "MXN").toUpperCase();
  const approvedAt = payment.date_approved || payment.payment?.date_approved || null;
  const externalReference = String(payment.external_reference || payment.payment?.external_reference || "");
  const now = nowIso();
  await env.DB.prepare(
    `INSERT INTO payments
     (id, user_id, subscription_id, provider, provider_payment_id, provider_authorized_payment_id,
      status, status_detail, amount_cents, currency, approved_at, raw_reference, created_at, updated_at)
     VALUES (?, ?, ?, 'mercadopago', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(provider_payment_id) DO UPDATE SET provider_authorized_payment_id = COALESCE(excluded.provider_authorized_payment_id, provider_authorized_payment_id),
       status = excluded.status, status_detail = excluded.status_detail, amount_cents = excluded.amount_cents,
       currency = excluded.currency, approved_at = COALESCE(excluded.approved_at, approved_at),
       raw_reference = excluded.raw_reference, updated_at = excluded.updated_at`,
  ).bind(
    crypto.randomUUID(),
    user.id,
    subscription?.id || null,
    paymentId,
    authorizedPaymentId,
    paymentStatus,
    String(payment.status_detail || payment.payment?.status_detail || "").slice(0, 160),
    amountCents,
    currency,
    approvedAt,
    externalReference,
    now,
    now,
  ).run();

  const sourceId = `mercadopago-payment:${paymentId}`;
  if (paymentStatus === "approved") {
    if (currency !== "MXN" || amountCents < PRICE_MXN * 100) {
      await env.DB.prepare(
        "UPDATE subscriptions SET provider_status = 'amount_mismatch', status = 'past_due', updated_at = ? WHERE user_id = ?",
      ).bind(now, user.id).run();
      return { userId: user.id, paymentId, ignored: true, reason: "amount_or_currency_mismatch" };
    }
    const grantedAt = approvedAt && Number.isFinite(Date.parse(approvedAt)) ? new Date(approvedAt).toISOString() : now;
    await env.DB.prepare(
      `INSERT OR IGNORE INTO access_grants
       (id, user_id, source_type, source_id, days, granted_at, note, created_at)
       VALUES (?, ?, 'payment', ?, ?, ?, ?, ?)`,
    ).bind(
      crypto.randomUUID(),
      user.id,
      sourceId,
      ACCESS_DAYS,
      grantedAt,
      `Pago Mercado Pago ${paymentId}`,
      now,
    ).run();
    await env.DB.prepare(
      `UPDATE subscriptions SET provider_status = 'authorized', status = 'active', last_payment_at = ?,
       provider_subscription_id = COALESCE(provider_subscription_id, ?), updated_at = ? WHERE user_id = ?`,
    ).bind(
      grantedAt,
      payment.preapproval_id || payment.metadata?.preapproval_id || null,
      now,
      user.id,
    ).run();
    const access = await recalculateAccess(env, user.id);
    return { userId: user.id, paymentId, activated: access.status === "active", expiresAt: access.expiresAt };
  }

  if (["refunded", "charged_back", "cancelled", "canceled"].includes(paymentStatus)) {
    await env.DB.prepare(
      "UPDATE access_grants SET revoked_at = ? WHERE source_id = ? AND revoked_at IS NULL",
    ).bind(now, sourceId).run();
    const access = await recalculateAccess(env, user.id);
    return { userId: user.id, paymentId, revoked: true, expiresAt: access.expiresAt };
  }

  const currentAccess = deriveAccessState(user, await findSubscriptionByUser(env, user.id));
  await env.DB.prepare(
    "UPDATE subscriptions SET provider_status = ?, status = ?, updated_at = ? WHERE user_id = ?",
  ).bind(paymentStatus, currentAccess.active ? "active" : "past_due", now, user.id).run();
  return { userId: user.id, paymentId, activated: false, status: paymentStatus };
}

async function processAuthorizedPaymentResource(env, resource) {
  const paymentId = String(resource.payment_id || resource.payment?.id || "");
  if (paymentId) {
    const payment = await mercadoPagoRequest(env, `/v1/payments/${encodeURIComponent(paymentId)}`);
    if (!payment.preapproval_id && resource.preapproval_id) payment.preapproval_id = resource.preapproval_id;
    return processPaymentResource(env, payment, String(resource.id || ""));
  }
  const user = await resolveProviderUser(env, resource);
  if (!user) return { ignored: true, reason: "unknown_user" };
  const providerStatus = normalizedProviderStatus(resource.status);
  await env.DB.prepare(
    "UPDATE subscriptions SET provider_status = ?, updated_at = ? WHERE user_id = ?",
  ).bind(providerStatus, nowIso(), user.id).run();
  return { userId: user.id, providerStatus, waitingForPaymentDetail: true };
}

async function handleMercadoPagoWebhook(request, env) {
  const body = await readJson(request, 64 * 1024);
  const verified = await verifyMercadoPagoSignature(request, body, env);
  const url = new URL(request.url);
  const resourceType = normalizedProviderStatus(url.searchParams.get("type") || body.type || "unknown");
  const resourceId = String(verified.dataId || body?.data?.id || "");
  if (!resourceId) throw new HttpError(400, "El webhook no contiene data.id.", "missing_resource_id");
  const rawEventId = String(body.id || `${resourceType}:${resourceId}:${body.action || "update"}`);
  const providerEventId = `${resourceType}:${rawEventId}`;
  const existing = await env.DB.prepare(
    "SELECT * FROM webhook_events WHERE provider_event_id = ?",
  ).bind(providerEventId).first();
  if (existing && ["processed", "ignored"].includes(existing.processing_status)) {
    return jsonResponse({ success: true, duplicate: true });
  }

  const now = nowIso();
  if (existing) {
    await env.DB.prepare(
      "UPDATE webhook_events SET processing_status = 'processing', error_message = NULL WHERE id = ?",
    ).bind(existing.id).run();
  } else {
    await env.DB.prepare(
      `INSERT INTO webhook_events
       (id, provider, provider_event_id, resource_type, resource_id, request_id, action, live_mode,
        processing_status, payload_json, received_at)
       VALUES (?, 'mercadopago', ?, ?, ?, ?, ?, ?, 'processing', ?, ?)`,
    ).bind(
      crypto.randomUUID(),
      providerEventId,
      resourceType,
      resourceId,
      verified.requestId || null,
      String(body.action || "").slice(0, 120),
      body.live_mode ? 1 : 0,
      JSON.stringify(body),
      now,
    ).run();
  }

  try {
    let result;
    if (resourceType === "payment") {
      const payment = await mercadoPagoRequest(env, `/v1/payments/${encodeURIComponent(resourceId)}`);
      result = await processPaymentResource(env, payment);
    } else if (resourceType === "subscription_preapproval") {
      const subscription = await mercadoPagoRequest(env, `/preapproval/${encodeURIComponent(resourceId)}`);
      result = await processSubscriptionResource(env, subscription);
    } else if (resourceType === "subscription_authorized_payment") {
      let authorizedPayment;
      try {
        authorizedPayment = await mercadoPagoRequest(
          env,
          `/authorized_payments/${encodeURIComponent(resourceId)}`,
        );
      } catch (error) {
        // Mercado Pago puede enviar eventos donde data.id no corresponde al id de factura.
        // Intentamos localizar la factura por el id recibido antes de marcar el webhook como fallido.
        if (error instanceof HttpError && error.code === "payment_provider_error") {
          const searchResult = await mercadoPagoRequest(
            env,
            `/authorized_payments/search?id=${encodeURIComponent(resourceId)}`,
          );
          authorizedPayment = Array.isArray(searchResult.results) ? searchResult.results[0] : null;
        }
        if (!authorizedPayment) throw error;
      }
      result = await processAuthorizedPaymentResource(env, authorizedPayment);
    } else {
      result = { ignored: true, reason: "unsupported_topic" };
    }
    await env.DB.prepare(
      `UPDATE webhook_events SET processing_status = ?, processed_at = ?, error_message = NULL
       WHERE provider_event_id = ?`,
    ).bind(result?.ignored ? "ignored" : "processed", nowIso(), providerEventId).run();
    return jsonResponse({ success: true });
  } catch (error) {
    await env.DB.prepare(
      `UPDATE webhook_events SET processing_status = 'failed', error_message = ?
       WHERE provider_event_id = ?`,
    ).bind(String(error?.message || "webhook_processing_failed").slice(0, 500), providerEventId).run();
    if (error instanceof HttpError) throw error;
    throw new HttpError(502, "No se pudo procesar el webhook.", "webhook_processing_failed");
  }
}

function customerCookie(token, maxAge = CUSTOMER_SESSION_DAYS * 86_400) {
  return `fenix_customer=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function customerSessionSecret(env) {
  const secret = String(env.CUSTOMER_SESSION_SECRET || env.ADMIN_PASSWORD || "");
  if (secret.length < 12) {
    throw new HttpError(
      503,
      "Falta configurar CUSTOMER_SESSION_SECRET o una contraseña administrativa segura.",
      "customer_session_not_configured",
    );
  }
  return secret;
}

async function customerCredentialMarker(env, user) {
  const value = `customer-credential|${user.id}|${user.password_hash}`;
  return (await hmacSha256Hex(customerSessionSecret(env), value)).slice(0, 32);
}

async function createCustomerToken(env, user) {
  const credential = await customerCredentialMarker(env, user);
  const payload = base64UrlEncode(
    new TextEncoder().encode(
      JSON.stringify({
        userId: user.id,
        credential,
        expiresAt: Date.now() + CUSTOMER_SESSION_DAYS * 86_400_000,
      }),
    ),
  );
  const signature = await hmacSha256Hex(customerSessionSecret(env), payload);
  return `${payload}.${signature}`;
}

async function requireCustomerSession(request, env) {
  const token = String(parseCookies(request).fenix_customer || "");
  const separator = token.lastIndexOf(".");
  if (separator <= 0) throw new HttpError(401, "Inicia sesión en tu cuenta.", "customer_unauthorized");
  const payload = token.slice(0, separator);
  const signature = token.slice(separator + 1);
  if (!/^[a-f0-9]{64}$/i.test(signature)) {
    throw new HttpError(401, "La sesión del panel no es válida.", "customer_unauthorized");
  }
  const expected = await hmacSha256Hex(customerSessionSecret(env), payload);
  if (!constantTimeEqualText(expected.toLowerCase(), signature.toLowerCase())) {
    throw new HttpError(401, "La sesión del panel no es válida.", "customer_unauthorized");
  }
  let data;
  try {
    data = JSON.parse(new TextDecoder().decode(base64UrlDecode(payload)));
  } catch {
    throw new HttpError(401, "La sesión del panel no es válida.", "customer_unauthorized");
  }
  if (!data?.userId || Number(data.expiresAt || 0) <= Date.now()) {
    throw new HttpError(401, "La sesión del panel venció.", "customer_unauthorized");
  }
  const user = await findUserById(env, String(data.userId));
  if (!user) throw new HttpError(401, "La cuenta ya no está disponible.", "customer_unauthorized");
  if (data.credential) {
    const expectedCredential = await customerCredentialMarker(env, user);
    if (!constantTimeEqualText(String(data.credential), expectedCredential)) {
      throw new HttpError(401, "Tu contraseña cambió. Inicia sesión nuevamente.", "customer_unauthorized");
    }
  } else {
    // Cookies creadas antes de esta versión siguen siendo válidas hasta que la
    // cuenta cambie su contraseña o alcance su vencimiento normal de 7 días.
    await ensurePasswordResetSchema(env);
    const changed = await env.DB.prepare(
      "SELECT id FROM password_reset_tokens WHERE user_id = ? AND used_nonce IS NOT NULL LIMIT 1",
    ).bind(user.id).first();
    if (changed) {
      throw new HttpError(401, "Tu contraseña cambió. Inicia sesión nuevamente.", "customer_unauthorized");
    }
  }
  return user;
}

async function handleCustomerLogin(request, env) {
  enforceSameOrigin(request);
  const body = await readJson(request);
  const email = normalizeEmail(body.email);
  const password = String(body.password || "");
  await enforceRateLimit(env, request, "customer-login", email, 8, 900);
  if (!validateEmail(email) || !password) {
    throw new HttpError(401, "Correo o contraseña incorrectos.", "invalid_credentials");
  }
  const user = await authenticateUser(env, email, password);
  if (!user) throw new HttpError(401, "Correo o contraseña incorrectos.", "invalid_credentials");
  const token = await createCustomerToken(env, user);
  return jsonResponse(
    { success: true, email: user.email },
    200,
    { "Set-Cookie": customerCookie(token) },
  );
}

async function handleCustomerLogout(request) {
  enforceSameOrigin(request);
  return jsonResponse({ success: true }, 200, { "Set-Cookie": customerCookie("", 0) });
}

async function customerOverview(request, env) {
  const user = await requireCustomerSession(request, env);
  const subscription = await findSubscriptionByUser(env, user.id);
  const [devicesResult, paymentsResult] = await Promise.all([
    env.DB.prepare(
      "SELECT id, platform, app_version, first_seen_at, last_seen_at FROM devices WHERE user_id = ? AND revoked_at IS NULL ORDER BY last_seen_at DESC",
    ).bind(user.id).all(),
    env.DB.prepare(
      `SELECT provider_payment_id, status, amount_cents, currency, approved_at, created_at
       FROM payments WHERE user_id = ? ORDER BY created_at DESC LIMIT 50`,
    ).bind(user.id).all(),
  ]);
  const access = deriveAccessState(user, subscription);
  return jsonResponse({
    success: true,
    user: {
      email: user.email,
      profileName: user.profile_name || "Mi perfil",
      createdAt: user.created_at,
      blocked: Number(user.access_blocked || 0) === 1,
    },
    subscription: {
      status: access.status,
      active: access.active,
      startsAt: subscription?.starts_at || "",
      expiresAt: subscription?.expires_at || "",
      nextPaymentAt: subscription?.next_payment_at || "",
      lastPaymentAt: subscription?.last_payment_at || "",
      providerStatus: subscription?.provider_status || "none",
      daysRemaining: daysRemaining(subscription?.expires_at),
      priceMxn: PRICE_MXN,
      accessDays: ACCESS_DAYS,
    },
    devices: (devicesResult.results || []).map((device) => ({
      id: device.id,
      platform: device.platform || "roku",
      appVersion: device.app_version || "—",
      firstSeenAt: device.first_seen_at,
      lastSeenAt: device.last_seen_at,
    })),
    deviceLimit: DEVICE_LIMIT,
    payments: (paymentsResult.results || []).map((payment) => ({
      providerPaymentId: payment.provider_payment_id,
      status: payment.status,
      amountMxn: Number(payment.amount_cents || 0) / 100,
      currency: payment.currency || "MXN",
      approvedAt: payment.approved_at,
      createdAt: payment.created_at,
    })),
  });
}

async function customerRemoveDevice(request, env, deviceId) {
  const user = await requireCustomerSession(request, env);
  const device = await env.DB.prepare("SELECT * FROM devices WHERE id = ? AND user_id = ?").bind(deviceId, user.id).first();
  if (!device) throw new HttpError(404, "Dispositivo no encontrado.", "device_not_found");
  await revokeDeviceAccess(env, device);
  return jsonResponse({ success: true, message: "Dispositivo eliminado de tu cuenta." });
}

async function handleCustomerApi(request, env, path, method) {
  if (method === "POST" && path === "/api/customer/login") return handleCustomerLogin(request, env);
  if (method === "POST" && path === "/api/customer/logout") return handleCustomerLogout(request);
  if (method === "GET" && path === "/api/customer/session") {
    const user = await requireCustomerSession(request, env);
    return jsonResponse({ success: true, email: user.email });
  }
  if (method === "GET" && path === "/api/customer/overview") return customerOverview(request, env);
  const deviceMatch = /^\/api\/customer\/devices\/([0-9a-f-]{36})$/i.exec(path);
  if (method === "DELETE" && deviceMatch) {
    enforceSameOrigin(request);
    return customerRemoveDevice(request, env, deviceMatch[1]);
  }
  throw new HttpError(404, "Ruta de cliente no encontrada.", "not_found");
}

function parseCookies(request) {
  const cookies = {};
  for (const part of String(request.headers.get("cookie") || "").split(";")) {
    const separator = part.indexOf("=");
    if (separator <= 0) continue;
    const name = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();
    try {
      cookies[name] = decodeURIComponent(value);
    } catch {
      cookies[name] = value;
    }
  }
  return cookies;
}

function adminCookie(token, maxAge = ADMIN_SESSION_HOURS * 3600) {
  return `fenix_admin=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

async function verifyAdminPassword(env, candidate) {
  const configured = String(env.ADMIN_PASSWORD || "");
  if (configured.length < 12 || typeof candidate !== "string") return false;
  const [candidateHash, configuredHash] = await Promise.all([sha256Bytes(candidate), sha256Bytes(configured)]);
  return constantTimeEqualBytes(candidateHash, configuredHash);
}

function enforceSameOrigin(request) {
  const origin = request.headers.get("origin");
  if (origin && origin !== new URL(request.url).origin) {
    throw new HttpError(403, "Solicitud administrativa rechazada.", "origin_mismatch");
  }
}

async function requireAdminSession(request, env) {
  const token = parseCookies(request).fenix_admin || "";
  if (token.length < 24) throw new HttpError(401, "Inicia sesión como administrador.", "admin_unauthorized");
  const tokenHash = await sha256Hex(token);
  const session = await env.DB.prepare(
    "SELECT * FROM admin_sessions WHERE token_hash = ? AND expires_at > ?",
  ).bind(tokenHash, nowIso()).first();
  if (!session) throw new HttpError(401, "La sesión administrativa venció.", "admin_unauthorized");
  await env.DB.prepare("UPDATE admin_sessions SET last_seen_at = ? WHERE id = ?").bind(nowIso(), session.id).run();
  return session;
}

async function handleAdminLogin(request, env) {
  enforceSameOrigin(request);
  const body = await readJson(request);
  await enforceRateLimit(env, request, "admin-login", "admin", 8, 900);
  if (!(await verifyAdminPassword(env, body.password))) {
    throw new HttpError(401, "Contraseña administrativa incorrecta.", "admin_unauthorized");
  }
  const token = randomToken(36);
  const now = nowIso();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM admin_sessions WHERE expires_at <= ?").bind(now),
    env.DB.prepare(
      `INSERT INTO admin_sessions (id, token_hash, created_at, expires_at, last_seen_at)
       VALUES (?, ?, ?, ?, ?)`,
    ).bind(crypto.randomUUID(), await sha256Hex(token), now, addHours(now, ADMIN_SESSION_HOURS), now),
  ]);
  return jsonResponse(
    { success: true, expiresAt: addHours(now, ADMIN_SESSION_HOURS) },
    200,
    { "Set-Cookie": adminCookie(token) },
  );
}

async function handleAdminLogout(request, env) {
  enforceSameOrigin(request);
  const token = parseCookies(request).fenix_admin || "";
  if (token) {
    await env.DB.prepare("DELETE FROM admin_sessions WHERE token_hash = ?").bind(await sha256Hex(token)).run();
  }
  return jsonResponse({ success: true }, 200, { "Set-Cookie": adminCookie("", 0) });
}

async function handleAdminApi(request, env, path, method) {
  if (method === "POST" && path === "/api/admin/login") return handleAdminLogin(request, env);
  if (method === "POST" && path === "/api/admin/logout") return handleAdminLogout(request, env);
  await requireAdminSession(request, env);
  if (["POST", "PATCH", "DELETE"].includes(method)) enforceSameOrigin(request);

  if (method === "GET" && path === "/api/admin/session") return jsonResponse({ success: true });
  if (method === "GET" && path === "/api/admin/summary") return adminSummary(env);
  if (method === "GET" && path === "/api/admin/users") return adminListUsers(request, env);
  if (method === "POST" && path === "/api/admin/users") return adminCreateUser(request, env);
  if (method === "GET" && path === "/api/admin/payments") return adminListPayments(request, env);
  if (method === "GET" && path === "/api/admin/export/users.csv") return adminExportUsers(env);

  const userMatch = /^\/api\/admin\/users\/([0-9a-f-]{36})(?:\/(activate|extend|block|unblock|reset-devices))?$/i.exec(path);
  if (userMatch) {
    const userId = userMatch[1];
    const action = userMatch[2] || "";
    if (method === "GET" && !action) return adminUserDetail(env, userId);
    if (method === "POST" && action === "activate") return adminActivateUser(env, userId);
    if (method === "POST" && action === "extend") return adminExtendUser(request, env, userId);
    if (method === "POST" && action === "block") return adminSetUserBlocked(env, userId, true);
    if (method === "POST" && action === "unblock") return adminSetUserBlocked(env, userId, false);
    if (method === "POST" && action === "reset-devices") return adminResetDevices(env, userId);
  }

  const deviceMatch = /^\/api\/admin\/devices\/([0-9a-f-]{36})(?:\/(revoke))?$/i.exec(path);
  if (deviceMatch && ((method === "POST" && deviceMatch[2] === "revoke") || method === "DELETE")) {
    return adminRevokeDevice(env, deviceMatch[1]);
  }
  throw new HttpError(404, "Ruta administrativa no encontrada.", "not_found");
}

async function adminSummary(env) {
  const now = nowIso();
  const results = await env.DB.batch([
    env.DB.prepare("SELECT COUNT(*) AS value FROM users"),
    env.DB.prepare(
      `SELECT COUNT(*) AS value FROM users u JOIN subscriptions s ON s.user_id = u.id
       WHERE u.access_blocked = 0 AND s.expires_at > ?`,
    ).bind(now),
    env.DB.prepare(
      `SELECT COUNT(*) AS value FROM users u JOIN subscriptions s ON s.user_id = u.id
       WHERE u.access_blocked = 0 AND (s.expires_at IS NULL OR s.expires_at <= ?)`,
    ).bind(now),
    env.DB.prepare("SELECT COUNT(*) AS value FROM users WHERE access_blocked = 1"),
    env.DB.prepare("SELECT COUNT(*) AS value FROM devices WHERE revoked_at IS NULL"),
    env.DB.prepare(
      "SELECT COUNT(*) AS payments, COALESCE(SUM(amount_cents), 0) AS cents FROM payments WHERE status = 'approved' AND currency = 'MXN'",
    ),
  ]);
  const row = (index) => results[index]?.results?.[0] || {};
  return jsonResponse({
    success: true,
    users: Number(row(0).value || 0),
    active: Number(row(1).value || 0),
    inactive: Number(row(2).value || 0),
    blocked: Number(row(3).value || 0),
    devices: Number(row(4).value || 0),
    approvedPayments: Number(row(5).payments || 0),
    approvedRevenueMxn: Number(row(5).cents || 0) / 100,
    serverTime: now,
  });
}

function boundedInteger(value, fallback, minimum, maximum) {
  const parsed = Number.parseInt(String(value ?? ""), 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(maximum, Math.max(minimum, parsed));
}

async function adminListUsers(request, env) {
  const url = new URL(request.url);
  const query = String(url.searchParams.get("q") || "").trim().slice(0, 100);
  const statusFilter = String(url.searchParams.get("status") || "all").toLowerCase();
  const limit = boundedInteger(url.searchParams.get("limit"), 100, 1, 200);
  const offset = boundedInteger(url.searchParams.get("offset"), 0, 0, 100000);
  const like = `%${query}%`;
  const result = await env.DB.prepare(
    `SELECT u.id, u.email, u.profile_name, u.avatar_index, u.access_blocked, u.created_at, u.updated_at,
       s.status AS subscription_status, s.provider_status, s.starts_at, s.expires_at, s.next_payment_at,
       s.last_payment_at, s.provider_subscription_id,
       (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id AND d.revoked_at IS NULL) AS devices_used
     FROM users u LEFT JOIN subscriptions s ON s.user_id = u.id
     WHERE (? = '' OR u.email LIKE ?)
     ORDER BY u.created_at DESC LIMIT ? OFFSET ?`,
  ).bind(query, like, limit, offset).all();
  let items = (result.results || []).map((row) => {
    const access = deriveAccessState(row, {
      expires_at: row.expires_at,
      provider_status: row.provider_status,
      status: row.subscription_status,
    });
    return {
      id: row.id,
      email: row.email,
      profileName: row.profile_name,
      avatarIndex: Number(row.avatar_index || 1),
      blocked: Number(row.access_blocked) === 1,
      status: access.status,
      providerStatus: row.provider_status,
      startsAt: row.starts_at,
      expiresAt: row.expires_at,
      daysRemaining: daysRemaining(row.expires_at),
      nextPaymentAt: row.next_payment_at,
      lastPaymentAt: row.last_payment_at,
      providerSubscriptionId: row.provider_subscription_id,
      devicesUsed: Number(row.devices_used || 0),
      deviceLimit: DEVICE_LIMIT,
      createdAt: row.created_at,
    };
  });
  if (statusFilter !== "all") items = items.filter((item) => item.status === statusFilter);
  const totalRow = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM users WHERE (? = '' OR email LIKE ?)",
  ).bind(query, like).first();
  return jsonResponse({ success: true, items, total: Number(totalRow?.total || 0), limit, offset });
}

async function adminUserDetail(env, userId) {
  const user = await findUserById(env, userId);
  if (!user) throw new HttpError(404, "Usuario no encontrado.", "user_not_found");
  const subscription = await findSubscriptionByUser(env, userId);
  const [devicesResult, paymentsResult, grantsResult] = await Promise.all([
    env.DB.prepare("SELECT * FROM devices WHERE user_id = ? ORDER BY first_seen_at DESC").bind(userId).all(),
    env.DB.prepare("SELECT * FROM payments WHERE user_id = ? ORDER BY created_at DESC LIMIT 100").bind(userId).all(),
    env.DB.prepare("SELECT * FROM access_grants WHERE user_id = ? ORDER BY granted_at DESC LIMIT 100").bind(userId).all(),
  ]);
  const access = deriveAccessState(user, subscription);
  return jsonResponse({
    success: true,
    user: {
      id: user.id,
      email: user.email,
      blocked: Number(user.access_blocked) === 1,
      profileName: user.profile_name,
      avatarIndex: Number(user.avatar_index),
      createdAt: user.created_at,
    },
    subscription: {
      ...subscription,
      accessStatus: access.status,
      daysRemaining: daysRemaining(subscription?.expires_at),
    },
    devices: devicesResult.results || [],
    payments: paymentsResult.results || [],
    grants: grantsResult.results || [],
  });
}

async function adminListPayments(request, env) {
  const url = new URL(request.url);
  const limit = boundedInteger(url.searchParams.get("limit"), 100, 1, 200);
  const result = await env.DB.prepare(
    `SELECT p.*, u.email FROM payments p JOIN users u ON u.id = p.user_id
     ORDER BY p.created_at DESC LIMIT ?`,
  ).bind(limit).all();
  return jsonResponse({
    success: true,
    items: (result.results || []).map((row) => ({
      id: row.id,
      email: row.email,
      providerPaymentId: row.provider_payment_id,
      status: row.status,
      statusDetail: row.status_detail,
      amountMxn: Number(row.amount_cents || 0) / 100,
      currency: row.currency,
      approvedAt: row.approved_at,
      createdAt: row.created_at,
    })),
  });
}

async function adminCreateUser(request, env) {
  const body = await readJson(request);
  const email = normalizeEmail(body.email);
  const password = String(body.password || "");
  const days = boundedInteger(body.days, 0, 0, 3660);
  if (!validateEmail(email)) throw new HttpError(400, "Escribe un correo válido.", "invalid_email");
  if (!validateNewPassword(password)) {
    throw new HttpError(400, "La contraseña debe tener entre 8 y 128 caracteres.", "invalid_password");
  }
  if (await findUserByEmail(env, email)) throw new HttpError(409, "Ese correo ya existe.", "account_exists");
  const user = await createUser(env, email, password, "admin");
  if (days > 0) await createManualGrant(env, user.id, days, "Alta manual desde el panel");
  const subscription = await findSubscriptionByUser(env, user.id);
  return jsonResponse(
    {
      success: true,
      userId: user.id,
      email: user.email,
      status: deriveAccessState(user, subscription).status,
      expiresAt: subscription?.expires_at || "",
    },
    201,
  );
}

async function createManualGrant(env, userId, days, note) {
  const user = await findUserById(env, userId);
  if (!user) throw new HttpError(404, "Usuario no encontrado.", "user_not_found");
  const now = nowIso();
  await env.DB.prepare(
    `INSERT INTO access_grants (id, user_id, source_type, source_id, days, granted_at, note, created_at)
     VALUES (?, ?, 'manual', ?, ?, ?, ?, ?)`,
  ).bind(
    crypto.randomUUID(),
    userId,
    `manual:${crypto.randomUUID()}`,
    days,
    now,
    String(note || "Extensión manual").slice(0, 300),
    now,
  ).run();
  return recalculateAccess(env, userId);
}

async function adminActivateUser(env, userId) {
  const user = await findUserById(env, userId);
  if (!user) throw new HttpError(404, "Usuario no encontrado.", "user_not_found");
  if (Number(user.access_blocked || 0) === 1) {
    throw new HttpError(409, "Desbloquea la cuenta antes de activarla.", "user_blocked");
  }
  const subscription = await findSubscriptionByUser(env, userId);
  if (!subscription) throw new HttpError(404, "La suscripción del usuario no existe.", "subscription_not_found");
  const currentAccess = deriveAccessState(user, subscription);
  if (currentAccess.active) {
    throw new HttpError(409, "La cuenta ya está activa. Usa “Agregar días” para renovarla.", "already_active");
  }

  const access = await createManualGrant(
    env,
    userId,
    ACCESS_DAYS,
    "Activación manual administrativa; no confirma ni registra un pago de Mercado Pago",
  );
  await env.DB.prepare(
    "UPDATE subscriptions SET provider_status = 'manual', status = 'active', updated_at = ? WHERE user_id = ?",
  ).bind(nowIso(), userId).run();
  return jsonResponse({
    success: true,
    email: user.email,
    manual: true,
    status: access.status,
    startsAt: access.startsAt,
    expiresAt: access.expiresAt,
    daysRemaining: daysRemaining(access.expiresAt),
    message: "Cuenta activada por 30 días. El registro de pagos de Mercado Pago no cambia.",
  });
}

async function adminExtendUser(request, env, userId) {
  const body = await readJson(request);
  const days = boundedInteger(body.days, ACCESS_DAYS, 1, 365);
  const access = await createManualGrant(env, userId, days, body.note);
  return jsonResponse({
    success: true,
    status: access.status,
    startsAt: access.startsAt,
    expiresAt: access.expiresAt,
    daysRemaining: daysRemaining(access.expiresAt),
  });
}

async function adminSetUserBlocked(env, userId, blocked) {
  const now = nowIso();
  const result = await env.DB.prepare(
    "UPDATE users SET access_blocked = ?, updated_at = ? WHERE id = ?",
  ).bind(blocked ? 1 : 0, now, userId).run();
  if (Number(result?.meta?.changes || 0) === 0) throw new HttpError(404, "Usuario no encontrado.", "user_not_found");
  return jsonResponse({ success: true, blocked });
}

async function adminResetDevices(env, userId) {
  if (!(await findUserById(env, userId))) throw new HttpError(404, "Usuario no encontrado.", "user_not_found");
  const now = nowIso();
  await env.DB.batch([
    env.DB.prepare("UPDATE devices SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(now, userId),
    env.DB.prepare("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(now, userId),
  ]);
  return jsonResponse({ success: true, devicesUsed: 0 });
}

async function adminRevokeDevice(env, deviceId) {
  const device = await env.DB.prepare("SELECT * FROM devices WHERE id = ?").bind(deviceId).first();
  if (!device) throw new HttpError(404, "Dispositivo no encontrado.", "device_not_found");
  await revokeDeviceAccess(env, device);
  return jsonResponse({ success: true, message: "Dispositivo eliminado y sesiones cerradas." });
}

async function revokeDeviceAccess(env, device) {
  const now = nowIso();
  await env.DB.batch([
    env.DB.prepare("UPDATE devices SET revoked_at = ? WHERE id = ?").bind(now, device.id),
    env.DB.prepare("UPDATE sessions SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL").bind(now, device.id),
    env.DB.prepare(
      "UPDATE activation_codes SET claimed_user_id = NULL, updated_at = ? WHERE device_hash = ?",
    ).bind(now, device.device_hash),
  ]);
}

function csvCell(value) {
  return `"${String(value ?? "").replace(/"/g, '""')}"`;
}

async function adminExportUsers(env) {
  const result = await env.DB.prepare(
    `SELECT u.email, u.access_blocked, u.created_at, s.status, s.provider_status, s.starts_at, s.expires_at,
       s.last_payment_at, (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id AND d.revoked_at IS NULL) AS devices
     FROM users u LEFT JOIN subscriptions s ON s.user_id = u.id ORDER BY u.created_at DESC`,
  ).all();
  const lines = [
    ["correo", "estado", "estado_proveedor", "inicio", "vencimiento", "dias_restantes", "dispositivos", "bloqueada", "ultimo_pago", "registro"],
  ];
  for (const row of result.results || []) {
    const access = deriveAccessState(row, {
      status: row.status,
      provider_status: row.provider_status,
      expires_at: row.expires_at,
    });
    lines.push([
      row.email,
      access.status,
      row.provider_status,
      row.starts_at,
      row.expires_at,
      daysRemaining(row.expires_at),
      row.devices,
      Number(row.access_blocked) === 1 ? "sí" : "no",
      row.last_payment_at,
      row.created_at,
    ]);
  }
  const csv = `\uFEFF${lines.map((line) => line.map(csvCell).join(",")).join("\r\n")}`;
  return new Response(csv, {
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": `attachment; filename="fenix-tv-usuarios-${nowIso().slice(0, 10)}.csv"`,
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function passwordResetPageResponse(request) {
  const nonce = randomToken(16);
  const suppliedToken = String(new URL(request.url).searchParams.get("token") || "").trim();
  const token = /^[A-Za-z0-9_-]{40,128}$/.test(suppliedToken) ? suppliedToken : "";
  return htmlResponse(passwordResetHtml(nonce, token), nonce);
}

function passwordResetHtml(nonce, token) {
  const initialToken = JSON.stringify(token);
  return `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="theme-color" content="#070b13">
  <title>Nueva contraseña · Fénix TV</title>
  <style nonce="${nonce}">
    :root{color-scheme:dark;--bg:#05070d;--panel:#111a2a;--line:#33445f;--text:#f8faff;--muted:#9eabc0;--cyan:#70e6ff;--green:#5ce5a2;--red:#ff637b;--violet:#725cef;--accent:#ff3e68;--shadow:0 30px 90px #000a}
    *{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(circle at 10% -8%,#224d8a80,transparent 34%),radial-gradient(circle at 100% 12%,#76204e66,transparent 30%),linear-gradient(180deg,#090c14,var(--bg));color:var(--text);font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}body:before{content:"";position:fixed;inset:0;pointer-events:none;background-image:linear-gradient(#ffffff05 1px,transparent 1px),linear-gradient(90deg,#ffffff05 1px,transparent 1px);background-size:68px 68px;mask-image:linear-gradient(to bottom,#0008,transparent 78%)}.hidden{display:none!important}button,input{font:inherit}button:focus-visible,a:focus-visible,input:focus-visible{outline:3px solid #70e6ff55;outline-offset:3px}
    .page{position:relative;width:min(1060px,calc(100% - 34px));margin:auto;padding:30px 0 56px}.nav{display:flex;align-items:center;justify-content:space-between;gap:20px;margin-bottom:44px}.brand{display:flex;align-items:center;gap:13px;font-weight:950;letter-spacing:.11em}.mark{position:relative;display:grid;place-items:center;width:50px;height:50px;border-radius:17px;background:linear-gradient(145deg,var(--accent),var(--violet),#536cff);box-shadow:0 15px 42px #4649e055}.mark:after{content:"";position:absolute;inset:5px;border:1px solid #ffffff3c;border-radius:13px}.back{display:inline-flex;align-items:center;justify-content:center;min-height:43px;padding:10px 15px;border:1px solid #3b4d68;border-radius:13px;background:#111a2ac7;color:#edf3ff;text-decoration:none;font-size:13px;font-weight:900}.back:hover{border-color:var(--cyan);transform:translateY(-2px)}
    .layout{display:grid;grid-template-columns:.9fr 1.1fr;gap:26px;align-items:start}.intro{padding:30px 28px 20px 0}.eyebrow{display:inline-flex;padding:7px 10px;border:1px solid #70e6ff45;border-radius:999px;background:#70e6ff0d;color:var(--cyan);font-size:11px;font-weight:950;letter-spacing:.12em;text-transform:uppercase}.intro h1{margin:18px 0 16px;font-size:clamp(39px,5vw,60px);line-height:.98;letter-spacing:-.05em}.intro>p{margin:0;color:#b5c0d1;font-size:17px;line-height:1.65}.flow{display:grid;gap:10px;margin-top:30px}.step{display:grid;grid-template-columns:auto 1fr;gap:13px;align-items:center;padding:15px;border:1px solid #2b3b52;border-radius:17px;background:#0c1320d9}.step b{display:grid;place-items:center;width:39px;height:39px;border-radius:13px;background:#183e2f;color:var(--green);font-size:0}.step b:after{content:"✓";font-size:15px}.step.current{border-color:#586ed4;background:linear-gradient(135deg,#152b51,#251a3d);box-shadow:0 13px 35px #2b409130}.step.current b{background:linear-gradient(145deg,#3d58cf,var(--violet));color:#fff;font-size:13px}.step.current b:after{content:""}.step strong,.step span{display:block}.step strong{font-size:14px}.step span{margin-top:4px;color:var(--muted);font-size:12px;line-height:1.4}
    .card{position:relative;overflow:hidden;padding:34px;border:1px solid #40536f;border-radius:29px;background:linear-gradient(180deg,#162238f8,#0a111dfb);box-shadow:var(--shadow)}.card:before{content:"";position:absolute;inset:0 0 auto;height:4px;background:linear-gradient(90deg,var(--accent),var(--violet),var(--cyan))}.card>*{position:relative}.shield{display:grid;place-items:center;width:54px;height:54px;border:1px solid #4d6283;border-radius:17px;background:linear-gradient(145deg,#1c355c,#322650);color:var(--cyan);font-size:24px}.card h2{margin:23px 0 8px;font-size:29px;letter-spacing:-.03em}.help{margin:0 0 24px;color:var(--muted);font-size:14px;line-height:1.55}label{display:block;margin:17px 0 8px;font-size:14px;font-weight:850}.field{position:relative}.field input{width:100%;min-height:53px;padding:15px 56px 15px 15px;border:1px solid #33445d;border-radius:14px;background:#050a12;color:#fff;outline:none}.field input:focus{border-color:var(--cyan);box-shadow:0 0 0 4px #70e6ff18}.eye{position:absolute;right:7px;top:6px;width:42px;height:41px;border:0;border-radius:11px;background:#1b2b43;color:#e4efff;cursor:pointer}.strength{height:5px;margin:13px 0 8px;border-radius:99px;background:#273346;overflow:hidden}.strength span{display:block;width:0;height:100%;border-radius:inherit;background:var(--red);transition:.25s ease}.strength-label{color:#8795aa;font-size:11px}.primary{width:100%;min-height:52px;margin-top:23px;border:0;border-radius:14px;padding:15px;background:linear-gradient(120deg,var(--accent),var(--violet) 54%,#536cff);color:#fff;font-size:15px;font-weight:950;cursor:pointer;box-shadow:0 14px 36px #3f45d84d}.primary:hover{transform:translateY(-2px);filter:brightness(1.08)}.primary:disabled{opacity:.55;cursor:wait;transform:none}.message{margin-top:15px;padding:13px 14px;border-radius:13px;font-size:13px;line-height:1.5}.message.error{border:1px solid #d84a64;background:#681c2b40;color:#ffd8df}.safe{display:flex;gap:8px;align-items:flex-start;margin-top:18px;padding:13px;border:1px solid #28384e;border-radius:14px;background:#09111c;color:#8f9caf;font-size:11px;line-height:1.5}.safe b{color:var(--green)}.state{text-align:center;padding:18px 0 8px}.state-icon{display:grid;place-items:center;width:76px;height:76px;margin:0 auto 19px;border:1px solid #61e8a2;border-radius:24px;background:linear-gradient(145deg,#1c885a,#164e3b);color:#caffe2;font-size:34px;box-shadow:0 15px 40px #25b5713b}.state h2{font-size:29px}.state p{color:#aab6c8;line-height:1.6}.state .back{width:100%;margin-top:13px;min-height:50px;background:linear-gradient(120deg,#2f9f70,#536cff);border:0;color:#fff}
    @media(max-width:820px){.layout{grid-template-columns:1fr}.intro{padding:5px 0 0}.intro h1{font-size:43px}.flow{grid-template-columns:repeat(3,1fr)}.step{display:block}.step b{margin-bottom:10px}}@media(max-width:620px){.page{width:min(100% - 20px,1060px);padding-top:18px}.nav{margin-bottom:24px}.layout{gap:18px}.intro h1{font-size:36px}.intro>p{font-size:15px}.flow{grid-template-columns:1fr}.step{display:grid}.step b{margin:0}.card{padding:27px 20px;border-radius:24px}}
  </style>
</head>
<body>
  <main class="page">
    <nav class="nav"><div class="brand"><span class="mark">◆</span> FÉNIX TV</div><a class="back" href="/panel">VOLVER A MI CUENTA</a></nav>
    <section class="layout">
      <div class="intro">
        <div class="eyebrow">Recuperación protegida</div>
        <h1>Vuelve a entrar con seguridad.</h1>
        <p>El enlace es personal, funciona una sola vez y cerrará las sesiones anteriores cuando confirmes tu nueva contraseña.</p>
        <div class="flow" aria-label="Etapas de recuperación">
          <div class="step"><b>1</b><div><strong>Correo verificado</strong><span>Recibiste el enlace en tu bandeja.</span></div></div>
          <div class="step"><b>2</b><div><strong>Enlace seguro</strong><span>El acceso vence después de 30 minutos.</span></div></div>
          <div class="step current"><b>3</b><div><strong>Nueva contraseña</strong><span>Confirma una clave privada para continuar.</span></div></div>
        </div>
      </div>
      <section class="card">
        <form id="reset-form">
          <div class="shield" aria-hidden="true">◇</div><h2>Crea una nueva contraseña</h2><p class="help">Debe contener entre 8 y 128 caracteres. Evita usar una clave de otro servicio.</p>
          <label for="new-password">Nueva contraseña</label><div class="field"><input id="new-password" name="password" type="password" autocomplete="new-password" minlength="8" maxlength="128" required><button class="eye" type="button" data-eye="new-password" aria-label="Mostrar contraseña">◉</button></div>
          <div class="strength" aria-hidden="true"><span id="strength-bar"></span></div><div id="strength-label" class="strength-label">Escribe al menos 8 caracteres.</div>
          <label for="confirm-password">Confirmar contraseña</label><div class="field"><input id="confirm-password" name="passwordConfirmation" type="password" autocomplete="new-password" minlength="8" maxlength="128" required><button class="eye" type="button" data-eye="confirm-password" aria-label="Mostrar contraseña">◉</button></div>
          <button class="primary" type="submit">GUARDAR NUEVA CONTRASEÑA</button><div id="form-message" class="message error hidden" role="alert"></div>
          <div class="safe"><b>◇</b><span>Al guardar, se cerrarán las sesiones anteriores del panel y de tus dispositivos Roku.</span></div>
        </form>
        <div id="success-state" class="state hidden"><div class="state-icon">✓</div><h2>Contraseña actualizada</h2><p>Tu nueva clave ya está activa. Inicia sesión otra vez para proteger todos tus dispositivos.</p><a class="back" href="/panel">INICIAR SESIÓN</a></div>
        <div id="invalid-state" class="state hidden"><div class="state-icon" style="background:#66273a;border-color:#d9516b;color:#ffd5dc">!</div><h2>Este enlace no funciona</h2><p>Puede estar incompleto, haber vencido o haberse utilizado anteriormente. Solicita uno nuevo para continuar.</p><a class="back" href="/panel?recuperar=1">SOLICITAR OTRO ENLACE</a></div>
      </section>
    </section>
  </main>
  <script nonce="${nonce}">
    (function(){
      var token=${initialToken},form=document.getElementById("reset-form"),message=document.getElementById("form-message"),password=document.getElementById("new-password"),confirmation=document.getElementById("confirm-password"),bar=document.getElementById("strength-bar"),label=document.getElementById("strength-label");
      if(window.history&&window.history.replaceState)window.history.replaceState(null,"","/restablecer");
      function invalid(){form.classList.add("hidden");document.getElementById("invalid-state").classList.remove("hidden");}
      function strength(){var value=password.value,score=0;if(value.length>=8)score++;if(value.length>=12)score++;if(/[a-z]/.test(value)&&/[A-Z]/.test(value))score++;if(/\\d/.test(value)&&/[^A-Za-z0-9]/.test(value))score++;var widths=[0,25,50,75,100],colors=["#ff637b","#ff637b","#ffcb69","#70e6ff","#5ce5a2"],names=["Escribe al menos 8 caracteres.","Débil","Aceptable","Buena","Fuerte"];bar.style.width=widths[score]+"%";bar.style.background=colors[score];label.textContent=names[score];}
      document.querySelectorAll("[data-eye]").forEach(function(button){button.addEventListener("click",function(){var input=document.getElementById(button.dataset.eye),show=input.type==="password";input.type=show?"text":"password";button.textContent=show?"◎":"◉";button.setAttribute("aria-label",show?"Ocultar contraseña":"Mostrar contraseña");});});
      password.addEventListener("input",strength);
      form.addEventListener("submit",async function(event){event.preventDefault();message.classList.add("hidden");if(password.value!==confirmation.value){message.textContent="Las contraseñas no coinciden.";message.classList.remove("hidden");return;}var button=form.querySelector("button[type=submit]");button.disabled=true;button.textContent="GUARDANDO...";try{var response=await fetch("/api/account/password/reset",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({token:token,password:password.value,passwordConfirmation:confirmation.value})}),data=await response.json().catch(function(){return{};});if(!response.ok||!data.success){if(data.code==="invalid_reset_token"){invalid();return;}throw new Error(data.error||"No fue posible cambiar la contraseña.");}password.value="";confirmation.value="";token="";form.classList.add("hidden");document.getElementById("success-state").classList.remove("hidden");}catch(error){message.textContent=error.message||"No fue posible cambiar la contraseña.";message.classList.remove("hidden");}finally{button.disabled=false;button.textContent="GUARDAR NUEVA CONTRASEÑA";}});
      if(!token)invalid();
    })();
  </script>
</body>
</html>`;
}

function customerPageResponse() {
  const nonce = randomToken(16);
  return htmlResponse(customerHtml(nonce), nonce);
}

function customerHtml(nonce) {
  return `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="theme-color" content="#070b13">
  <title>Mi cuenta · Fénix TV</title>
  <style nonce="${nonce}">
    .auth-switch{display:block;width:100%;margin:2px 0 0;border:0;background:transparent;color:#70e6ff;font-size:13px;font-weight:850;cursor:pointer}.auth-switch:hover{text-decoration:underline}.recovery-message{margin-top:17px;padding:13px 14px;border:1px solid #37745a;border-radius:13px;background:#123326;color:#caffdf;font-size:13px;line-height:1.5}.recovery-message.bad{border-color:#a64459;background:#4c1e2b;color:#ffd1d9}.recovery-actions{display:grid;grid-template-columns:120px 1fr;gap:10px;margin-top:22px}.login-card .recovery-actions .primary,.login-card .recovery-actions .secondary{width:auto;margin:0}.recovery-tip{display:flex;gap:9px;align-items:flex-start;margin-top:19px;padding:13px;border:1px solid #293a50;border-radius:14px;background:#08101b;color:#8f9caf;font-size:11px;line-height:1.5}.recovery-tip b{color:#5ce5a2}@media(max-width:680px){.recovery-actions{grid-template-columns:1fr}}
    :root{color-scheme:dark;--bg:#05070d;--surface:#0d1421;--surface2:#121d2e;--surface3:#18253a;--line:#27364d;--line-bright:#405474;--text:#f8faff;--muted:#9eabc0;--blue:#556dff;--violet:#7a5cff;--cyan:#70e6ff;--green:#5ce5a2;--red:#ff637b;--yellow:#ffcb69;--accent:#ff3e68;--shadow:0 28px 80px #0009}
    *{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;min-height:100vh;background:radial-gradient(circle at 8% -10%,#214c8a80,transparent 32%),radial-gradient(circle at 100% 8%,#7a214f66,transparent 27%),linear-gradient(180deg,#080b12,var(--bg));color:var(--text);font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}body:before{content:"";position:fixed;inset:0;pointer-events:none;background-image:linear-gradient(#ffffff05 1px,transparent 1px),linear-gradient(90deg,#ffffff05 1px,transparent 1px);background-size:64px 64px;mask-image:linear-gradient(to bottom,#0008,transparent 76%)}.hidden{display:none!important}button,input{font:inherit}button,a{transition:transform .2s ease,filter .2s ease,border-color .2s ease,background .2s ease}.muted{color:var(--muted)}button:focus-visible,a:focus-visible,input:focus-visible{outline:3px solid #70e6ff55;outline-offset:3px}
    .login{position:relative;min-height:100vh;display:grid;grid-template-columns:1.08fr .92fr;align-items:center;width:min(1160px,calc(100% - 36px));margin:auto;padding:52px 0}.welcome{padding-right:76px}.brand{display:flex;align-items:center;gap:13px;font-weight:950;letter-spacing:.11em}.brand-mark{position:relative;display:grid;place-items:center;width:50px;height:50px;border-radius:17px;background:linear-gradient(145deg,var(--accent),var(--violet) 58%,var(--blue));box-shadow:0 16px 44px #4e50ff55}.brand-mark:after{content:"";position:absolute;inset:5px;border:1px solid #ffffff3b;border-radius:13px}.kicker{display:inline-flex;margin-top:56px;padding:7px 11px;border:1px solid #70e6ff42;border-radius:999px;background:#70e6ff0c;color:var(--cyan);font-size:12px;font-weight:900;letter-spacing:.12em;text-transform:uppercase}.welcome h1{max-width:690px;font-size:clamp(44px,6vw,76px);line-height:.98;letter-spacing:-.05em;margin:18px 0 22px}.welcome>p{max-width:620px;color:#b4bfd0;font-size:18px;line-height:1.65}.welcome-flow{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-top:34px}.welcome-step{position:relative;min-height:112px;padding:16px;border:1px solid #2a3a52;border-radius:18px;background:linear-gradient(150deg,#121c2bcb,#0a101bcb);box-shadow:0 14px 38px #0003}.welcome-step span{display:block;color:var(--cyan);font-size:12px;font-weight:950;letter-spacing:.1em}.welcome-step strong{display:block;margin-top:12px;font-size:16px}.welcome-step small{display:block;margin-top:5px;color:var(--muted);font-size:12px;line-height:1.35}.login-card{position:relative;overflow:hidden;background:linear-gradient(180deg,#152036f5,#0b111df8);border:1px solid #40516d;border-radius:30px;padding:36px;box-shadow:var(--shadow)}.login-card:before{content:"";position:absolute;inset:0 0 auto;height:4px;background:linear-gradient(90deg,var(--accent),var(--violet),var(--cyan))}.login-card>*{position:relative}.login-card h2{font-size:30px;letter-spacing:-.025em;margin:28px 0 8px}.login-card>p{margin:0 0 26px;line-height:1.55}.card-eyebrow{color:var(--cyan);font-size:12px;font-weight:900;letter-spacing:.11em;text-transform:uppercase}.label{display:block;margin:19px 0 8px;font-size:14px;font-weight:850}.field{position:relative}.field input{width:100%;min-height:52px;border:1px solid var(--line);border-radius:15px;background:#060a12;color:#fff;padding:15px 56px 15px 16px;outline:none}.field input:focus{border-color:var(--cyan);box-shadow:0 0 0 4px #70e6ff18}.eye{position:absolute;right:7px;top:6px;width:42px;height:40px;border:0;border-radius:11px;background:#1a2940;color:#dce9ff;cursor:pointer}.eye:hover{background:#2a4164}.primary,.secondary,.danger{display:inline-flex;align-items:center;justify-content:center;min-height:46px;border:0;border-radius:14px;padding:13px 18px;font-size:14px;font-weight:900;cursor:pointer;text-decoration:none;color:#fff}.primary{background:linear-gradient(120deg,var(--accent),var(--violet) 54%,var(--blue));box-shadow:0 14px 34px #4a40df42}.primary:hover,.secondary:hover{transform:translateY(-2px);filter:brightness(1.08)}.secondary{background:#18263a;border:1px solid #3b4e6b}.danger{background:#4e2130;border:1px solid #81364b;color:#ffc5cf}.login-card .primary{width:100%;margin-top:24px}.secure-note{display:flex;align-items:center;justify-content:center;gap:7px;margin-top:18px;color:#8f9cb1;font-size:12px}.error{min-height:22px;margin-top:13px;color:#ff9cac}
    .app{position:relative;min-height:100vh}.top{position:sticky;top:0;z-index:10;display:flex;align-items:center;justify-content:space-between;gap:18px;padding:14px max(20px,calc((100% - 1240px)/2));background:#070b13e8;border-bottom:1px solid #26364b;backdrop-filter:blur(20px)}.top-actions{display:flex;gap:9px}.shell{position:relative;width:min(1240px,calc(100% - 30px));margin:34px auto 72px}.hero{display:flex;justify-content:space-between;align-items:end;gap:24px;margin-bottom:20px;padding:28px;border:1px solid #32435e;border-radius:24px;background:linear-gradient(120deg,#142b53e8,#261a3ee8);box-shadow:0 20px 55px #0004}.hero h1{font-size:clamp(30px,4vw,42px);letter-spacing:-.035em;margin:0 0 8px}.hero p{margin:0}.status{display:inline-flex;align-items:center;gap:8px;border-radius:999px;padding:10px 14px;background:#173a2b;color:#8af2ba;font-weight:900;font-size:12px;text-transform:uppercase;letter-spacing:.05em}.status:before{content:"";width:8px;height:8px;border-radius:50%;background:currentColor;box-shadow:0 0 16px currentColor}.status.expired,.status.inactive,.status.canceled,.status.revoked{background:#4a2430;color:#ffacba}.status.past_due{background:#513d1f;color:#ffd781}
    .account-journey{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:20px}.journey-step{position:relative;display:grid;grid-template-columns:auto 1fr;gap:13px;align-items:center;min-height:92px;padding:17px;border:1px solid var(--line);border-radius:18px;background:linear-gradient(145deg,#111a28,#0b111c);overflow:hidden}.journey-step:before{content:"";position:absolute;inset:0 auto 0 0;width:3px;background:#41516a}.journey-step.done{border-color:#2c7356}.journey-step.done:before{background:var(--green)}.journey-step.current{border-color:#5269cb;box-shadow:0 12px 30px #273b9230}.journey-step.current:before{background:linear-gradient(var(--cyan),var(--blue))}.journey-step.locked{opacity:.58}.journey-index{display:grid;place-items:center;width:42px;height:42px;border-radius:14px;background:#1a2940;color:#d8e4f6;font-weight:950}.journey-step.done .journey-index{background:#173e2e;color:var(--green)}.journey-step.current .journey-index{background:linear-gradient(145deg,#2546a2,#684cdb);color:white}.journey-copy strong,.journey-copy span{display:block}.journey-copy strong{font-size:15px}.journey-copy span{margin-top:4px;color:var(--muted);font-size:12px;line-height:1.35}
    .metrics{display:grid;grid-template-columns:1.25fr repeat(3,1fr);gap:14px;margin-bottom:22px}.metric{position:relative;overflow:hidden;background:linear-gradient(145deg,var(--surface2),var(--surface));border:1px solid var(--line);border-radius:20px;padding:22px;min-height:132px;box-shadow:0 16px 38px #0002}.metric:after{content:"";position:absolute;width:90px;height:90px;border-radius:50%;right:-42px;bottom:-45px;background:#6d77ff16}.metric.main{background:linear-gradient(135deg,#214584,#4b285e);border-color:#5268a4}.metric span{display:block;color:#b8c4d5;font-size:12px;font-weight:850;text-transform:uppercase;letter-spacing:.08em}.metric strong{display:block;font-size:30px;margin-top:13px}.metric small{display:block;color:#aebdd0;margin-top:8px}.grid{display:grid;grid-template-columns:1.05fr .95fr;gap:20px}.panel{background:linear-gradient(180deg,#111a2a,#0b121e);border:1px solid var(--line);border-radius:21px;overflow:hidden;margin-bottom:20px;box-shadow:0 16px 45px #0002}.panel-head{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:19px 21px;border-bottom:1px solid var(--line)}.panel-head h2{font-size:18px;margin:0}.panel-body{padding:18px 21px}.device{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:15px;border:1px solid #2a3a52;border-radius:16px;background:#111b2b;margin-bottom:10px}.device-icon{display:grid;place-items:center;flex:0 0 44px;width:44px;height:44px;border-radius:13px;background:linear-gradient(145deg,#203d68,#25315c);color:var(--cyan);font-size:20px}.device-info{flex:1}.device-info strong,.device-info span{display:block}.device-info span{color:var(--muted);font-size:12px;line-height:1.45;margin-top:4px}.empty{text-align:center;color:var(--muted);padding:27px}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;min-width:650px}th,td{text-align:left;padding:14px 15px;border-bottom:1px solid #222f42;font-size:13px}th{color:#a8b5c9;text-transform:uppercase;font-size:11px;letter-spacing:.08em;background:#0a111c}.pill{display:inline-flex;padding:6px 10px;border-radius:99px;background:#493722;color:#ffd27c;font-size:11px;font-weight:900;text-transform:uppercase}.pill.approved{background:#174632;color:#7cf0b4}.renew{position:relative;overflow:hidden;display:flex;align-items:center;justify-content:space-between;gap:18px;border-radius:22px;padding:26px;background:linear-gradient(115deg,#1a427e,#4f234c);border:1px solid #526aa3;box-shadow:0 18px 50px #0003}.renew h3{font-size:20px;margin:0 0 7px}.renew p{margin:0;color:#cbd5e4}.renew .primary{width:auto;margin:0}.flash{position:fixed;right:18px;bottom:18px;z-index:30;max-width:420px;padding:14px 17px;border-radius:13px;background:#176844;color:white;box-shadow:0 18px 60px #0009}.flash.bad{background:#842b40}
    @media(max-width:900px){.login{grid-template-columns:1fr;padding:30px 0}.welcome{padding:0 0 30px}.kicker{margin-top:32px}.welcome h1{margin-top:16px}.welcome-flow{max-width:720px}.metrics{grid-template-columns:repeat(2,1fr)}.grid{grid-template-columns:1fr}}@media(max-width:680px){.login{display:block;padding:20px 0 30px}.welcome{padding-bottom:22px}.welcome>p{font-size:16px}.welcome h1{font-size:38px}.welcome-flow{grid-template-columns:1fr}.welcome-step{min-height:auto}.login-card{padding:25px 20px;border-radius:24px}.account-journey{grid-template-columns:1fr}.metrics{grid-template-columns:1fr}.hero{display:block;padding:22px}.status{margin-top:16px}.top{align-items:flex-start}.top-actions{flex-wrap:wrap;justify-content:flex-end}.renew{display:block}.renew .primary{margin-top:18px}.device{align-items:flex-start;flex-wrap:wrap}.device .danger{margin-left:57px}.shell{width:min(100% - 20px,1240px);margin-top:20px}}
  </style>
</head>
<body>
  <section id="login" class="login">
    <div class="welcome">
      <div class="brand"><span class="brand-mark">◆</span> FÉNIX TV</div>
      <div class="kicker">Panel del suscriptor</div>
      <h1>Tu cuenta.<br>Tu acceso. Tu TV.</h1>
      <p>Consulta el estado de tu suscripción, los días disponibles, tus dispositivos vinculados y cada pago confirmado.</p>
      <div class="welcome-flow" aria-label="Resumen del servicio">
        <div class="welcome-step"><span>01 · CUENTA</span><strong>Un solo acceso</strong><small>Usa el mismo correo y contraseña en todos tus dispositivos.</small></div>
        <div class="welcome-step"><span>02 · SUSCRIPCIÓN</span><strong>30 días por pago</strong><small>Tu acceso se actualiza al confirmarse el cobro.</small></div>
        <div class="welcome-step"><span>03 · ROKU</span><strong>1 TV por cuenta</strong><small>Administra y libera tus televisiones cuando lo necesites.</small></div>
      </div>
    </div>
    <form id="customer-login" class="login-card">
      <div class="card-eyebrow">Acceso privado</div><h2>Entrar a mi cuenta</h2><p class="muted">Usa los mismos datos que registraste para Fénix TV.</p>
      <label class="label" for="customer-email">Correo electrónico</label><div class="field"><input id="customer-email" name="email" type="email" autocomplete="email" required maxlength="254"></div>
      <label class="label" for="customer-password">Contraseña</label><div class="field"><input id="customer-password" name="password" type="password" autocomplete="current-password" required maxlength="128"><button class="eye" type="button" data-toggle="customer-password" aria-label="Mostrar contraseña">◉</button></div>
      <button class="primary" type="submit">ENTRAR A MI PANEL</button><div id="login-error" class="error" role="alert"></div>
      <button id="forgot-password" class="auth-switch" type="button">¿Olvidaste tu contraseña?</button>
      <p class="muted" style="text-align:center;margin-top:18px"><a href="/activar" style="color:var(--cyan)">Crear o renovar suscripción</a></p>
      <div class="secure-note"><span aria-hidden="true">◇</span> Sesión cifrada y privada</div>
    </form>
    <form id="recovery-form" class="login-card hidden">
      <div class="card-eyebrow">Recuperar acceso</div><h2>Encuentra tu cuenta</h2><p class="muted">Escribe el correo que registraste. Si existe una cuenta, te enviaremos un enlace seguro válido durante 30 minutos.</p>
      <label class="label" for="recovery-email">Correo electrónico</label><div class="field"><input id="recovery-email" name="email" type="email" autocomplete="email" required maxlength="254"></div>
      <div id="recovery-message" class="recovery-message hidden" role="status" aria-live="polite"></div>
      <div class="recovery-actions"><button id="back-to-login" class="secondary" type="button">VOLVER</button><button class="primary" type="submit">ENVIAR ENLACE</button></div>
      <div class="recovery-tip"><b>◇</b><span>Por seguridad, verás la misma confirmación exista o no una cuenta con ese correo.</span></div>
    </form>
  </section>
  <section id="app" class="app hidden">
    <header class="top"><div class="brand"><span class="brand-mark">◆</span> FÉNIX TV</div><div class="top-actions"><a class="secondary" href="/activar">Renovar</a><button id="logout" class="secondary" type="button">Salir</button></div></header>
    <main class="shell">
      <div class="hero"><div><h1>Hola, <span id="profile-name">Mi perfil</span></h1><p id="account-email" class="muted"></p></div><span id="access-status" class="status">Cargando</span></div>
      <section class="account-journey" aria-label="Estado de activación">
        <article id="journey-account" class="journey-step done"><span class="journey-index">1</span><div class="journey-copy"><strong>Cuenta creada</strong><span>Tu identidad de Fénix TV está lista.</span></div></article>
        <article id="journey-access" class="journey-step current"><span class="journey-index">2</span><div class="journey-copy"><strong>Acceso mensual</strong><span id="journey-access-copy">Comprobando suscripción…</span></div></article>
        <article id="journey-device" class="journey-step locked"><span class="journey-index">3</span><div class="journey-copy"><strong>Televisión vinculada</strong><span id="journey-device-copy">Comprobando dispositivos…</span></div></article>
      </section>
      <section class="metrics"><article class="metric main"><span>Estado de acceso</span><strong id="metric-status">—</strong><small id="metric-provider">Suscripción mensual</small></article><article class="metric"><span>Días disponibles</span><strong id="metric-days">0</strong><small>Acceso restante</small></article><article class="metric"><span>Vencimiento</span><strong id="metric-expiry">—</strong><small>Fecha de renovación</small></article><article class="metric"><span>Dispositivos</span><strong id="metric-devices">0/2</strong><small>Televisiones activas</small></article></section>
      <div class="grid">
        <section class="panel"><div class="panel-head"><h2>Mis dispositivos</h2><span id="device-count" class="muted"></span></div><div id="devices" class="panel-body"></div></section>
        <section class="panel"><div class="panel-head"><h2>Resumen de suscripción</h2></div><div class="panel-body"><div class="device"><div class="device-icon">$</div><div class="device-info"><strong>$35 MXN mensuales</strong><span>Cada pago aprobado agrega 30 días.</span></div></div><div class="device"><div class="device-icon">✓</div><div class="device-info"><strong id="last-payment">Sin pagos aprobados</strong><span>Último pago registrado</span></div></div><div class="device"><div class="device-icon">↻</div><div class="device-info"><strong id="next-payment">—</strong><span>Próximo cobro programado</span></div></div></div></section>
      </div>
      <section class="panel"><div class="panel-head"><h2>Historial de pagos</h2><span class="muted">Mercado Pago</span></div><div class="table-wrap"><table><thead><tr><th>ID de pago</th><th>Estado</th><th>Monto</th><th>Aprobación</th><th>Registro</th></tr></thead><tbody id="payments"></tbody></table></div></section>
      <section class="renew"><div><h3>¿Necesitas renovar tu acceso?</h3><p>La operación continuará usando el flujo seguro de Mercado Pago.</p></div><a class="primary" href="/activar">ADMINISTRAR SUSCRIPCIÓN</a></section>
    </main>
  </section>
  <div id="flash" class="flash hidden"></div>
  <script nonce="${nonce}">
    (function(){
      var login=document.getElementById("login"),app=document.getElementById("app"),flash=document.getElementById("flash"),loginForm=document.getElementById("customer-login"),recoveryForm=document.getElementById("recovery-form");
      function esc(value){return String(value==null?"":value).replace(/[&<>"']/g,function(c){return({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[c];});}
      function date(value,short){if(!value)return "—";var d=new Date(value);if(isNaN(d))return "—";return d.toLocaleString("es-MX",short?{dateStyle:"medium"}:{dateStyle:"medium",timeStyle:"short"});}
      function money(value){return Number(value||0).toLocaleString("es-MX",{style:"currency",currency:"MXN"});}
      function notice(text,bad){flash.textContent=text;flash.className="flash"+(bad?" bad":"");setTimeout(function(){flash.className="flash hidden";},3800);}
      function togglePassword(button){var input=document.getElementById(button.dataset.toggle),show=input.type==="password";input.type=show?"text":"password";button.textContent=show?"◎":"◉";button.setAttribute("aria-label",show?"Ocultar contraseña":"Mostrar contraseña");}
      document.querySelectorAll("[data-toggle]").forEach(function(button){button.addEventListener("click",function(){togglePassword(button);});});
      async function api(path,options){var response=await fetch(path,options||{}),data=await response.json().catch(function(){return{};});if(response.status===401){showLogin();throw new Error(data.error||"Tu sesión venció.");}if(!response.ok||data.success===false)throw new Error(data.error||"No fue posible completar la operación.");return data;}
      function showSignIn(){recoveryForm.classList.add("hidden");loginForm.classList.remove("hidden");}
      function showRecovery(){var source=document.getElementById("customer-email").value;if(source&&!document.getElementById("recovery-email").value)document.getElementById("recovery-email").value=source;loginForm.classList.add("hidden");recoveryForm.classList.remove("hidden");document.getElementById("recovery-email").focus();}
      function showLogin(){app.classList.add("hidden");login.classList.remove("hidden");showSignIn();}
      function showApp(){login.classList.add("hidden");app.classList.remove("hidden");}
      function statusName(value){return({active:"Activo",expired:"Vencido",past_due:"Pago pendiente",canceled:"Cancelado",revoked:"Bloqueado",inactive:"Sin activar"})[value]||value;}
      function render(data){var sub=data.subscription||{},devices=data.devices||[],payments=data.payments||[];document.getElementById("profile-name").textContent=data.user.profileName||"Mi perfil";document.getElementById("account-email").textContent=data.user.email;var status=document.getElementById("access-status");status.textContent=statusName(sub.status);status.className="status "+sub.status;document.getElementById("metric-status").textContent=statusName(sub.status);document.getElementById("metric-provider").textContent=sub.providerStatus==="trial"?"Prueba gratuita · 24 horas":"Mercado Pago · "+String(sub.providerStatus||"none");document.getElementById("metric-days").textContent=sub.daysRemaining||0;document.getElementById("metric-expiry").textContent=date(sub.expiresAt,true);document.getElementById("metric-devices").textContent=devices.length+"/"+data.deviceLimit;document.getElementById("last-payment").textContent=sub.lastPaymentAt?date(sub.lastPaymentAt):"Sin pagos aprobados";document.getElementById("next-payment").textContent=date(sub.nextPaymentAt);document.getElementById("device-count").textContent=devices.length+" de "+data.deviceLimit;var accessStep=document.getElementById("journey-access"),deviceStep=document.getElementById("journey-device");accessStep.className="journey-step "+(sub.active?"done":"current");document.getElementById("journey-access-copy").textContent=sub.active?(Number(sub.daysRemaining||0)+" días disponibles."):"Activa o renueva tu mensualidad.";deviceStep.className="journey-step "+(devices.length?"done":(sub.active?"current":"locked"));document.getElementById("journey-device-copy").textContent=devices.length?(devices.length+" de "+data.deviceLimit+" TV vinculadas."):"Inicia sesión o vincula un código en tu Roku.";
        document.getElementById("devices").innerHTML=devices.length?devices.map(function(device,index){return '<div class="device"><div class="device-icon">▣</div><div class="device-info"><strong>Roku '+(index+1)+'</strong><span>'+esc(device.platform)+' · App '+esc(device.appVersion)+' · Último acceso '+date(device.lastSeenAt)+'</span></div><button class="danger" data-device="'+esc(device.id)+'" type="button">Eliminar</button></div>';}).join(""):'<div class="empty">No tienes televisiones vinculadas.</div>';
        document.getElementById("payments").innerHTML=payments.length?payments.map(function(payment){return '<tr><td>'+esc(payment.providerPaymentId||"—")+'</td><td><span class="pill '+esc(payment.status)+'">'+esc(payment.status)+'</span></td><td>'+money(payment.amountMxn)+' '+esc(payment.currency)+'</td><td>'+date(payment.approvedAt)+'</td><td>'+date(payment.createdAt)+'</td></tr>';}).join(""):'<tr><td colspan="5" class="empty">Todavía no hay pagos registrados.</td></tr>';}
      async function load(){var data=await api("/api/customer/overview");render(data);showApp();}
      document.getElementById("forgot-password").addEventListener("click",showRecovery);
      document.getElementById("back-to-login").addEventListener("click",function(){showSignIn();if(window.history&&window.history.replaceState)window.history.replaceState(null,"","/panel");});
      recoveryForm.addEventListener("submit",async function(event){event.preventDefault();var form=event.currentTarget,output=document.getElementById("recovery-message"),button=form.querySelector("button[type=submit]");output.className="recovery-message hidden";button.disabled=true;button.textContent="ENVIANDO...";try{var response=await fetch("/api/account/password/forgot",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:form.email.value})}),data=await response.json().catch(function(){return{};});if(!response.ok||!data.success)throw new Error(data.error||"No fue posible enviar el enlace.");output.textContent=data.message;output.className="recovery-message";}catch(reason){output.textContent=reason.message||"No fue posible enviar el enlace.";output.className="recovery-message bad";}finally{button.disabled=false;button.textContent="ENVIAR ENLACE";}});
      document.getElementById("customer-login").addEventListener("submit",async function(event){event.preventDefault();var form=event.currentTarget,error=document.getElementById("login-error"),button=form.querySelector("button[type=submit]");error.textContent="";button.disabled=true;button.textContent="ENTRANDO...";try{await api("/api/customer/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:form.email.value,password:form.password.value})});form.password.value="";await load();}catch(reason){error.textContent=reason.message;}finally{button.disabled=false;button.textContent="ENTRAR A MI PANEL";}});
      document.getElementById("devices").addEventListener("click",async function(event){var button=event.target.closest("button[data-device]");if(!button)return;if(!confirm("¿Eliminar esta TV? Se cerrará su sesión y deberá vincularse nuevamente."))return;button.disabled=true;try{await api("/api/customer/devices/"+button.dataset.device,{method:"DELETE"});notice("Dispositivo eliminado.");await load();}catch(reason){notice(reason.message,true);button.disabled=false;}});
      document.getElementById("logout").addEventListener("click",async function(){try{await fetch("/api/customer/logout",{method:"POST"});}finally{showLogin();}});
      (async function(){try{await api("/api/customer/session");await load();}catch{showLogin();if(new URLSearchParams(location.search).get("recuperar")==="1")showRecovery();}})();
    })();
  </script>
</body>
</html>`;
}

function activationPageResponse(request, env) {
  const nonce = randomToken(16);
  const result = new URL(request.url).searchParams.get("resultado");
  const returnMessage =
    result === "mercadopago"
      ? "Regresaste de Mercado Pago. La TV se activará automáticamente cuando recibamos la confirmación del cobro."
      : "";
  return htmlResponse(activationHtml(nonce, returnMessage), nonce);
}

function activationHtml(nonce, returnMessage) {
  const initialMessage = JSON.stringify(returnMessage);
  return `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="theme-color" content="#080b12">
  <title>Activar Fénix TV</title>
  <style nonce="${nonce}">
    .recover-link{display:block;margin-top:14px;text-align:center;color:#71e7ff;text-decoration:none;font-size:13px;font-weight:850}.recover-link:hover{text-decoration:underline}
    .wait-box{text-align:center;padding:14px 0}.spin{width:58px;height:58px;margin:8px auto 22px;border:5px solid #26344d;border-top-color:#71e7ff;border-radius:50%;animation:fx-spin 1s linear infinite}@keyframes fx-spin{to{transform:rotate(360deg)}}.wait-ok{display:grid;place-items:center;width:72px;height:72px;margin:6px auto 20px;border-radius:24px;background:linear-gradient(145deg,#1b8659,#17523d);color:#c9ffe2;font-size:34px;box-shadow:0 15px 36px #22b46f35}.wait-box .ghost{margin-top:14px;cursor:pointer}
    :root{color-scheme:dark;--bg:#05070d;--panel:#101827;--panel2:#151f31;--line:#2b3a51;--text:#f8faff;--muted:#a7b3c6;--blue:#536cff;--violet:#7a5cff;--cyan:#71e7ff;--green:#5ce5a2;--red:#ff6078;--accent:#ff3c68;--shadow:0 32px 90px #0009}
    *{box-sizing:border-box}html{scroll-behavior:smooth}.hidden{display:none!important}body{margin:0;min-height:100vh;background:radial-gradient(circle at 12% -5%,#234b8880,transparent 31%),radial-gradient(circle at 100% 24%,#6c204c66,transparent 28%),linear-gradient(180deg,#090c14,var(--bg));font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--text)}body:before{content:"";position:fixed;inset:0;pointer-events:none;background:linear-gradient(115deg,#ffffff04,transparent 35%),repeating-linear-gradient(90deg,#ffffff03 0 1px,transparent 1px 80px);mask-image:linear-gradient(to bottom,#0009,transparent 78%)}button,input{font:inherit}button:focus-visible,a:focus-visible,input:focus-visible{outline:3px solid #71e7ff55;outline-offset:3px}
    .wrap{position:relative;width:min(1220px,calc(100% - 36px));margin:auto;padding:24px 0 46px}.nav{display:flex;align-items:center;justify-content:space-between;gap:18px;margin-bottom:38px;padding:10px 0}.brand{display:flex;align-items:center;gap:13px}.mark{position:relative;display:grid;place-items:center;width:52px;height:52px;border-radius:18px;background:linear-gradient(145deg,var(--accent),var(--violet) 58%,var(--blue));font-size:24px;box-shadow:0 15px 42px #4048e05c}.mark:after{content:"";position:absolute;inset:5px;border:1px solid #ffffff3d;border-radius:14px}.brand strong{font-size:22px;letter-spacing:.1em}.brand span{display:block;margin-top:2px;color:var(--muted);font-size:13px;letter-spacing:0}.nav-actions{display:flex;gap:10px}.ghost{display:inline-flex;align-items:center;justify-content:center;min-height:44px;border:1px solid #3a4b65;border-radius:13px;padding:10px 15px;color:#edf3ff;text-decoration:none;font-size:13px;font-weight:900;background:#101827bf;backdrop-filter:blur(12px);transition:.2s ease}.ghost:hover{border-color:var(--cyan);background:#17253a;transform:translateY(-2px)}
    .hero{display:grid;grid-template-columns:1.05fr .95fr;gap:34px;align-items:center}.intro{padding:28px 12px 24px 0}.eyebrow{display:inline-flex;padding:7px 11px;border:1px solid #71e7ff42;border-radius:999px;background:#71e7ff0d;color:var(--cyan);font-weight:900;letter-spacing:.12em;font-size:12px}.intro h1{max-width:670px;font-size:clamp(42px,6vw,76px);line-height:.96;margin:18px 0 22px;letter-spacing:-.052em}.intro>p{font-size:18px;line-height:1.65;color:#b7c1d1;max-width:620px}.price-card{display:flex;align-items:center;gap:18px;width:max-content;max-width:100%;margin:30px 0;padding:16px 20px;border:1px solid #3a4d69;border-radius:20px;background:linear-gradient(135deg,#121f34,#171529);box-shadow:0 16px 44px #0003}.price{display:flex;align-items:end;gap:9px;margin:0}.price strong{font-size:52px;line-height:.9}.price span{color:var(--muted);padding-bottom:5px}.price-note{padding-left:18px;border-left:1px solid #3b4860}.price-note strong,.price-note span{display:block}.price-note strong{color:var(--green);font-size:14px}.price-note span{margin-top:4px;color:var(--muted);font-size:12px}.benefits{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:11px;padding:0;margin:25px 0 0;list-style:none}.benefits li{display:flex;gap:10px;color:#dde5f2;font-size:14px;line-height:1.45}.benefits li:before{content:"✓";display:grid;place-items:center;flex:0 0 22px;width:22px;height:22px;border-radius:8px;background:#163d2d;color:var(--green);font-size:12px;font-weight:950}
    .card{position:relative;overflow:hidden;background:linear-gradient(180deg,#162238f7,#0a111dfb);border:1px solid #40536f;border-radius:30px;padding:30px;box-shadow:var(--shadow)}.card:before{content:"";position:absolute;inset:0 0 auto;height:4px;background:linear-gradient(90deg,var(--accent),var(--violet),var(--cyan))}.card:after{content:"";position:absolute;width:300px;height:300px;border-radius:50%;right:-170px;top:-180px;background:#586dff24}.card>*{position:relative}.tabs{display:grid;grid-template-columns:1fr 1fr;padding:5px;background:#050911;border:1px solid #202d42;border-radius:16px;margin-bottom:27px}.tab{min-height:46px;border:0;border-radius:12px;padding:12px 10px;background:transparent;color:var(--muted);font-size:14px;font-weight:900;cursor:pointer}.tab.active{background:linear-gradient(120deg,#344fc9,#6b55ed);color:white;box-shadow:0 9px 24px #3547cc42}.pane{display:none}.pane.active{display:block}.pane h2{margin:0 0 8px;font-size:27px;letter-spacing:-.025em}.help{color:var(--muted);font-size:14px;line-height:1.55;margin:0 0 21px}label{display:block;font-size:14px;font-weight:850;margin:17px 0 8px;color:#e1e7f2}input{width:100%;min-height:52px;border:1px solid #33435c;border-radius:14px;background:#050a12;color:white;padding:15px 15px;font-size:16px;outline:none}input:focus{border-color:var(--cyan);box-shadow:0 0 0 4px #71e7ff18}.password-field{position:relative}.password-field input{padding-right:56px}.password-toggle{position:absolute;right:7px;top:6px;width:42px;height:40px;border:0;border-radius:11px;background:#1b2b43;color:#e4efff;cursor:pointer;font-size:18px}.password-toggle:hover{background:#294362}.primary{width:100%;min-height:52px;margin-top:22px;border:0;border-radius:14px;padding:15px;background:linear-gradient(120deg,var(--accent),var(--violet) 52%,var(--blue));color:#fff;font-size:15px;font-weight:950;cursor:pointer;box-shadow:0 14px 36px #3f45d84d;transition:.2s ease}.primary:hover{transform:translateY(-2px);filter:brightness(1.08)}.primary:disabled{opacity:.55;cursor:wait;transform:none}.fine{color:#8d9aaf;font-size:12px;line-height:1.55;margin-top:16px}.message{display:none;margin:0 0 20px;border-radius:14px;padding:14px 15px;font-size:14px;line-height:1.5}.message.show{display:block}.message.info{background:#233d8038;border:1px solid #526eff;color:#e0e8ff}.message.ok{background:#174b363b;border:1px solid #3bbf7b;color:#caffdf}.message.error{background:#681c2b40;border:1px solid #d84a64;color:#ffd8df}
    .trial-launch{display:flex;align-items:center;justify-content:space-between;gap:18px;margin-top:25px;padding:16px 17px;border:1px solid #5ce5a245;border-radius:19px;background:linear-gradient(135deg,#123326b8,#111c31d9);box-shadow:0 14px 38px #0003}.trial-launch strong,.trial-launch span{display:block}.trial-launch strong{color:#dfffee;font-size:14px}.trial-launch span{margin-top:4px;color:#8db6a1;font-size:12px}.trial-open{flex:0 0 auto;min-height:48px;border:1px solid #75efb1;border-radius:13px;padding:11px 17px;background:linear-gradient(120deg,#2fc47b,#168b68);color:#fff;font-weight:950;cursor:pointer;box-shadow:0 11px 28px #1eaa6b38;transition:.2s ease}.trial-open span{margin:2px 0 0;color:#d8ffeb;font-size:10px;font-weight:800}.trial-open:hover{transform:translateY(-2px);filter:brightness(1.08)}.trial-open:disabled{cursor:not-allowed;opacity:.58;transform:none;box-shadow:none}
    .trial-section{margin-top:34px;scroll-margin-top:20px;animation:trial-reveal .34s ease both}.trial-shell{position:relative;overflow:hidden;display:grid;grid-template-columns:.82fr 1.18fr;border:1px solid #4c7c68;border-radius:29px;background:linear-gradient(135deg,#0d2d23,#10182a 48%,#17142c);box-shadow:0 30px 85px #0007}.trial-shell:before{content:"";position:absolute;width:420px;height:420px;left:-210px;bottom:-270px;border-radius:50%;background:#3be89520}.trial-copy{position:relative;padding:38px;border-right:1px solid #416452}.trial-kicker{display:inline-flex;padding:7px 10px;border:1px solid #67e8aa55;border-radius:999px;color:#7af0b5;background:#2dd78913;font-size:11px;font-weight:950;letter-spacing:.1em}.trial-copy h2{margin:18px 0 13px;font-size:clamp(30px,4vw,45px);line-height:1.02;letter-spacing:-.04em}.trial-copy>p{margin:0;color:#b7cbbb;line-height:1.65}.trial-clock{display:flex;align-items:center;gap:13px;margin:25px 0;padding:14px;border:1px solid #4e856d;border-radius:16px;background:#0b211a}.trial-clock b{display:grid;place-items:center;width:47px;height:47px;border-radius:14px;background:#1a6847;color:#a5ffd0;font-size:19px}.trial-clock strong,.trial-clock span{display:block}.trial-clock span{margin-top:3px;color:#89aa98;font-size:12px}.trial-points{display:grid;gap:10px;margin-top:22px}.trial-point{display:flex;align-items:flex-start;gap:10px;color:#dce9df;font-size:13px;line-height:1.45}.trial-point:before{content:"✓";display:grid;place-items:center;flex:0 0 21px;height:21px;border-radius:7px;background:#1b5038;color:#72efad;font-size:11px;font-weight:950}.trial-card{position:relative;padding:36px}.trial-card h3{margin:0 0 7px;font-size:25px}.trial-card>.help{margin-bottom:18px}.trial-message{display:none;margin-bottom:16px;padding:13px 14px;border-radius:13px;font-size:13px;line-height:1.5}.trial-message.show{display:block}.trial-message.error{border:1px solid #d84a64;background:#681c2b40;color:#ffd8df}.trial-message.info{border:1px solid #4a7ee5;background:#1a397043;color:#deebff}.trial-actions{display:grid;grid-template-columns:130px 1fr;gap:11px;margin-top:23px}.trial-actions .primary{width:auto;margin:0}.trial-secondary{min-height:52px;border:1px solid #425269;border-radius:14px;background:#121d2c;color:#e8eef9;font-weight:900;cursor:pointer}.trial-secondary:hover{border-color:#7185a2;background:#19283d}.trial-terms{display:flex;align-items:flex-start;gap:9px;margin-top:15px;color:#82928a;font-size:11px;line-height:1.5}.trial-terms:before{content:"◇";color:#6feaad}.trial-success{text-align:center;padding:7px 0}.success-icon{display:grid;place-items:center;width:72px;height:72px;margin:0 auto 17px;border:1px solid #67e7a5;border-radius:24px;background:linear-gradient(145deg,#1b8659,#17523d);color:#c9ffe2;font-size:32px;box-shadow:0 15px 36px #22b46f35}.trial-success h3{font-size:28px}.trial-success>p{color:#a8b8ae;line-height:1.55}.trial-account{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:20px 0;text-align:left}.trial-account div{padding:13px;border:1px solid #344e45;border-radius:13px;background:#0a1516}.trial-account span,.trial-account strong{display:block}.trial-account span{color:#81998b;font-size:10px;text-transform:uppercase;letter-spacing:.08em}.trial-account strong{margin-top:6px;overflow-wrap:anywhere;font-size:13px}.trial-panel-link{display:flex;align-items:center;justify-content:center;min-height:51px;border-radius:14px;background:linear-gradient(120deg,#2eaa73,#536cff);color:#fff;text-decoration:none;font-weight:950;box-shadow:0 13px 34px #2d856d3d}@keyframes trial-reveal{from{opacity:0;transform:translateY(18px)}to{opacity:1;transform:none}}
    .roadmap{position:relative;margin-top:42px;padding:25px;border:1px solid #2d3d55;border-radius:25px;background:linear-gradient(145deg,#101827dd,#090f19dd);box-shadow:0 20px 56px #0003}.roadmap-head{display:flex;align-items:end;justify-content:space-between;gap:20px;margin-bottom:18px}.roadmap-head h2{margin:0;font-size:22px;letter-spacing:-.02em}.roadmap-head p{margin:0;color:var(--muted);font-size:13px}.steps{counter-reset:stage;display:grid;grid-template-columns:repeat(3,1fr);gap:12px;padding:0;margin:0;list-style:none}.step{position:relative;display:grid;grid-template-columns:auto 1fr;gap:13px;align-items:center;min-height:104px;padding:17px;border:1px solid #29384f;border-radius:18px;background:#0b121e;transition:.25s ease}.step b{display:grid;place-items:center;width:44px;height:44px;border-radius:15px;background:#19263a;color:#aebdd1;font-size:13px;letter-spacing:.06em}.step strong,.step span{display:block}.step strong{font-size:15px}.step span{margin-top:5px;font-size:12px;color:var(--muted);line-height:1.4}.step.active{border-color:#6075e6;background:linear-gradient(145deg,#152d56,#201b3e);box-shadow:0 14px 34px #3145ab30;transform:translateY(-3px)}.step.active b{background:linear-gradient(145deg,var(--accent),var(--violet));color:white;box-shadow:0 8px 20px #5d45d35c}.step.done{border-color:#2b7254}.step.done b{background:#18432f;color:var(--green)}.step.done b:after{content:"✓"}.step.done b{font-size:0}.step.waiting{opacity:.62}.roadmap-safe{display:inline-flex;align-items:center;gap:7px;color:#aab6c7;font-size:12px}.roadmap-safe:before{content:"◇";color:var(--cyan)}footer{margin-top:30px;text-align:center;color:#7f8ba0;font-size:12px;line-height:1.6}
    @media(max-width:900px){.hero{grid-template-columns:1fr}.intro{padding:8px 0}.wrap{padding-top:17px}.roadmap{margin-top:28px}.benefits{max-width:720px}.trial-shell{grid-template-columns:1fr}.trial-copy{border-right:0;border-bottom:1px solid #416452}}@media(max-width:680px){.wrap{width:min(100% - 20px,1220px)}.nav{align-items:flex-start}.nav-actions{flex-direction:column}.ghost{min-height:40px;padding:8px 11px}.brand span{display:none}.intro h1{font-size:42px}.intro>p{font-size:16px}.benefits{grid-template-columns:1fr}.price-card{align-items:flex-start;padding:15px}.price strong{font-size:44px}.price-note{padding-left:14px}.trial-launch{align-items:stretch;flex-direction:column}.trial-open{width:100%}.trial-copy,.trial-card{padding:25px 20px}.trial-copy h2{font-size:34px}.trial-actions{grid-template-columns:1fr}.trial-account{grid-template-columns:1fr}.card{padding:24px 20px;border-radius:24px}.roadmap{padding:20px 16px}.roadmap-head{display:block}.roadmap-safe{margin-top:8px}.steps{grid-template-columns:1fr}.step{min-height:88px}.step.active{transform:none}}
  </style>
</head>
<body>
  <main class="wrap">
    <div class="nav"><div class="brand"><div class="mark">◆</div><div><strong>FÉNIX TV</strong><span>Acceso mensual seguro</span></div></div><div class="nav-actions"><a class="ghost" href="/panel">MI CUENTA</a><a class="ghost" href="/admin">ADMINISTRACIÓN</a></div></div>
    <section class="hero">
      <div class="intro">
        <div class="eyebrow">TU ENTRETENIMIENTO EN CASA</div>
        <h1>Activa tu TV en minutos.</h1>
        <p>Escribe el código de tu TV, crea tu cuenta y autoriza el pago en Mercado Pago. Cuando se acredita, tu TV entra sola.</p>
        <div class="price-card"><div class="price"><strong>$35</strong><span>MXN/mes</span></div><div class="price-note"><strong>30 días de acceso</strong><span>por cada pago aprobado</span></div></div>
        <ul class="benefits">
          <li>Cada pago aprobado agrega 30 días exactos.</li>
          <li>1 dispositivo Roku por cuenta.</li>
          <li>Bloqueo y reactivación automáticos según el pago.</li>
          <li>Fénix TV nunca recibe los datos de tu tarjeta.</li>
        </ul>
        <div class="trial-launch">
          <div><strong>¿Quieres conocer Fénix TV primero?</strong><span>Activa 24 horas completas sin registrar una tarjeta.</span></div>
          <button id="open-trial" class="trial-open" type="button" aria-expanded="false" aria-controls="trial-section">OBTENER 1 DÍA GRATIS<span>ACTIVACIÓN INMEDIATA</span></button>
        </div>
      </div>
      <div class="card">
        <div id="message" class="message" role="status" aria-live="polite"></div>
        <form id="subscribe" class="pane active">
          <h2>Activa tu TV</h2>
          <p class="help">Escribe el código que aparece en tu televisión, crea tu cuenta y autoriza el pago. Tu TV entra sola.</p>
          <label for="claim-code">Código de la TV</label>
          <input id="claim-code" name="activationCode" inputmode="text" autocapitalize="characters" autocomplete="off" placeholder="ABCDE-12345" required maxlength="11">
          <label for="sub-email">Correo electrónico</label>
          <input id="sub-email" name="email" type="email" autocomplete="email" autocapitalize="none" required maxlength="254">
          <label for="sub-password">Contraseña</label>
          <div class="password-field"><input id="sub-password" name="password" type="password" autocomplete="current-password" required minlength="8" maxlength="128"><button class="password-toggle" type="button" data-password="sub-password" aria-label="Mostrar contraseña">◉</button></div>
          <button class="primary" type="submit">CONTINUAR AL PAGO</button>
          <a class="recover-link" href="/panel?recuperar=1">¿Olvidaste tu contraseña?</a>
          <p class="fine">Plan de 1 dispositivo: $${PRICE_MXN} MXN al mes. El cobro se autoriza en la página segura de Mercado Pago y se renueva solo. Si ya tienes cuenta, usa tu misma contraseña.</p>
        </form>
        <div id="waiting" class="pane wait-box" aria-live="polite">
          <div id="wait-spin" class="spin"></div>
          <div id="wait-ok" class="wait-ok hidden">✓</div>
          <h2 id="wait-title">Confirmando tu pago...</h2>
          <p class="help" id="wait-copy"></p>
          <button id="wait-back" class="ghost hidden" type="button">VOLVER</button>
        </div>
      </div>
    </section>
    <section id="trial-section" class="trial-section hidden" aria-labelledby="trial-title">
      <div class="trial-shell">
        <div class="trial-copy">
          <span class="trial-kicker">PRUEBA GRATUITA · 24 HORAS</span>
          <h2 id="trial-title">Una cuenta propia, lista al instante.</h2>
          <p>Crea tus credenciales y usa ese mismo correo y contraseña para entrar desde Fénix TV en tu Roku.</p>
          <div class="trial-clock"><b>24h</b><div><strong>Un día completo desde la activación</strong><span>El acceso vence automáticamente a la misma hora del día siguiente.</span></div></div>
          <div class="trial-points">
            <div class="trial-point">Cada persona crea su propia cuenta; no se comparten credenciales.</div>
            <div class="trial-point">No necesitas tarjeta ni se genera ningún cobro.</div>
            <div class="trial-point">Solo se permite una prueba por dispositivo y por correo.</div>
          </div>
        </div>
        <div class="trial-card">
          <div id="trial-message" class="trial-message" role="alert" aria-live="polite"></div>
          <form id="trial-form">
            <h3>Crea y activa tu prueba</h3>
            <p class="help">Elige los datos que después escribirás en tu televisión.</p>
            <label for="trial-email">Correo electrónico</label>
            <input id="trial-email" name="email" type="email" autocomplete="email" autocapitalize="none" required maxlength="254">
            <label for="trial-password">Contraseña</label>
            <div class="password-field"><input id="trial-password" name="password" type="password" autocomplete="new-password" required minlength="8" maxlength="128"><button class="password-toggle" type="button" data-password="trial-password" aria-label="Mostrar contraseña">◉</button></div>
            <div class="trial-actions"><button id="close-trial" class="trial-secondary" type="button">VOLVER</button><button class="primary" type="submit">CREAR CUENTA Y ACTIVAR</button></div>
            <div class="trial-terms">Al continuar aceptas que la prueba dura exactamente 24 horas y no puede repetirse en este dispositivo.</div>
          </form>
          <div id="trial-success" class="trial-success hidden">
            <div class="success-icon">✓</div>
            <h3>¡Tu prueba ya está activa!</h3>
            <p>Abre Fénix TV en tu Roku e inicia sesión con las credenciales que acabas de crear.</p>
            <div class="trial-account"><div><span>Cuenta</span><strong id="trial-result-email">—</strong></div><div><span>Vence exactamente</span><strong id="trial-result-expiry">—</strong></div></div>
            <a class="trial-panel-link" href="/panel">ENTRAR A MI CUENTA</a>
          </div>
        </div>
      </div>
    </section>
    <section class="roadmap" aria-labelledby="roadmap-title">
      <div class="roadmap-head"><div><h2 id="roadmap-title">Tres pasos y tu TV queda lista</h2><p>El estado avanza contigo durante la activación.</p></div><span class="roadmap-safe">Proceso protegido de principio a fin</span></div>
      <ol id="activation-steps" class="steps">
        <li class="step active" data-stage="1"><b>01</b><div><strong id="stage-1-title">Crea tu cuenta</strong><span id="stage-1-copy">Escribe el código de tu TV y crea tu cuenta.</span></div></li>
        <li class="step waiting" data-stage="2"><b>02</b><div><strong id="stage-2-title">Autoriza el pago</strong><span id="stage-2-copy">Completa el cobro mensual dentro de Mercado Pago.</span></div></li>
        <li class="step waiting" data-stage="3"><b>03</b><div><strong id="stage-3-title">Entra desde Roku</strong><span id="stage-3-copy">Tu TV entra sola cuando se acredita el cobro.</span></div></li>
      </ol>
    </section>
    <footer>Prueba gratuita: 24 horas, una por dispositivo. Suscripción: $35 MXN y 30 días por cada pago aprobado. Renovación mensual administrada por Mercado Pago.</footer>
  </main>
  <script nonce="${nonce}">
    (function(){
      var message=document.getElementById("message"),trialSection=document.getElementById("trial-section"),trialMessage=document.getElementById("trial-message"),openTrial=document.getElementById("open-trial"),trialForm=document.getElementById("trial-form"),trialSuccess=document.getElementById("trial-success"),volatileTrialDeviceId="";
      function setStage(stage,allDone){document.querySelectorAll("[data-stage]").forEach(function(item){var number=Number(item.dataset.stage);item.className="step "+(allDone||number<stage?"done":number===stage?"active":"waiting");});}
      function setRoadmapMode(mode){var trial=mode==="trial";document.getElementById("stage-1-title").textContent="Crea tu cuenta";document.getElementById("stage-1-copy").textContent=trial?"Elige un correo nuevo y una contraseña segura.":"Escribe el código de tu TV y crea tu cuenta.";document.getElementById("stage-2-title").textContent=trial?"Activación inmediata":"Autoriza el pago";document.getElementById("stage-2-copy").textContent=trial?"Recibe exactamente 24 horas sin registrar tarjeta.":"Completa el cobro mensual dentro de Mercado Pago.";document.getElementById("stage-3-title").textContent="Entra desde Roku";document.getElementById("stage-3-copy").textContent=trial?"Usa en tu TV el correo y contraseña que creaste.":"Tu TV entra sola cuando se acredita el cobro.";}
      function show(kind,text){message.className="message show "+kind;message.textContent=text;window.scrollTo({top:0,behavior:"smooth"});}
      function showTrial(kind,text){trialMessage.className="trial-message show "+kind;trialMessage.textContent=text;}
      function busy(form,on){var button=form.querySelector("button[type=submit]");button.disabled=on;button.textContent=on?"PROCESANDO...":button.dataset.label;}
      function randomDeviceId(){var bytes=new Uint8Array(32);crypto.getRandomValues(bytes);return Array.prototype.map.call(bytes,function(byte){return byte.toString(16).padStart(2,"0");}).join("");}
      function getTrialDeviceId(){if(volatileTrialDeviceId)return volatileTrialDeviceId;try{var stored=localStorage.getItem("fenix_trial_device_id")||"";if(/^[0-9a-f]{64}$/.test(stored)){volatileTrialDeviceId=stored;return stored;}volatileTrialDeviceId=randomDeviceId();localStorage.setItem("fenix_trial_device_id",volatileTrialDeviceId);return volatileTrialDeviceId;}catch(error){volatileTrialDeviceId=randomDeviceId();return volatileTrialDeviceId;}}
      function markTrialUsed(){openTrial.disabled=true;openTrial.setAttribute("aria-expanded","false");openTrial.innerHTML="PRUEBA YA UTILIZADA<span>UNA POR DISPOSITIVO</span>";try{localStorage.setItem("fenix_trial_used","1");}catch(error){}}
      function openTrialSection(){if(openTrial.disabled)return;trialSection.classList.remove("hidden");openTrial.setAttribute("aria-expanded","true");setRoadmapMode("trial");setStage(1,false);setTimeout(function(){trialSection.scrollIntoView({behavior:"smooth",block:"start"});document.getElementById("trial-email").focus({preventScroll:true});},40);}
      function closeTrialSection(){trialSection.classList.add("hidden");openTrial.setAttribute("aria-expanded","false");trialMessage.className="trial-message";trialMessage.textContent="";setRoadmapMode("paid");setStage(1,false);}
      document.querySelectorAll(".primary").forEach(function(button){button.dataset.label=button.textContent;});
      document.querySelectorAll("[data-password]").forEach(function(button){button.addEventListener("click",function(){var input=document.getElementById(button.dataset.password),show=input.type==="password";input.type=show?"text":"password";button.textContent=show?"◎":"◉";button.setAttribute("aria-label",show?"Ocultar contraseña":"Mostrar contraseña");});});
      openTrial.addEventListener("click",openTrialSection);
      document.getElementById("close-trial").addEventListener("click",closeTrialSection);
      var codeInput=document.getElementById("claim-code"),KEY="fenix_act_code",pollTimer=null;
      codeInput.addEventListener("input",function(event){
        var value=event.target.value.toUpperCase().replace(/[^0-9A-F]/g,"").slice(0,10);
        event.target.value=value.length>5?value.slice(0,5)+"-"+value.slice(5):value;
      });
      function setWait(kind,title,copy){
        document.getElementById("subscribe").classList.remove("active");
        document.getElementById("waiting").classList.add("active");
        document.getElementById("wait-spin").classList.toggle("hidden",kind!=="wait");
        document.getElementById("wait-ok").classList.toggle("hidden",kind!=="ok");
        document.getElementById("wait-back").classList.toggle("hidden",kind!=="stop");
        document.getElementById("wait-title").textContent=title;
        document.getElementById("wait-copy").textContent=copy;
        setStage(kind==="ok"?3:2,kind==="ok");
      }
      function stopPoll(){if(pollTimer){clearInterval(pollTimer);pollTimer=null;}}
      function pollActivation(code){
        stopPoll();var started=Date.now();
        setWait("wait","Confirmando tu pago...","Mercado Pago está acreditando el cobro. No cierres esta página; tu TV entrará sola.");
        async function check(){
          try{
            var response=await fetch("/api/activation/status",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({activationCode:code})});
            var data=await response.json().catch(function(){return{};});
            if(data.status==="active"){stopPoll();try{localStorage.removeItem(KEY);}catch(e){}setWait("ok","¡Listo!","Tu pago fue acreditado. Tu TV entrará a Fénix TV en unos segundos.");return;}
            if(data.status==="unknown"){stopPoll();setWait("stop","Código no encontrado","El código de la TV venció. Actualiza la pantalla de tu TV e inténtalo de nuevo.");return;}
          }catch(e){}
          if(Date.now()-started>20*60000){stopPoll();setWait("stop","Aún no vemos tu pago","Si ya pagaste, puede tardar unos minutos. Vuelve a esta página en un rato; tu TV entrará sola.");}
        }
        check();pollTimer=setInterval(check,4000);
      }
      document.getElementById("wait-back").addEventListener("click",function(){stopPoll();document.getElementById("waiting").classList.remove("active");document.getElementById("subscribe").classList.add("active");setStage(1,false);});
      document.getElementById("subscribe").addEventListener("submit",async function(event){
        event.preventDefault();var form=event.currentTarget;busy(form,true);
        try{
          var code=form.activationCode.value;
          var response=await fetch("/api/billing/subscribe",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:form.email.value,password:form.password.value,activationCode:code})});
          var data=await response.json();if(!response.ok||!data.success)throw new Error(data.error||"No fue posible iniciar el cobro.");
          try{localStorage.setItem(KEY,code);}catch(e){}
          if(data.checkoutUrl){setStage(2,false);show("info","Abriendo Mercado Pago de forma segura...");window.location.assign(data.checkoutUrl);return;}
          pollActivation(code);
        }catch(error){show("error",error.message||"No fue posible continuar.");}finally{busy(form,false);}
      });
      trialForm.addEventListener("submit",async function(event){
        event.preventDefault();var form=event.currentTarget;showTrial("info","Creando tu cuenta y activando las 24 horas...");busy(form,true);
        try{
          var response=await fetch("/api/trial/start",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:form.email.value,password:form.password.value,trialDeviceId:getTrialDeviceId()})});
          var data=await response.json().catch(function(){return{};});
          if(!response.ok||!data.success){var failure=new Error(data.error||"No fue posible activar la prueba.");failure.code=data.code||"trial_error";throw failure;}
          markTrialUsed();form.password.value="";form.classList.add("hidden");trialMessage.className="trial-message";trialSuccess.classList.remove("hidden");document.getElementById("trial-result-email").textContent=data.email;document.getElementById("trial-result-expiry").textContent=new Date(data.expiresAt).toLocaleString("es-MX",{dateStyle:"long",timeStyle:"short"});setRoadmapMode("trial");setStage(3,false);
        }catch(error){if(error.code==="trial_device_used")markTrialUsed();showTrial("error",error.message||"No fue posible activar la prueba.");}
        finally{busy(form,false);}
      });
      try{if(localStorage.getItem("fenix_trial_used")==="1")markTrialUsed();}catch(error){}
      var initial=${initialMessage};
      var qs=new URLSearchParams(location.search),urlCode=(qs.get("codigo")||qs.get("code")||"").toUpperCase(),savedCode="";
      try{savedCode=localStorage.getItem(KEY)||"";}catch(e){}
      if(initial){setRoadmapMode("paid");var backCode=urlCode||savedCode;if(backCode){codeInput.value=backCode;pollActivation(backCode);}else{setStage(2,false);show("info",initial);}}
      else if(urlCode){codeInput.value=urlCode;codeInput.dispatchEvent(new Event("input"));}
    })();
  </script>
</body>
</html>`;
}

function adminPageResponse() {
  const nonce = randomToken(16);
  return htmlResponse(adminHtml(nonce), nonce);
}

function adminHtml(nonce) {
  return `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="theme-color" content="#090c12">
  <title>Panel Fénix TV</title>
  <style nonce="${nonce}">
    :root{color-scheme:dark;--bg:#05070c;--panel:#0e1623;--panel2:#151f2f;--panel3:#192538;--line:#2b3a50;--line2:#41536d;--text:#f7f9ff;--muted:#9eabc0;--blue:#536cff;--violet:#785bff;--cyan:#70e6ff;--green:#5ce5a2;--red:#ff647c;--yellow:#ffca65;--accent:#ff3d68;--shadow:0 25px 75px #0008}
    *{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:radial-gradient(circle at 0 0,#18386666,transparent 30%),radial-gradient(circle at 100% 0,#5d1f4560,transparent 25%),var(--bg);color:var(--text);font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}.hidden{display:none!important}button,input,select{font:inherit}.muted{color:var(--muted)}button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid #70e6ff55;outline-offset:3px}
    .login{position:relative;min-height:100vh;display:grid;place-items:center;padding:24px}.login:before{content:"";position:fixed;inset:0;pointer-events:none;background-image:linear-gradient(#ffffff05 1px,transparent 1px),linear-gradient(90deg,#ffffff05 1px,transparent 1px);background-size:72px 72px;mask-image:radial-gradient(circle at center,#000,transparent 72%)}.login-card{position:relative;overflow:hidden;width:min(480px,100%);background:linear-gradient(180deg,#17243af7,#0a111dfb);border:1px solid #40526d;border-radius:30px;padding:38px;box-shadow:var(--shadow)}.login-card:before{content:"";position:absolute;inset:0 0 auto;height:4px;background:linear-gradient(90deg,var(--accent),var(--violet),var(--cyan))}.login-card>*{position:relative}.logo{display:flex;align-items:center;gap:11px;font-weight:950;letter-spacing:.1em;font-size:20px}.logo-mark{position:relative;display:grid;place-items:center;width:42px;height:42px;border-radius:14px;background:linear-gradient(145deg,var(--accent),var(--violet) 60%,var(--blue));box-shadow:0 12px 30px #4247dd52}.logo-mark:after{content:"";position:absolute;inset:4px;border:1px solid #ffffff38;border-radius:11px}.admin-badge{display:inline-flex;margin-top:34px;padding:7px 10px;border:1px solid #70e6ff42;border-radius:999px;background:#70e6ff0c;color:var(--cyan);font-size:12px;font-weight:900;letter-spacing:.11em;text-transform:uppercase}.login h1{margin:14px 0 9px;font-size:32px;letter-spacing:-.03em}.login-card>p{line-height:1.55}.security-note{display:flex;gap:9px;align-items:flex-start;margin-top:20px;padding:13px;border:1px solid #28384e;border-radius:14px;background:#0a111c;color:#9eabc0;font-size:12px;line-height:1.45}.security-note b{color:var(--green)}label{display:block;margin:20px 0 8px;font-size:14px;font-weight:850}input,select{width:100%;min-height:48px;background:#060a12;color:var(--text);border:1px solid var(--line);border-radius:13px;padding:13px 14px;outline:none}input:focus,select:focus{border-color:var(--cyan);box-shadow:0 0 0 4px #70e6ff18}.password-wrap{position:relative}.password-wrap input{padding-right:55px}.password-eye{position:absolute;right:7px;top:4px;width:42px;height:40px;border:0;border-radius:10px;background:#22314a;color:#edf3ff;cursor:pointer}.btn{display:inline-flex;align-items:center;justify-content:center;min-height:44px;border:0;border-radius:13px;padding:11px 15px;background:linear-gradient(120deg,#4058d6,#6c58ee);color:white;font-size:14px;font-weight:900;cursor:pointer;box-shadow:0 9px 26px #2939b33d;transition:.2s ease;text-decoration:none}.btn:hover,.mini:hover{filter:brightness(1.1);transform:translateY(-2px)}.btn.secondary{background:#1c293c;border:1px solid #3b4d67;box-shadow:none}.btn.danger{background:#762a3a}.login .btn{width:100%;margin-top:22px;padding:14px}.error{color:#ff9cab;min-height:22px;font-size:14px;margin-top:12px}
    .app{min-height:100vh}.top{position:sticky;top:0;z-index:5;display:flex;align-items:center;justify-content:space-between;gap:18px;padding:13px max(20px,calc((100% - 1380px)/2));background:#070b12e8;border-bottom:1px solid var(--line);backdrop-filter:blur(20px)}.top-actions{display:flex;gap:8px;flex-wrap:wrap}.container{width:min(1380px,calc(100% - 32px));margin:30px auto 64px}.heading{display:flex;justify-content:space-between;gap:20px;align-items:end;margin-bottom:16px;padding:27px;border:1px solid #3b4d69;border-radius:23px;background:linear-gradient(120deg,#17325ee8,#2b1b44e8);box-shadow:0 20px 52px #0003}.heading h1{margin:0 0 7px;font-size:36px;letter-spacing:-.035em}.heading p{margin:0;max-width:900px;line-height:1.5}.heading #updated{flex:0 0 auto;font-size:12px}
    .ops-flow{display:grid;grid-template-columns:repeat(3,1fr);gap:11px;margin-bottom:20px}.ops-step{position:relative;display:grid;grid-template-columns:auto 1fr;gap:12px;align-items:center;min-height:82px;padding:15px;border:1px solid var(--line);border-radius:17px;background:linear-gradient(145deg,#121c2b,#0b121d);overflow:hidden}.ops-step:before{content:"";position:absolute;inset:0 auto 0 0;width:3px;background:linear-gradient(var(--accent),var(--violet))}.ops-step b{display:grid;place-items:center;width:39px;height:39px;border-radius:13px;background:#1d2b42;color:var(--cyan);font-size:12px}.ops-step strong,.ops-step span{display:block}.ops-step strong{font-size:14px}.ops-step span{margin-top:4px;color:var(--muted);font-size:12px;line-height:1.35}.stats{display:grid;grid-template-columns:repeat(6,1fr);gap:12px;margin-bottom:22px}.stat{position:relative;overflow:hidden;background:linear-gradient(145deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:18px;padding:18px;box-shadow:0 14px 35px #0002}.stat:after{content:"";position:absolute;width:64px;height:64px;right:-32px;bottom:-32px;border-radius:50%;background:#6677ff18}.stat span{display:block;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.07em;font-weight:800}.stat strong{display:block;margin-top:9px;font-size:29px}.stat.active{border-color:#2d624c}.stat.active strong{color:var(--green)}.stat.warn{border-color:#6a5227}.stat.warn strong{color:var(--yellow)}
    .filters{display:grid;grid-template-columns:1fr 210px auto;gap:10px;background:linear-gradient(145deg,#121c2b,#0b121d);border:1px solid var(--line);border-radius:17px;padding:13px;margin-bottom:14px}.filters .btn{white-space:nowrap}.panel{background:linear-gradient(180deg,#111a28,#0a111b);border:1px solid var(--line);border-radius:20px;overflow:hidden;margin-bottom:22px;box-shadow:0 18px 50px #0002}.panel-title{display:flex;justify-content:space-between;align-items:center;padding:19px 20px;border-bottom:1px solid var(--line);background:#111a28}.panel-title h2{font-size:18px;margin:0}.table-wrap{overflow:auto}table{width:100%;border-collapse:separate;border-spacing:0;min-width:980px}th,td{text-align:left;padding:14px;border-bottom:1px solid #222e40;font-size:13px}th{position:sticky;top:0;z-index:1;color:#adbacd;font-size:11px;text-transform:uppercase;letter-spacing:.07em;background:#090f18}tbody tr{transition:background .15s ease}tbody tr:hover{background:#172337}tbody tr:last-child td{border-bottom:0}.pill{display:inline-flex;border-radius:999px;padding:6px 10px;font-size:11px;font-weight:900;text-transform:uppercase}.pill.active{background:#164934;color:#7af0b3}.pill.expired,.pill.inactive{background:#3b3340;color:#d7c3dd}.pill.past_due{background:#59431c;color:#ffd274}.pill.canceled,.pill.revoked{background:#5b2330;color:#ffacb9}.actions{display:flex;gap:6px;flex-wrap:wrap}.mini{border:1px solid #3b4b64;background:#1d293b;color:white;border-radius:10px;padding:8px 10px;font-size:11px;font-weight:850;cursor:pointer;transition:.18s ease}.mini.activate{border-color:#2c865c;background:#164934;color:#8ff5bd}.mini.red{border-color:#713244;color:#ff9bac}.empty{text-align:center;color:var(--muted);padding:34px}.flash{position:fixed;right:18px;bottom:18px;z-index:30;max-width:430px;padding:14px 17px;border-radius:13px;background:#1a6d49;color:white;box-shadow:0 15px 50px #0008}.flash.bad{background:#852d40}.modal{position:fixed;inset:0;z-index:25;display:grid;place-items:center;padding:20px;background:#02050bd9;backdrop-filter:blur(12px)}.modal-card{width:min(760px,100%);max-height:90vh;overflow:auto;background:linear-gradient(180deg,#17243a,#0a111c);border:1px solid #425471;border-radius:25px;box-shadow:0 32px 100px #000c}.modal-head{position:sticky;top:0;z-index:2;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:20px 22px;background:#131d2bee;border-bottom:1px solid var(--line);backdrop-filter:blur(12px)}.modal-head h2{margin:0}.modal-body{padding:22px}.close{border:0;width:40px;height:40px;border-radius:12px;background:#26344a;color:#fff;cursor:pointer}.detail-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:20px}.detail-box{border:1px solid #2b3a50;border-radius:15px;padding:15px;background:#0e1725}.detail-box span,.detail-box strong{display:block}.detail-box span{color:var(--muted);font-size:11px;text-transform:uppercase}.detail-box strong{margin-top:7px}.device-row{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:14px;border:1px solid #2b3a50;border-radius:14px;background:#0e1725;margin-top:9px}.device-row span{display:block;color:var(--muted);font-size:12px;line-height:1.45;margin-top:3px}.form-actions{display:flex;justify-content:flex-end;gap:10px;margin-top:22px}.form-grid{display:grid;grid-template-columns:1fr 150px;gap:12px}.form-grid .wide{grid-column:1/-1}
    @media(max-width:1100px){.stats{grid-template-columns:repeat(3,1fr)}}@media(max-width:760px){.login-card{padding:30px 22px}.stats{grid-template-columns:repeat(2,1fr)}.ops-flow{grid-template-columns:1fr}.filters{grid-template-columns:1fr}.heading{display:block;padding:22px}.heading #updated{margin-top:12px}.top{align-items:flex-start}.top-actions{justify-content:flex-end}.btn{padding:10px}.container{width:min(100% - 20px,1380px);margin-top:20px}.detail-grid{grid-template-columns:1fr}.device-row{align-items:flex-start;flex-direction:column}.form-grid{grid-template-columns:1fr}.form-grid .wide{grid-column:auto}}
  </style>
</head>
<body>
  <section id="login" class="login">
    <form id="login-form" class="login-card">
      <div class="logo"><span class="logo-mark">◆</span> FÉNIX TV</div>
      <div class="admin-badge">Centro de control</div>
      <h1>Panel administrativo</h1>
      <p class="muted">Gestiona clientes, accesos, pagos confirmados y televisiones desde un solo lugar.</p>
      <label for="admin-password">Contraseña administrativa</label>
      <div class="password-wrap"><input id="admin-password" type="password" autocomplete="current-password" required><button id="admin-eye" class="password-eye" type="button" aria-label="Mostrar contraseña">◉</button></div>
      <button class="btn" type="submit">ENTRAR AL PANEL</button>
      <div id="login-error" class="error" role="alert"></div>
      <div class="security-note"><b>●</b><span>Acceso protegido. La sesión administrativa se cierra automáticamente después de 12 horas.</span></div>
    </form>
  </section>
  <section id="app" class="app hidden">
    <header class="top">
      <div class="logo"><span class="logo-mark">◆</span> FÉNIX TV</div>
      <div class="top-actions">
        <button id="new-user" class="btn" type="button">+ Usuario</button>
        <a class="btn secondary" href="/api/admin/export/users.csv">Exportar CSV</a>
        <button id="logout" class="btn secondary" type="button">Salir</button>
      </div>
    </header>
    <main class="container">
      <div class="heading"><div><h1>Suscripciones</h1><p class="muted">El estado se actualiza con cada webhook de Mercado Pago. Las activaciones manuales no se contabilizan como pagos.</p></div><div id="updated" class="muted"></div></div>
      <section class="ops-flow" aria-label="Flujo administrativo">
        <article class="ops-step"><b>01</b><div><strong>Identifica al cliente</strong><span>Busca su correo o crea una cuenta manual.</span></div></article>
        <article class="ops-step"><b>02</b><div><strong>Gestiona el acceso</strong><span>Activa, extiende, bloquea o revisa pagos.</span></div></article>
        <article class="ops-step"><b>03</b><div><strong>Controla sus TV</strong><span>Consulta, libera o revoca dispositivos vinculados.</span></div></article>
      </section>
      <section class="stats">
        <article class="stat"><span>Registrados</span><strong id="s-users">0</strong></article>
        <article class="stat active"><span>Activos</span><strong id="s-active">0</strong></article>
        <article class="stat warn"><span>Sin acceso</span><strong id="s-inactive">0</strong></article>
        <article class="stat"><span>Bloqueados</span><strong id="s-blocked">0</strong></article>
        <article class="stat"><span>Dispositivos</span><strong id="s-devices">0</strong></article>
        <article class="stat active"><span>Ingresos aprobados</span><strong id="s-revenue">$0</strong></article>
      </section>
      <section class="filters">
        <input id="search" type="search" placeholder="Buscar por correo...">
        <select id="status"><option value="all">Todos los estados</option><option value="active">Activos</option><option value="expired">Vencidos</option><option value="past_due">Pago pendiente</option><option value="canceled">Cancelados</option><option value="revoked">Bloqueados</option><option value="inactive">Sin pago</option></select>
        <button id="refresh" class="btn secondary" type="button">Actualizar</button>
      </section>
      <section class="panel">
        <div class="panel-title"><h2>Clientes registrados</h2><span id="user-count" class="muted"></span></div>
        <div class="table-wrap"><table><thead><tr><th>Correo</th><th>Estado</th><th>Inicio</th><th>Vencimiento</th><th>Restantes</th><th>TV</th><th>Último pago</th><th>Acciones</th></tr></thead><tbody id="users-body"></tbody></table></div>
      </section>
      <section class="panel">
        <div class="panel-title"><h2>Pagos recientes</h2><span class="muted">Mercado Pago</span></div>
        <div class="table-wrap"><table><thead><tr><th>Correo</th><th>ID de pago</th><th>Estado</th><th>Monto</th><th>Aprobado</th><th>Registrado</th></tr></thead><tbody id="payments-body"></tbody></table></div>
      </section>
    </main>
  </section>
  <section id="detail-modal" class="modal hidden" aria-modal="true" role="dialog">
    <div class="modal-card"><div class="modal-head"><div><h2 id="detail-title">Detalle del cliente</h2><div id="detail-email" class="muted"></div></div><button class="close" type="button" data-close="detail-modal">✕</button></div><div id="detail-body" class="modal-body"></div></div>
  </section>
  <section id="user-modal" class="modal hidden" aria-modal="true" role="dialog">
    <form id="new-user-form" class="modal-card"><div class="modal-head"><div><h2>Crear usuario</h2><div class="muted">Alta manual sin modificar registros de Mercado Pago</div></div><button class="close" type="button" data-close="user-modal">✕</button></div><div class="modal-body"><div class="form-grid"><div class="wide"><label for="new-email">Correo electrónico</label><input id="new-email" name="email" type="email" autocomplete="off" required maxlength="254"></div><div><label for="new-password">Contraseña temporal</label><div class="password-wrap"><input id="new-password" name="password" type="password" minlength="8" maxlength="128" required><button id="new-password-eye" class="password-eye" type="button" aria-label="Mostrar contraseña">◉</button></div></div><div><label for="new-days">Días iniciales</label><input id="new-days" name="days" type="number" min="0" max="3660" value="30" required></div></div><div id="new-user-error" class="error"></div><div class="form-actions"><button class="btn secondary" type="button" data-close="user-modal">Cancelar</button><button class="btn" type="submit">CREAR USUARIO</button></div></div></form>
  </section>
  <div id="flash" class="flash hidden"></div>
  <script nonce="${nonce}">
    (function(){
      var login=document.getElementById("login"),app=document.getElementById("app"),flash=document.getElementById("flash");
      function esc(value){return String(value==null?"":value).replace(/[&<>"']/g,function(char){return({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[char];});}
      function date(value){if(!value)return "—";var parsed=new Date(value);return isNaN(parsed)?"—":parsed.toLocaleString("es-MX",{dateStyle:"short",timeStyle:"short"});}
      function money(value){return Number(value||0).toLocaleString("es-MX",{style:"currency",currency:"MXN"});}
      function statusName(value){return({active:"Activo",expired:"Vencido",past_due:"Pago pendiente",canceled:"Cancelado",revoked:"Bloqueado",inactive:"Sin pago"})[value]||value;}
      function paymentStatusName(value){return({approved:"Aprobado",pending:"Pendiente",authorized:"Autorizado",rejected:"Rechazado",refunded:"Reembolsado",cancelled:"Cancelado",canceled:"Cancelado",charged_back:"Contracargo"})[value]||value;}
      function notify(text,bad){flash.textContent=text;flash.className="flash"+(bad?" bad":"");setTimeout(function(){flash.className="flash hidden";},3500);}
      async function api(path,options){var response=await fetch(path,options||{});var type=response.headers.get("content-type")||"";var data=type.indexOf("json")>=0?await response.json():{};if(response.status===401){showLogin();throw new Error(data.error||"Sesión vencida.");}if(!response.ok||data.success===false)throw new Error(data.error||"No fue posible completar la operación.");return data;}
      function showLogin(){app.classList.add("hidden");login.classList.remove("hidden");}
      function showApp(){login.classList.add("hidden");app.classList.remove("hidden");}
      function togglePassword(input,button){var show=input.type==="password";input.type=show?"text":"password";button.textContent=show?"◎":"◉";button.setAttribute("aria-label",show?"Ocultar contraseña":"Mostrar contraseña");}
      document.getElementById("admin-eye").addEventListener("click",function(){togglePassword(document.getElementById("admin-password"),this);});
      document.getElementById("new-password-eye").addEventListener("click",function(){togglePassword(document.getElementById("new-password"),this);});
      function openModal(id){document.getElementById(id).classList.remove("hidden");}
      function closeModal(id){document.getElementById(id).classList.add("hidden");}
      document.querySelectorAll("[data-close]").forEach(function(button){button.addEventListener("click",function(){closeModal(button.dataset.close);});});
      document.getElementById("login-form").addEventListener("submit",async function(event){event.preventDefault();var error=document.getElementById("login-error");error.textContent="";try{await api("/api/admin/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:document.getElementById("admin-password").value})});document.getElementById("admin-password").value="";showApp();await loadAll();}catch(reason){error.textContent=reason.message;}});
      document.getElementById("logout").addEventListener("click",async function(){try{await fetch("/api/admin/logout",{method:"POST"});}finally{showLogin();}});
      async function loadAll(){try{var query=encodeURIComponent(document.getElementById("search").value);var status=encodeURIComponent(document.getElementById("status").value);var values=await Promise.all([api("/api/admin/summary"),api("/api/admin/users?q="+query+"&status="+status),api("/api/admin/payments?limit=100")]);renderSummary(values[0]);renderUsers(values[1]);renderPayments(values[2]);document.getElementById("updated").textContent="Actualizado: "+new Date().toLocaleTimeString("es-MX");}catch(reason){notify(reason.message,true);}}
      function renderSummary(data){document.getElementById("s-users").textContent=data.users;document.getElementById("s-active").textContent=data.active;document.getElementById("s-inactive").textContent=data.inactive;document.getElementById("s-blocked").textContent=data.blocked;document.getElementById("s-devices").textContent=data.devices;document.getElementById("s-revenue").textContent=money(data.approvedRevenueMxn);}
      function renderUsers(data){var body=document.getElementById("users-body");document.getElementById("user-count").textContent=data.items.length+" mostrados";if(!data.items.length){body.innerHTML='<tr><td colspan="8" class="empty">No hay usuarios con este filtro.</td></tr>';return;}body.innerHTML=data.items.map(function(item){var blockAction=item.blocked?"unblock":"block";var blockLabel=item.blocked?"Desbloquear":"Bloquear";var activateButton=!item.blocked&&item.status!=="active"?"<button class='mini activate' data-action='activate' data-id='"+esc(item.id)+"'>Activar 30 días</button>":"";return "<tr><td><strong>"+esc(item.email)+"</strong><br><span class=muted>"+esc(item.providerStatus||"")+"</span></td><td><span class='pill "+esc(item.status)+"'>"+esc(statusName(item.status))+"</span></td><td>"+date(item.startsAt)+"</td><td>"+date(item.expiresAt)+"</td><td><strong>"+item.daysRemaining+" días</strong></td><td>"+item.devicesUsed+"/"+item.deviceLimit+"</td><td>"+date(item.lastPaymentAt)+"</td><td><div class=actions><button class='mini' data-action='detail' data-id='"+esc(item.id)+"'>Ver cliente</button>"+activateButton+"<button class=mini data-action=extend data-id='"+esc(item.id)+"'>Agregar días</button><button class=mini data-action='"+blockAction+"' data-id='"+esc(item.id)+"'>"+blockLabel+"</button><button class='mini red' data-action=reset data-id='"+esc(item.id)+"'>Liberar TV</button></div></td></tr>";}).join("");}
      function renderPayments(data){var body=document.getElementById("payments-body");if(!data.items.length){body.innerHTML='<tr><td colspan="6" class="empty">Todavía no hay pagos registrados.</td></tr>';return;}body.innerHTML=data.items.map(function(item){return "<tr><td>"+esc(item.email)+"</td><td>"+esc(item.providerPaymentId)+"</td><td><span class='pill "+(item.status==="approved"?"active":"past_due")+"'>"+esc(paymentStatusName(item.status))+"</span></td><td>"+money(item.amountMxn)+" "+esc(item.currency)+"</td><td>"+date(item.approvedAt)+"</td><td>"+date(item.createdAt)+"</td></tr>";}).join("");}
      async function openUserDetail(id){var data=await api("/api/admin/users/"+id);document.getElementById("detail-title").textContent=data.user.profileName||"Detalle del cliente";document.getElementById("detail-email").textContent=data.user.email;var subscription=data.subscription||{},devices=data.devices||[];document.getElementById("detail-body").innerHTML='<div class="detail-grid"><div class="detail-box"><span>Estado</span><strong>'+esc(statusName(subscription.accessStatus||"—"))+'</strong></div><div class="detail-box"><span>Días restantes</span><strong>'+Number(subscription.daysRemaining||0)+'</strong></div><div class="detail-box"><span>Vencimiento</span><strong>'+date(subscription.expires_at)+'</strong></div></div><h3>Dispositivos vinculados</h3>'+(devices.length?devices.map(function(device,index){var removed=Boolean(device.revoked_at);return '<div class="device-row"><div><strong>Roku '+(index+1)+'</strong><span>'+esc(device.platform||"roku")+' · App '+esc(device.app_version||"—")+' · Último acceso '+date(device.last_seen_at)+(removed?' · Eliminado':'')+'</span></div>'+(removed?'':'<button class="mini red" type="button" data-remove-device="'+esc(device.id)+'" data-user="'+esc(id)+'">Eliminar dispositivo</button>')+'</div>';}).join(""):'<div class="empty">No hay dispositivos registrados.</div>');openModal("detail-modal");}
      document.getElementById("users-body").addEventListener("click",async function(event){var button=event.target.closest("button[data-action]");if(!button)return;var id=button.dataset.id,action=button.dataset.action;try{if(action==="detail"){await openUserDetail(id);return;}if(action==="activate"){if(!confirm("¿Activar esta cuenta por 30 días? Esta acción no registra un pago en Mercado Pago."))return;button.disabled=true;await api("/api/admin/users/"+id+"/activate",{method:"POST"});notify("Cuenta activada por 30 días.");}else if(action==="extend"){var days=prompt("¿Cuántos días deseas agregar?","30");if(days===null)return;await api("/api/admin/users/"+id+"/extend",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({days:Number(days),note:"Extensión desde el panel"})});notify("Acceso extendido.");}else if(action==="block"||action==="unblock"){if(!confirm(action==="block"?"¿Bloquear esta cuenta?":"¿Desbloquear esta cuenta?"))return;await api("/api/admin/users/"+id+"/"+action,{method:"POST"});notify(action==="block"?"Cuenta bloqueada.":"Cuenta desbloqueada.");}else if(action==="reset"){if(!confirm("¿Liberar todos los dispositivos de esta cuenta? Tendrá que iniciar sesión nuevamente."))return;await api("/api/admin/users/"+id+"/reset-devices",{method:"POST"});notify("Dispositivos liberados.");}await loadAll();}catch(reason){notify(reason.message,true);}});
      document.getElementById("detail-body").addEventListener("click",async function(event){var button=event.target.closest("button[data-remove-device]");if(!button)return;if(!confirm("¿Eliminar este dispositivo? Su sesión se cerrará automáticamente."))return;button.disabled=true;try{await api("/api/admin/devices/"+button.dataset.removeDevice,{method:"DELETE"});notify("Dispositivo eliminado y sesión cerrada.");await openUserDetail(button.dataset.user);await loadAll();}catch(reason){notify(reason.message,true);button.disabled=false;}});
      document.getElementById("new-user").addEventListener("click",function(){document.getElementById("new-user-error").textContent="";openModal("user-modal");});
      document.getElementById("new-user-form").addEventListener("submit",async function(event){event.preventDefault();var form=event.currentTarget,error=document.getElementById("new-user-error"),button=form.querySelector("button[type=submit]");error.textContent="";button.disabled=true;try{await api("/api/admin/users",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email:form.email.value,password:form.password.value,days:Number(form.days.value)})});form.reset();document.getElementById("new-days").value="30";closeModal("user-modal");notify("Usuario creado.");await loadAll();}catch(reason){error.textContent=reason.message;}finally{button.disabled=false;}});
      document.getElementById("refresh").addEventListener("click",loadAll);document.getElementById("status").addEventListener("change",loadAll);var timer;document.getElementById("search").addEventListener("input",function(){clearTimeout(timer);timer=setTimeout(loadAll,350);});
      (async function(){try{await api("/api/admin/session");showApp();await loadAll();}catch{showLogin();}})();
    })();
  </script>
</body>
</html>`;
}

export const __test = {
  normalizeEmail,
  validateEmail,
  normalizeDeviceHash,
  normalizeTrialDeviceId,
  normalizeActivationCode,
  activationCodeForHash,
  deriveAccessState,
  daysRemaining,
  addDays,
  createPasswordRecord,
  verifyPassword,
  sha256Hex,
};
