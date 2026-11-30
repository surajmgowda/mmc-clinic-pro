// MMC Clinic Pro — server.js (v2.0)
// Hardened Express + PostgreSQL server with atomic optimistic locking,
// sanitized client payloads, complete 2FA & staff rename endpoints,
// timing-safe auth, cryptographic OTPs, and security headers.

const express = require('express');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;
app.set('trust proxy', 1);

if (!process.env.DATABASE_URL) {
  console.error('Missing DATABASE_URL environment variable. Set it to your Postgres connection string.');
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DB_SSL === 'false' ? false : { rejectUnauthorized: false }
});

// ---- Security Headers ----
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=()');
  next();
});

// ---- Timing-Safe String Comparison ----
function timingSafeStrEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

// ---- Stateless HMAC-SHA256 Sessions ----
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
if (!process.env.SESSION_SECRET) {
  console.warn('WARNING: SESSION_SECRET not set. Sessions will reset on restart. Set SESSION_SECRET in production.');
}
const SESSION_MAX_AGE_MS = 12 * 60 * 60 * 1000;

function signSession(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}
function verifySession(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [body, sig] = token.split('.');
  if (!body || !sig) return null;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  if (!timingSafeStrEqual(sig, expectedSig)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}
function parseCookies(req) {
  const header = req.headers.cookie;
  const out = {};
  if (!header) return out;
  header.split(';').forEach(part => {
    const idx = part.indexOf('=');
    if (idx === -1) return;
    try {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    } catch {
      out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
    }
  });
  return out;
}
function setSessionCookie(req, res, token) {
  const secure = req.secure || process.env.NODE_ENV === 'production' || process.env.FORCE_SECURE_COOKIE === 'true';
  res.setHeader('Set-Cookie',
    `mmc_session=${encodeURIComponent(token)}; HttpOnly; Path=/; Max-Age=${Math.floor(SESSION_MAX_AGE_MS / 1000)}; SameSite=Lax${secure ? '; Secure' : ''}`);
}
function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'mmc_session=; HttpOnly; Path=/; Max-Age=0; SameSite=Lax');
}
function requireSession(req, res, next) {
  const payload = verifySession(parseCookies(req).mmc_session);
  if (!payload) return res.status(401).json({ error: 'not logged in' });
  req.staffSession = payload;
  next();
}

// ---- Salted scrypt Hashing + Legacy SHA-256 Migration ----
function hashSecretSalted(secret) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(secret), salt, 64).toString('hex');
  return `scrypt$${salt}$${hash}`;
}
function verifySecretSalted(secret, stored) {
  if (typeof stored !== 'string' || !stored.startsWith('scrypt$')) return false;
  const parts = stored.split('$');
  if (parts.length !== 3) return false;
  const [, salt, hash] = parts;
  const check = crypto.scryptSync(String(secret), salt, 64).toString('hex');
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(check, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function looksLegacyHash(stored) {
  return typeof stored === 'string' && stored.length === 64 && /^[0-9a-f]+$/.test(stored);
}
function verifySecretLegacy(secret, stored) {
  const hash = crypto.createHash('sha256').update(String(secret)).digest('hex');
  return timingSafeStrEqual(hash, stored);
}
function verifySecret(secret, stored) {
  if (!stored) return false;
  if (looksLegacyHash(stored)) return verifySecretLegacy(secret, stored);
  return verifySecretSalted(secret, stored);
}
function normalizeRecoveryCode(code) {
  return String(code || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();
}

// ---- TOTP (RFC 6238) for 2FA ----
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function generateBase32Secret(byteLen = 20) {
  const buf = crypto.randomBytes(byteLen);
  let bits = '';
  for (const b of buf) bits += b.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i + 5 <= bits.length; i += 5) {
    out += BASE32_ALPHABET[parseInt(bits.slice(i, i + 5), 2)];
  }
  return out;
}
function base32Decode(str) {
  const cleaned = String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (const c of cleaned) {
    const val = BASE32_ALPHABET.indexOf(c);
    if (val >= 0) bits += val.toString(2).padStart(5, '0');
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}
function verifyTotp(secretBase32, code) {
  const c = String(code || '').replace(/\s/g, '');
  if (!/^\d{6}$/.test(c)) return false;
  const key = base32Decode(secretBase32);
  const now = Date.now();
  for (const delta of [0, -1, 1]) {
    const counter = Math.floor((now + delta * 30000) / 30000);
    const buf = Buffer.alloc(8);
    buf.writeUInt32BE(0, 0);
    buf.writeUInt32BE(counter, 4);
    const hmac = crypto.createHmac('sha1', key).update(buf).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const bin = ((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3];
    const expected = String(bin % 1000000).padStart(6, '0');
    if (timingSafeStrEqual(expected, c)) return true;
  }
  return false;
}

function staffAuthMethodOf(s) {
  if (!s) return 'pin';
  if (s.authMethod === 'password' || s.authMethod === 'pin') return s.authMethod;
  if (s.password && !s.pin) return 'password';
  return 'pin';
}

// ---- Sanitize Sensitive Secrets Before Sending /api/data to Browser ----
function sanitizeForClient(data) {
  const clone = JSON.parse(JSON.stringify(data || {}));
  if (Array.isArray(clone.staff)) {
    clone.staff = clone.staff.map(s => {
      const { pin, password, recoveryHash, totpSecret, totpPendingSecret, ...safe } = s;
      return {
        ...safe,
        hasPin: !!pin,
        hasPassword: !!password,
        hasRecovery: !!recoveryHash,
        totpEnabled: !!s.totpEnabled
      };
    });
  }
  if (clone.clinicInfo && clone.clinicInfo.sms && clone.clinicInfo.sms.apiKey) {
    clone.clinicInfo.sms = {
      ...clone.clinicInfo.sms,
      apiKey: '',
      apiKeySet: true
    };
  }
  return clone;
}

// ---- Merge Sanitized Client Payload Back With Server Secrets ----
function preserveSecretsOnSave(incoming, current, isOwner) {
  const merged = JSON.parse(JSON.stringify(incoming || {}));
  const cur = current || {};
  if (!isOwner) {
    if (cur.clinicInfo) merged.clinicInfo = cur.clinicInfo;
    if (cur.rolePerms) merged.rolePerms = cur.rolePerms;
  } else if (merged.clinicInfo && merged.clinicInfo.sms && !merged.clinicInfo.sms.apiKey && cur.clinicInfo && cur.clinicInfo.sms && cur.clinicInfo.sms.apiKey) {
    merged.clinicInfo.sms.apiKey = cur.clinicInfo.sms.apiKey;
  }

  const prevStaffByName = Object.fromEntries((cur.staff || []).map(s => [s.name, s]));
  if (Array.isArray(merged.staff)) {
    merged.staff = merged.staff.map(s => {
      const prev = prevStaffByName[s.name];
      const clean = { ...s };
      delete clean.hasPin;
      delete clean.hasPassword;
      delete clean.hasRecovery;
      if (prev) {
        clean.pin = (isOwner && s.newPin) ? hashSecretSalted(s.newPin) : prev.pin;
        clean.password = (isOwner && s.newPassword) ? hashSecretSalted(s.newPassword) : prev.password;
        clean.recoveryHash = (isOwner && s.newRecoveryCode) ? hashSecretSalted(normalizeRecoveryCode(s.newRecoveryCode)) : prev.recoveryHash;
        clean.totpSecret = prev.totpSecret;
        clean.totpPendingSecret = prev.totpPendingSecret;
        clean.totpEnabled = prev.totpEnabled;
        if (!isOwner) clean.owner = prev.owner;
      } else if (isOwner) {
        if (s.newPin) clean.pin = hashSecretSalted(s.newPin);
        if (s.newPassword) clean.password = hashSecretSalted(s.newPassword);
        if (s.newRecoveryCode) clean.recoveryHash = hashSecretSalted(normalizeRecoveryCode(s.newRecoveryCode));
      }
      delete clean.newPin;
      delete clean.newPassword;
      delete clean.newRecoveryCode;
      return clean;
    });
  }
  return merged;
}

// ---- Server-Side Rate Limiting ----
const loginAttempts = new Map();
const LOCK_THRESHOLD = 5;
const LOCK_BASE_MS = 30 * 1000;
const LOCK_MAX_MS = 15 * 60 * 1000;
function msLockedFor(name) {
  const rec = loginAttempts.get(name);
  if (rec && rec.lockedUntil && Date.now() < rec.lockedUntil) return rec.lockedUntil - Date.now();
  return 0;
}
function recordFailedLogin(name) {
  const rec = loginAttempts.get(name) || { fails: 0, lockCount: 0 };
  rec.fails++;
  if (rec.fails >= LOCK_THRESHOLD) {
    rec.lockCount++;
    rec.lockedUntil = Date.now() + Math.min(LOCK_BASE_MS * Math.pow(2, rec.lockCount - 1), LOCK_MAX_MS);
    rec.fails = 0;
  }
  loginAttempts.set(name, rec);
}
function clearFailedLogins(name) {
  loginAttempts.delete(name);
}

function defaultData() {
  return {
    clinicInfo: { name: 'Male Madeshwara Clinic', shortName: 'MMC', address: '', phone: '', regNo: '' },
    nextPatientSeq: 1,
    nextCertSeq: 1,
    nextTokenSeq: 1,
    patients: [],
    staff: []
  };
}

async function ensureStore() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS clinic_store (
      id INTEGER PRIMARY KEY,
      data JSONB NOT NULL,
      version INTEGER NOT NULL DEFAULT 1,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS clinic_backups (
      id SERIAL PRIMARY KEY,
      label TEXT NOT NULL,
      data JSONB NOT NULL,
      version INTEGER NOT NULL DEFAULT 1,
      created_by TEXT NOT NULL DEFAULT 'auto',
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `);
  const { rows } = await pool.query('SELECT id FROM clinic_store WHERE id = 1');
  if (rows.length === 0) {
    await pool.query('INSERT INTO clinic_store (id, data, version) VALUES (1, $1, 1)', [defaultData()]);
    console.log('Initialized clinic_store with default data.');
  }
}

// ---- Timing-Safe Optional HTTP Basic Auth Gate ----
function basicAuthMiddleware(req, res, next) {
  if (req.path === '/api/health') return next();
  const user = process.env.SITE_USER;
  const pass = process.env.SITE_PASS;
  if (!user || !pass) return next();

  const header = req.headers.authorization;
  if (header && header.startsWith('Basic ')) {
    const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
    const sep = decoded.indexOf(':');
    if (sep !== -1) {
      const u = decoded.slice(0, sep);
      const p = decoded.slice(sep + 1);
      if (timingSafeStrEqual(u, user) && timingSafeStrEqual(p, pass)) return next();
    }
  }
  res.set('WWW-Authenticate', 'Basic realm="MMC Clinic"');
  res.status(401).send('Authentication required.');
}

app.use(basicAuthMiddleware);
app.use(express.json({ limit: process.env.JSON_LIMIT || '10mb' }));

// ---- Auth API ----
app.post('/api/login', async (req, res) => {
  const { staffName, pin, password, totpCode } = req.body || {};
  if (!staffName) return res.status(400).json({ error: 'staffName is required' });
  if (!pin && !password) return res.status(400).json({ error: 'pin or password is required' });

  const remainingMs = msLockedFor(staffName);
  if (remainingMs > 0) return res.status(429).json({ error: 'locked', remainingMs });

  try {
    const { rows } = await pool.query('SELECT data, version FROM clinic_store WHERE id = 1');
    if (rows.length === 0) return res.status(500).json({ error: 'store not initialized' });
    const clinicData = rows[0].data;
    const staff = (clinicData.staff || []).find(s =>
      s.name === staffName ||
      (s.name || '').toLowerCase() === String(staffName).toLowerCase() ||
      (s.username || '').toLowerCase() === String(staffName).toLowerCase()
    );
    if (!staff) {
      recordFailedLogin(staffName);
      return res.status(401).json({ error: 'invalid credentials' });
    }

    const method = staffAuthMethodOf(staff);
    const credential = (password != null && password !== '') ? String(password) : String(pin || '');
    let ok = false;
    let upgraded = false;

    if (method === 'password') {
      ok = !!staff.password && verifySecret(credential, staff.password);
      if (ok && looksLegacyHash(staff.password)) {
        staff.password = hashSecretSalted(credential);
        upgraded = true;
      }
    } else {
      ok = !!staff.pin && verifySecret(credential, staff.pin);
      if (ok && looksLegacyHash(staff.pin) && /^\d{4,6}$/.test(credential)) {
        staff.pin = hashSecretSalted(credential);
        upgraded = true;
      }
    }

    if (!ok) {
      recordFailedLogin(staffName);
      return res.status(401).json({ error: 'invalid credentials' });
    }

    if (staff.totpEnabled && staff.totpSecret) {
      if (!totpCode) return res.status(401).json({ error: 'totp_required' });
      if (!verifyTotp(staff.totpSecret, totpCode)) {
        recordFailedLogin(staffName);
        return res.status(401).json({ error: 'invalid_totp' });
      }
    }

    if (upgraded) {
      await pool.query(
        'UPDATE clinic_store SET data = $1, version = version + 1, updated_at = now() WHERE id = 1',
        [clinicData]
      );
    }

    clearFailedLogins(staffName);
    const token = signSession({ name: staff.name, role: staff.role, owner: !!staff.owner, exp: Date.now() + SESSION_MAX_AGE_MS });
    setSessionCookie(req, res, token);
    res.json({ ok: true, name: staff.name, role: staff.role, owner: !!staff.owner, authMethod: method });
  } catch (e) {
    console.error('POST /api/login failed:', e);
    res.status(500).json({ error: 'server error' });
  }
});

app.post('/api/logout', (req, res) => {
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/session', (req, res) => {
  const payload = verifySession(parseCookies(req).mmc_session);
  if (!payload) return res.status(401).json({ error: 'not logged in' });
  res.json({ ok: true, name: payload.name, role: payload.role, owner: payload.owner });
});

// ---- Complete 2FA (TOTP) Endpoints (fixed from v1 where these were missing) ----
app.post('/api/2fa/setup', requireSession, async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT data FROM clinic_store WHERE id = 1');
    if (!rows.length) return res.status(500).json({ error: 'store not initialized' });
    const clinicData = rows[0].data;
    const staff = (clinicData.staff || []).find(s => s.name === req.staffSession.name);
    if (!staff) return res.status(404).json({ error: 'staff not found' });

    const secret = generateBase32Secret(20);
    staff.totpPendingSecret = secret;
    await pool.query('UPDATE clinic_store SET data = $1, version = version + 1, updated_at = now() WHERE id = 1', [clinicData]);

    const issuer = encodeURIComponent((clinicData.clinicInfo && clinicData.clinicInfo.shortName) || 'MMC');
    const account = encodeURIComponent(staff.name);
    const otpauthUrl = `otpauth://totp/${issuer}:${account}?secret=${secret}&issuer=${issuer}`;
    res.json({ ok: true, secret, otpauthUrl });
  } catch (e) {
    console.error('POST /api/2fa/setup failed:', e);
    res.status(500).json({ error: 'server error' });
  }
});

app.post('/api/2fa/enable', requireSession, async (req, res) => {
  const { code } = req.body || {};
  try {
    const { rows } = await pool.query('SELECT data FROM clinic_store WHERE id = 1');
    if (!rows.length) return res.status(500).json({ error: 'store not initialized' });
    const clinicData = rows[0].data;
    const staff = (clinicData.staff || []).find(s => s.name === req.staffSession.name);
    if (!staff || !staff.totpPendingSecret) return res.status(400).json({ error: 'Run 2FA setup first' });
    if (!verifyTotp(staff.totpPendingSecret, code)) return res.status(401).json({ error: 'Invalid 6-digit code' });

    staff.totpSecret = staff.totpPendingSecret;
    delete staff.totpPendingSecret;
    staff.totpEnabled = true;
    await pool.query('UPDATE clinic_store SET data = $1, version = version + 1, updated_at = now() WHERE id = 1', [clinicData]);
    res.json({ ok: true, totpEnabled: true });
  } catch (e) {
    console.error('POST /api/2fa/enable failed:', e);
    res.status(500).json({ error: 'server error' });
  }
});

app.post('/api/2fa/disable', requireSession, async (req, res) => {
  const { targetStaffName } = req.body || {};
  const target = (req.staffSession.owner && targetStaffName) ? targetStaffName : req.staffSession.name;
  try {
    const { rows } = await pool.query('SELECT data FROM clinic_store WHERE id = 1');
    if (!rows.length) return res.status(500).json({ error: 'store not initialized' });
    const clinicData = rows[0].data;
    const staff = (clinicData.staff || []).find(s => s.name === target);
    if (!staff) return res.status(404).json({ error: 'staff not found' });

    staff.totpEnabled = false;
    delete staff.totpSecret;
    delete staff.totpPendingSecret;
    await pool.query('UPDATE clinic_store SET data = $1, version = version + 1, updated_at = now() WHERE id = 1', [clinicData]);
    res.json({ ok: true, totpEnabled: false });
  } catch (e) {
    console.error('POST /api/2fa/disable failed:', e);
    res.status(500).json({ error: 'server error' });
  }
});

// ---- Staff Rename Endpoint (fixed from v1 where this was missing) ----
app.post('/api/staff/rename', requireSession, async (req, res) => {
  if (!req.staffSession.owner) return res.status(403).json({ error: 'Owner/admin permission required' });
  const { oldName, newName } = req.body || {};
  const trimmedNew = String(newName || '').trim();
  if (!oldName || !trimmedNew) return res.status(400).json({ error: 'oldName and newName are required' });

  try {
    const { rows } = await pool.query('SELECT data FROM clinic_store WHERE id = 1');
    if (!rows.length) return res.status(500).json({ error: 'store not initialized' });
    const clinicData = rows[0].data;
    const staffList = clinicData.staff || [];
    const target = staffList.find(s => s.name === oldName);
    if (!target) return res.status(404).json({ error: 'staff not found' });
    if (staffList.some(s => s.name.toLowerCase() === trimmedNew.toLowerCase() && s.name !== oldName)) {
      return res.status(409).json({ error: 'A staff member with that name already exists' });
    }
    target.name = trimmedNew;
    await pool.query('UPDATE clinic_store SET data = $1, version = version + 1, updated_at = now() WHERE id = 1', [clinicData]);

    if (req.staffSession.name === oldName) {
      const token = signSession({ ...req.staffSession, name: trimmedNew, exp: Date.now() + SESSION_MAX_AGE_MS });
      setSessionCookie(req, res, token);
    }
    res.json({ ok: true, oldName, newName: trimmedNew });
  } catch (e) {
    console.error('POST /api/staff/rename failed:', e);
    res.status(500).json({ error: 'server error' });
  }
});

// ---- OTP for Phone Verification (Cryptographically Random) ----
const otpStore = new Map();
const OTP_TTL_MS = 5 * 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;

function getSmsConfig(clinicData) {
  const fromClinic = (clinicData && clinicData.clinicInfo && clinicData.clinicInfo.sms) || {};
  const provider = (process.env.SMS_PROVIDER || fromClinic.provider || '').toLowerCase().trim();
  const apiKey = process.env.SMS_API_KEY || fromClinic.apiKey || '';
  const sender = process.env.SMS_SENDER || process.env.SMS_SENDER_ID || fromClinic.sender || '';
  const enabled = !!(provider && apiKey && provider !== 'none' && provider !== 'off');
  return { enabled, provider, apiKey, sender };
}

async function sendSmsViaGateway(cfg, phone10, message) {
  if (!cfg || !cfg.enabled) return { sent: false, reason: 'not_configured' };
  try {
    if (cfg.provider === 'fast2sms') {
      const r = await fetch('https://www.fast2sms.com/dev/bulkV2', {
        method: 'POST',
        headers: { authorization: cfg.apiKey, 'Content-Type': 'application/json' },
        body: JSON.stringify({ route: 'q', message: String(message).slice(0, 200), language: 'english', flash: 0, numbers: phone10 })
      });
      const j = await r.json().catch(() => ({}));
      return (!r.ok || j.return === false) ? { sent: false, reason: j.message || `fast2sms HTTP ${r.status}` } : { sent: true, provider: 'fast2sms' };
    }
    if (cfg.provider === 'msg91') {
      const url = 'https://api.msg91.com/api/sendhttp.php?' + new URLSearchParams({
        authkey: cfg.apiKey, mobiles: '91' + phone10, message: String(message).slice(0, 200),
        sender: cfg.sender || 'CLINIC', route: '4', country: '91'
      }).toString();
      const r = await fetch(url);
      const text = await r.text();
      if (!r.ok || (/error|invalid/i.test(text) && !/^\d+$/.test(text.trim()))) return { sent: false, reason: text.slice(0, 120) };
      return { sent: true, provider: 'msg91' };
    }
    if (cfg.provider === 'textlocal') {
      const params = new URLSearchParams({ apikey: cfg.apiKey, numbers: '91' + phone10, message: String(message).slice(0, 200), sender: cfg.sender || 'TXTLCL' });
      const r = await fetch('https://api.textlocal.in/send/?' + params.toString());
      const j = await r.json().catch(() => ({}));
      return j.status !== 'success' ? { sent: false, reason: (j.errors && j.errors[0] && j.errors[0].message) || 'textlocal failed' } : { sent: true, provider: 'textlocal' };
    }
    if (cfg.provider === 'twilio') {
      const [sid, token] = String(cfg.apiKey).split(':');
      if (!sid || !token || !cfg.sender) return { sent: false, reason: 'Twilio needs accountSid:authToken and sender' };
      const r = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`, {
        method: 'POST',
        headers: { Authorization: 'Basic ' + Buffer.from(`${sid}:${token}`).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ To: '+91' + phone10, From: cfg.sender, Body: String(message).slice(0, 300) }).toString()
      });
      return !r.ok ? { sent: false, reason: (await r.text()).slice(0, 120) } : { sent: true, provider: 'twilio' };
    }
    return { sent: false, reason: 'unknown_provider:' + cfg.provider };
  } catch (e) {
    return { sent: false, reason: (e && e.message) || 'sms_error' };
  }
}

function normalizePhoneDigits(phone) {
  const d = String(phone || '').replace(/\D/g, '');
  return d.length >= 10 ? d.slice(-10) : d;
}
function generateOtpCode() {
  return String(crypto.randomInt(100000, 1000000));
}
function purgeExpiredOtps() {
  const now = Date.now();
  for (const [k, v] of otpStore.entries()) {
    if (!v || v.exp < now) otpStore.delete(k);
  }
}

app.post('/api/otp/request', requireSession, async (req, res) => {
  try {
    purgeExpiredOtps();
    const purpose = String((req.body || {}).purpose || '').trim();
    const phone = normalizePhoneDigits((req.body || {}).phone);
    if (!['patient_reg', 'staff_reg', 'setup'].includes(purpose)) return res.status(400).json({ error: 'invalid purpose' });
    if (phone.length < 10) return res.status(400).json({ error: 'Enter a valid 10-digit mobile number' });

    const key = `${purpose}:${phone}`;
    const existing = otpStore.get(key);
    if (existing && existing.exp > Date.now() && (Date.now() - existing.created) < 30000) {
      return res.status(429).json({ error: 'wait', retryAfterMs: 30000 - (Date.now() - existing.created) });
    }
    const code = generateOtpCode();
    otpStore.set(key, { hash: hashSecretSalted(code), exp: Date.now() + OTP_TTL_MS, attempts: 0, created: Date.now() });

    const { rows } = await pool.query('SELECT data FROM clinic_store WHERE id = 1');
    const clinicData = rows.length ? rows[0].data : null;
    const clinicName = (clinicData && clinicData.clinicInfo && clinicData.clinicInfo.name) || 'Clinic';
    const smsCfg = getSmsConfig(clinicData);
    const message = `${clinicName}: Your verification code is ${code}. Valid for 5 minutes. Do not share.`;
    const smsResult = smsCfg.enabled ? await sendSmsViaGateway(smsCfg, phone, message) : { sent: false, reason: 'not_configured' };

    const channel = String((req.body || {}).channel || 'sms').toLowerCase();
    const payload = {
      ok: true, phone, purpose, expiresInSec: Math.floor(OTP_TTL_MS / 1000),
      smsSent: !!smsResult.sent, smsProvider: smsResult.provider || null,
      smsError: smsResult.sent ? null : smsResult.reason, smsConfigured: !!smsCfg.enabled,
      delivery: smsResult.sent ? 'sms' : (channel === 'whatsapp' ? 'whatsapp' : 'none')
    };
    if (channel === 'whatsapp') payload.otpForWhatsApp = code;
    res.json(payload);
  } catch (e) {
    console.error('POST /api/otp/request failed:', e);
    res.status(500).json({ error: 'server error' });
  }
});

app.post('/api/otp/verify', requireSession, async (req, res) => {
  try {
    purgeExpiredOtps();
    const purpose = String((req.body || {}).purpose || '').trim();
    const phone = normalizePhoneDigits((req.body || {}).phone);
    const code = String((req.body || {}).code || '').replace(/\s/g, '');
    if (!purpose || phone.length < 10 || !/^\d{4,8}$/.test(code)) return res.status(400).json({ error: 'invalid request' });

    const key = `${purpose}:${phone}`;
    const rec = otpStore.get(key);
    if (!rec || rec.exp < Date.now()) {
      otpStore.delete(key);
      return res.status(401).json({ error: 'expired', message: 'Code expired. Request a new one.' });
    }
    rec.attempts++;
    if (rec.attempts > OTP_MAX_ATTEMPTS) {
      otpStore.delete(key);
      return res.status(429).json({ error: 'too_many', message: 'Too many attempts. Request a new code.' });
    }
    if (!verifySecret(code, rec.hash)) return res.status(401).json({ error: 'invalid', message: 'Incorrect code.' });

    otpStore.delete(key);
    const token = signSession({ otpVerified: true, phone, purpose, exp: Date.now() + 15 * 60 * 1000 });
    res.json({ ok: true, verifyToken: token, phone, purpose });
  } catch (e) {
    console.error('POST /api/otp/verify failed:', e);
    res.status(500).json({ error: 'server error' });
  }
});

app.get('/api/staff-list', async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT data FROM clinic_store WHERE id = 1');
    if (!rows.length) return res.status(500).json({ error: 'store not initialized' });
    const staff = (rows[0].data.staff || []).map(s => ({
      name: s.name, role: s.role, owner: !!s.owner, authMethod: staffAuthMethodOf(s), totpEnabled: !!s.totpEnabled
    }));
    res.json({ staff, setupNeeded: staff.length === 0 });
  } catch (e) {
    console.error('GET /api/staff-list failed:', e);
    res.status(500).json({ error: 'database error' });
  }
});

app.post('/api/setup', async (req, res) => {
  const { name, role, pin, password, authMethod, recoveryCode } = req.body || {};
  const method = authMethod === 'password' ? 'password' : 'pin';
  if (!name || !role) return res.status(400).json({ error: 'name and role are required' });
  if (method === 'pin' && !pin) return res.status(400).json({ error: 'pin is required' });
  if (method === 'password' && (!password || String(password).length < 6)) return res.status(400).json({ error: 'password (min 6 chars) required' });
  try {
    const { rows } = await pool.query('SELECT data FROM clinic_store WHERE id = 1');
    if (!rows.length) return res.status(500).json({ error: 'store not initialized' });
    const clinicData = rows[0].data;
    if ((clinicData.staff || []).length > 0) return res.status(403).json({ error: 'setup already completed' });

    const staffRecord = { name: String(name).trim(), role, authMethod: method, owner: true, qualification: '' };
    if (method === 'pin') staffRecord.pin = hashSecretSalted(pin);
    else staffRecord.password = hashSecretSalted(password);
    if (recoveryCode) staffRecord.recoveryHash = hashSecretSalted(normalizeRecoveryCode(recoveryCode));

    clinicData.staff = [staffRecord];
    await pool.query('UPDATE clinic_store SET data = $1, version = version + 1, updated_at = now() WHERE id = 1', [clinicData]);
    const token = signSession({ name: staffRecord.name, role, owner: true, exp: Date.now() + SESSION_MAX_AGE_MS });
    setSessionCookie(req, res, token);
    res.json({ ok: true, name: staffRecord.name, role, owner: true });
  } catch (e) {
    console.error('POST /api/setup failed:', e);
    res.status(500).json({ error: 'server error' });
  }
});

app.post('/api/verify-recovery', async (req, res) => {
  const { staffName, recoveryCode } = req.body || {};
  const code = normalizeRecoveryCode(recoveryCode);
  if (!staffName || code.length < 6) return res.status(400).json({ error: 'staffName and recoveryCode required' });
  const remainingMs = msLockedFor('recovery:' + staffName);
  if (remainingMs > 0) return res.status(429).json({ error: 'locked', remainingMs });
  try {
    const { rows } = await pool.query('SELECT data FROM clinic_store WHERE id = 1');
    const staff = (rows[0].data.staff || []).find(s => s.name === staffName);
    if (!staff || !staff.recoveryHash || !verifySecret(code, staff.recoveryHash)) {
      recordFailedLogin('recovery:' + staffName);
      return res.status(401).json({ error: 'invalid recovery code' });
    }
    clearFailedLogins('recovery:' + staffName);
    const token = signSession({ recoveryFor: staff.name, exp: Date.now() + 15 * 60 * 1000 });
    res.json({ ok: true, recoveryToken: token, name: staff.name });
  } catch (e) {
    res.status(500).json({ error: 'server error' });
  }
});

app.post('/api/reset-credentials', async (req, res) => {
  const { staffName, pin, password, authMethod, recoveryCode, recoveryToken, newRecoveryCode } = req.body || {};
  const method = authMethod === 'password' ? 'password' : 'pin';
  if (!staffName) return res.status(400).json({ error: 'staffName required' });
  if (method === 'pin' && !pin) return res.status(400).json({ error: 'pin required' });
  if (method === 'password' && (!password || String(password).length < 6)) return res.status(400).json({ error: 'password (min 6 chars) required' });
  try {
    let authorized = false;
    if (recoveryToken) {
      const payload = verifySession(recoveryToken);
      if (payload && payload.recoveryFor === staffName && payload.exp > Date.now()) authorized = true;
    }
    const { rows } = await pool.query('SELECT data FROM clinic_store WHERE id = 1');
    const clinicData = rows[0].data;
    const staff = (clinicData.staff || []).find(s => s.name === staffName);
    if (!staff) return res.status(404).json({ error: 'staff not found' });

    if (!authorized) {
      const code = normalizeRecoveryCode(recoveryCode);
      if (!code || !staff.recoveryHash || !verifySecret(code, staff.recoveryHash)) {
        return res.status(401).json({ error: 'recovery verification required' });
      }
    }
    staff.authMethod = method;
    if (method === 'pin') { staff.pin = hashSecretSalted(pin); delete staff.password; }
    else { staff.password = hashSecretSalted(password); delete staff.pin; }

    const rotated = newRecoveryCode || (recoveryToken ? recoveryCode : null);
    if (rotated && normalizeRecoveryCode(rotated).length >= 6) {
      staff.recoveryHash = hashSecretSalted(normalizeRecoveryCode(rotated));
    }
    await pool.query('UPDATE clinic_store SET data = $1, version = version + 1, updated_at = now() WHERE id = 1', [clinicData]);
    clearFailedLogins(staffName);
    res.json({ ok: true, name: staff.name, authMethod: method });
  } catch (e) {
    res.status(500).json({ error: 'server error' });
  }
});

// ---- Sanitized Data API with Atomic Optimistic Concurrency Control ----
app.get('/api/data', requireSession, async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT data, version FROM clinic_store WHERE id = 1');
    if (!rows.length) return res.status(500).json({ error: 'store not initialized' });
    res.json({ data: sanitizeForClient(rows[0].data), version: rows[0].version });
  } catch (e) {
    console.error('GET /api/data failed:', e);
    res.status(500).json({ error: 'database error' });
  }
});

app.put('/api/data', requireSession, async (req, res) => {
  const { version, data } = req.body || {};
  if (typeof version !== 'number' || !data || typeof data !== 'object') {
    return res.status(400).json({ error: 'version (number) and data (object) are required' });
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const { rows } = await client.query('SELECT version, data FROM clinic_store WHERE id = 1 FOR UPDATE');
    const current = rows[0];
    if (current.version !== version) {
      await client.query('ROLLBACK');
      return res.status(409).json({ data: sanitizeForClient(current.data), version: current.version });
    }
    const isOwner = !!(req.staffSession && req.staffSession.owner);
    const merged = preserveSecretsOnSave(data, current.data, isOwner);
    const newVersion = current.version + 1;
    await client.query(
      'UPDATE clinic_store SET data = $1, version = $2, updated_at = now() WHERE id = 1 AND version = $3',
      [merged, newVersion, version]
    );
    await client.query('COMMIT');
    res.json({ ok: true, version: newVersion });
  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('PUT /api/data failed:', e);
    res.status(500).json({ error: 'database error' });
  } finally {
    client.release();
  }
});

// ---- Automated & Manual Backup Snapshots (v2.1) ----
async function createBackupSnapshot(label, createdBy) {
  const { rows } = await pool.query('SELECT data, version FROM clinic_store WHERE id = 1');
  if (!rows.length) return null;
  const ins = await pool.query(
    'INSERT INTO clinic_backups (label, data, version, created_by) VALUES ($1, $2, $3, $4) RETURNING id, label, version, created_by, created_at',
    [label, rows[0].data, rows[0].version, createdBy || 'auto']
  );
  // Keep latest 30 snapshots
  await pool.query('DELETE FROM clinic_backups WHERE id NOT IN (SELECT id FROM clinic_backups ORDER BY created_at DESC LIMIT 30)');
  return ins.rows[0];
}

app.get('/api/backups', requireSession, async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT id, label, version, created_by, created_at FROM clinic_backups ORDER BY created_at DESC LIMIT 30');
    res.json({ ok: true, backups: rows });
  } catch (e) {
    res.status(500).json({ error: 'database error' });
  }
});

app.post('/api/backups/create', requireSession, async (req, res) => {
  if (!req.staffSession.owner) return res.status(403).json({ error: 'Admin permission required' });
  try {
    const label = String((req.body && req.body.label) || ('Manual backup ' + new Date().toISOString().slice(0, 10)));
    const snap = await createBackupSnapshot(label, req.staffSession.name);
    res.json({ ok: true, backup: snap });
  } catch (e) {
    res.status(500).json({ error: 'backup failed' });
  }
});

app.post('/api/backups/restore/:id', requireSession, async (req, res) => {
  if (!req.staffSession.owner) return res.status(403).json({ error: 'Admin permission required' });
  try {
    const { rows } = await pool.query('SELECT data FROM clinic_backups WHERE id = $1', [Number(req.params.id)]);
    if (!rows.length) return res.status(404).json({ error: 'backup not found' });
    await pool.query('UPDATE clinic_store SET data = $1, version = version + 1, updated_at = now() WHERE id = 1', [rows[0].data]);
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'restore failed' });
  }
});

// ---- Automated Daily Reminder Runner (v2.1) ----
app.post('/api/reminders/run', requireSession, async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT data FROM clinic_store WHERE id = 1');
    if (!rows.length) return res.status(500).json({ error: 'store not initialized' });
    const clinicData = rows[0].data;
    const smsCfg = getSmsConfig(clinicData);
    const tomorrow = new Date(Date.now() + 86400000).toISOString().slice(0, 10);
    const dueAppts = (clinicData.appointments || []).filter(a => a.date === tomorrow && a.status === 'scheduled');
    let sentCount = 0;
    for (const a of dueAppts) {
      const p = (clinicData.patients || []).find(x => x.id === a.patientId);
      if (p && p.phone && smsCfg.enabled) {
        const msg = `${(clinicData.clinicInfo && clinicData.clinicInfo.name) || 'Clinic'}: Reminder for your appointment tomorrow (${a.date}) at ${a.time} with ${a.doctor}.`;
        const r = await sendSmsViaGateway(smsCfg, normalizePhoneDigits(p.phone), msg);
        if (r.sent) sentCount++;
      }
    }
    res.json({ ok: true, tomorrow, dueCount: dueAppts.length, smsSent: sentCount, smsConfigured: smsCfg.enabled });
  } catch (e) {
    res.status(500).json({ error: 'reminder run failed' });
  }
});

// Daily automated backup check (once every 24h while running)
setInterval(() => {
  createBackupSnapshot('Daily Auto Backup ' + new Date().toISOString().slice(0, 10), 'auto').catch(() => {});
}, 24 * 60 * 60 * 1000).unref();

app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ ok: true, db: 'connected', version: '2.1.0' });
  } catch {
    res.status(503).json({ ok: false, db: 'disconnected' });
  }
});

app.get('/manifest.json', (req, res) => {
  res.type('application/manifest+json');
  res.sendFile(path.join(__dirname, 'manifest.json'));
});
app.get('/service-worker.js', (req, res) => {
  res.type('application/javascript');
  res.sendFile(path.join(__dirname, 'service-worker.js'));
});
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

ensureStore()
  .then(() => app.listen(PORT, () => console.log(`MMC Clinic Pro v2.1 running on port ${PORT}`)))
  .catch((err) => {
    console.error('Failed to initialize database:', err);
    process.exit(1);
  });
