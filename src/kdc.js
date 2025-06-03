// Authentication Server / KDC (AS + TGS). Kerberos-inspired.
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const config = require('./config');
const { encrypt, decrypt, randomKey, b64, fromB64, deriveUserKey } = require('./crypto');
const { log, suspicious } = require('./logger');
const ReplayCache = require('./replay');
const { loadPolicies, checkStaticSod } = require('./policyEngine');

// User DB: only the derived long-term key is kept in memory (plaintext seed passwords are discarded).
const seed = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'data', 'users.json'), 'utf8'));
const users = new Map(seed.map(({ password, ...attrs }) => [attrs.username, { attrs, key: deriveUserKey(password, attrs.username) }]));

const fails = new Map(); // brute-force protection
const replay = new ReplayCache(2 * config.ttl.skew);
const app = express();
app.use(express.json({ limit: '16kb' }));

const bad = (res, code, msg) => res.status(code).json({ error: msg });

// 1) LOGIN -> TGT
app.post('/login', (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string') return bad(res, 400, 'bad request');
  const now = Date.now();
  const f = fails.get(username) || { n: 0, until: 0 };
  if (f.until > now) { log('AUTH', 'login_locked', { username }, 'WARN'); return bad(res, 429, 'account temporarily locked'); }

  const u = users.get(username);
  const candidate = deriveUserKey(password, username); // same cost for unknown users (no timing oracle)
  const ok = u && crypto.timingSafeEqual(candidate, u.key);
  if (!ok) {
    f.n += 1;
    if (f.n >= config.lockout.maxFails) { f.until = now + config.lockout.durationMs; f.n = 0; suspicious('bruteforce_lockout', { username }); }
    fails.set(username, f);
    log('AUTH', 'login_failed', { username }, 'WARN');
    return bad(res, 401, 'invalid credentials');
  }
  fails.delete(username);

  const violations = checkStaticSod(u.attrs.roles, loadPolicies().rbac.sod.static);
  if (violations.length) { log('AUTH', 'login_denied_sod', { username, violations }, 'WARN'); return bad(res, 403, 'static separation-of-duties violation'); }

  const sessionKey = randomKey();
  const tgt = encrypt(config.keys.tgs, { type: 'TGT', user: u.attrs, sessionKey: b64(sessionKey), iat: now, exp: now + config.ttl.tgt });
  log('AUTH', 'login_success', { username });
  // TGT is opaque to the client; the session key is encrypted with the user's long-term key.
  res.json({ tgt, encSessionKey: encrypt(u.key, { sessionKey: b64(sessionKey), exp: now + config.ttl.tgt }) });
});

// 2) REQUEST-TICKET (TGS): TGT + Authenticator -> Service Ticket
app.post('/request-ticket', (req, res) => {
  const { tgt, authenticator, service } = req.body || {};
  const ip = req.ip;
  if (typeof tgt !== 'string' || typeof authenticator !== 'string' || typeof service !== 'string') return bad(res, 400, 'bad request');
  const svcKey = config.keys.service[service];
  if (!svcKey) return bad(res, 404, 'unknown service');

  let t;
  try { t = decrypt(config.keys.tgs, tgt); } catch { suspicious('tgt_tamper', { ip }); return bad(res, 401, 'invalid TGT'); }
  const now = Date.now();
  if (t.type !== 'TGT' || t.exp < now) { log('AUTH', 'tgt_expired', { user: t.user && t.user.username }, 'WARN'); return bad(res, 401, 'TGT expired'); }

  let a;
  try { a = decrypt(fromB64(t.sessionKey), authenticator); } catch { suspicious('authenticator_invalid', { user: t.user.username, ip }); return bad(res, 401, 'invalid authenticator'); }
  if (a.user !== t.user.username || a.service !== service) return bad(res, 401, 'authenticator mismatch');
  if (Math.abs(now - a.ts) > config.ttl.skew) return bad(res, 401, 'authenticator expired');
  if (replay.seen(`${a.user}:${a.nonce}`)) { suspicious('replay_detected_kdc', { user: a.user, ip }); return bad(res, 401, 'replay detected'); }

  const current = users.get(t.user.username); // re-read attributes: revocation / attribute changes apply at next ticket
  if (!current) return bad(res, 401, 'unknown user');

  const svcSession = randomKey();
  const exp = Math.min(now + config.ttl.ticket, t.exp);
  const ticket = encrypt(svcKey, { type: 'ST', service, user: current.attrs, sessionKey: b64(svcSession), iat: now, exp });
  log('AUTH', 'ticket_issued', { user: a.user, service, exp: new Date(exp).toISOString() });
  res.json({ ticket, encSessionKey: encrypt(fromB64(t.sessionKey), { sessionKey: b64(svcSession), exp }) });
});

app.use((err, req, res, next) => bad(res, 400, 'malformed request'));

function start() { return new Promise((r) => { const s = app.listen(config.ports.kdc, config.host, () => r(s)); }); }
if (require.main === module) start().then(() => console.log(`KDC on :${config.ports.kdc}`));
module.exports = { app, start };
