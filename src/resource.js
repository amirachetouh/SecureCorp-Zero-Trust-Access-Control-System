// Resource Server (PEP): validates ticket + authenticator, then asks the PDP before every action.
const express = require('express');
const crypto = require('crypto');
const config = require('./config');
const { encrypt, decrypt, fromB64 } = require('./crypto');
const { log, suspicious, trackDenial } = require('./logger');
const ReplayCache = require('./replay');

const SERVICE = 'resource-server';
const resources = new Map([
  ['r1', { id: 'r1', department: 'HR', classification: 'confidential', createdBy: 'system', data: 'Salary grid 2026' }],
  ['r2', { id: 'r2', department: 'Finance', classification: 'secret', createdBy: 'system', data: 'Merger plan' }],
  ['r3', { id: 'r3', department: 'IT', classification: 'public', createdBy: 'system', data: 'Wi-Fi guide' }],
  ['r4', { id: 'r4', department: 'HR', classification: 'public', createdBy: 'system', data: 'Leave policy' }],
  ['r5', { id: 'r5', department: 'Finance', classification: 'confidential', createdBy: 'system', data: 'Q3 budget' }],
  ['r6', { id: 'r6', department: 'Operations', classification: 'public', createdBy: 'system', data: 'Shift schedule' }],
]);
let counter = 100;
const DEPARTMENTS = ['HR', 'Finance', 'IT', 'Operations'];
const CLASSES = ['public', 'confidential', 'secret'];
const replay = new ReplayCache(2 * config.ttl.skew);

const app = express();
app.use(express.json({ limit: '16kb' }));

function reject(res, status, msg) { return res.status(status).json({ error: msg }); }

// --- Authentication middleware: ticket + authenticator (+ mutual auth response) ---
function authenticate(req, res, next) {
  const ip = req.ip;
  const ticketStr = req.get('X-Ticket');
  const authStr = req.get('X-Authenticator');
  if (!ticketStr || !authStr) { log('AUTH', 'missing_credentials', { ip, path: req.originalUrl }, 'WARN'); return reject(res, 401, 'ticket required'); }

  let ticket;
  try { ticket = decrypt(config.keys.service[SERVICE], ticketStr); }
  catch { suspicious('ticket_tamper_or_forged', { ip, path: req.originalUrl }); return reject(res, 401, 'invalid ticket'); }
  const now = Date.now();
  if (ticket.type !== 'ST' || ticket.service !== SERVICE || ticket.exp < now) { log('AUTH', 'ticket_expired', { user: ticket.user && ticket.user.username }, 'WARN'); return reject(res, 401, 'ticket expired'); }

  const sk = fromB64(ticket.sessionKey);
  let a;
  try { a = decrypt(sk, authStr); }
  catch { suspicious('authenticator_invalid', { user: ticket.user.username, ip }); return reject(res, 401, 'invalid authenticator'); }
  if (a.user !== ticket.user.username) return reject(res, 401, 'authenticator/ticket mismatch');
  if (Math.abs(now - a.ts) > config.ttl.skew) { log('AUTH', 'authenticator_stale', { user: a.user }, 'WARN'); return reject(res, 401, 'authenticator expired'); }

  if (!config.vulnerable) { // MITIGATIONS (disabled only in the "vulnerable" demo mode)
    if (a.method !== req.method || a.path !== req.originalUrl) { suspicious('authenticator_rebinding', { user: a.user, ip }); return reject(res, 401, 'authenticator bound to another request'); }
    if (replay.seen(`${a.user}:${a.nonce}`)) { suspicious('replay_detected', { user: a.user, ip, path: req.originalUrl }); return reject(res, 401, 'replay detected'); }
  }

  req.principal = { ...ticket.user }; // identity & attributes ONLY from the encrypted ticket
  if (config.vulnerable && req.get('X-Role')) req.principal.roles = [req.get('X-Role')]; // VULNERABLE: trusts client header
  req.requestId = crypto.randomUUID();
  // Mutual authentication: prove knowledge of the session key (only the real service can decrypt the ticket)
  res.set('X-Server-Auth', encrypt(sk, { ts: a.ts + 1, nonce: a.nonce }));
  log('AUTH', 'ticket_accepted', { user: a.user, requestId: req.requestId });
  next();
}

// --- Authorization: always ask the PDP (fail closed) ---
async function authorize(req, action, resource) {
  const env = { hour: config.now().getHours() };
  let d;
  try {
    const r = await fetch(config.urls.pdp + '/decide', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-pdp-secret': config.keys.pdpSecret },
      body: JSON.stringify({ user: req.principal, action, resource, env, requestId: req.requestId }),
    });
    d = await r.json();
    if (!r.ok) d = { decision: 'DENY', reasons: ['PDP error'], matched: ['PDP'] };
  } catch { d = { decision: 'DENY', reasons: ['PDP unreachable'], matched: ['PDP'] }; }
  log('AUTHZ', d.decision === 'ALLOW' ? 'access_granted' : 'access_denied',
    { requestId: req.requestId, user: req.principal.username, action, resource: resource.id, reasons: d.reasons }, d.decision === 'ALLOW' ? 'INFO' : 'WARN');
  if (d.decision !== 'ALLOW') trackDenial(req.principal.username);
  return d;
}
const forbid = (res, d) => res.status(403).json({ error: 'access denied', reasons: d.reasons });
const safe = (fn) => (req, res) => fn(req, res).catch(() => reject(res, 500, 'internal error'));

app.get('/resource/:id', authenticate, safe(async (req, res) => {
  const r = resources.get(req.params.id);
  if (!r) return reject(res, 404, 'not found');
  const d = await authorize(req, 'read', r);
  if (d.decision !== 'ALLOW') return forbid(res, d);
  res.json(r);
}));

app.post('/resource', authenticate, safe(async (req, res) => {
  const { department, classification, data } = req.body || {};
  if (!DEPARTMENTS.includes(department) || !CLASSES.includes(classification) || typeof data !== 'string') return reject(res, 400, 'invalid resource');
  const draft = { id: 'new', department, classification, createdBy: req.principal.username };
  const d = await authorize(req, 'write', draft);
  if (d.decision !== 'ALLOW') return forbid(res, d);
  const id = 'r' + counter++;
  const r = { ...draft, id, data };
  resources.set(id, r);
  res.status(201).json(r);
}));

app.delete('/resource/:id', authenticate, safe(async (req, res) => {
  const r = resources.get(req.params.id);
  if (!r) return reject(res, 404, 'not found');
  const d = await authorize(req, 'delete', r);
  if (d.decision !== 'ALLOW') return forbid(res, d);
  resources.delete(r.id);
  res.json({ deleted: r.id });
}));

app.get('/_count', (req, res) => res.json({ count: resources.size })); // demo helper (no sensitive data)
app.use((err, req, res, next) => reject(res, 400, 'malformed request'));

function start() { return new Promise((r) => { const s = app.listen(config.ports.rs, config.host, () => r(s)); }); }
if (require.main === module) start().then(() => console.log(`Resource server on :${config.ports.rs}`));
module.exports = { app, start, resources };
