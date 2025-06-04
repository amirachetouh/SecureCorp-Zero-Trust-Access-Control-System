// Client library implementing the 3-step protocol + mutual authentication check.
const crypto = require('crypto');
const config = require('./config');
const { encrypt, decrypt, deriveUserKey, b64, fromB64 } = require('./crypto');

async function post(url, body) {
  const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const json = await r.json().catch(() => null);
  if (!r.ok) { const e = new Error((json && json.error) || 'http ' + r.status); e.status = r.status; throw e; }
  return json;
}

// Step 1: login -> TGT (+ session key decrypted with the key derived from the password)
async function login(username, password) {
  const r = await post(config.urls.kdc + '/login', { username, password });
  const { sessionKey } = decrypt(deriveUserKey(password, username), r.encSessionKey);
  return { username, tgt: r.tgt, sessionKey: fromB64(sessionKey) };
}

// Step 2: TGT + authenticator -> service ticket
async function requestTicket(sess, service = 'resource-server') {
  const authenticator = encrypt(sess.sessionKey, { user: sess.username, ts: Date.now(), nonce: crypto.randomUUID(), service });
  const r = await post(config.urls.kdc + '/request-ticket', { tgt: sess.tgt, authenticator, service });
  const { sessionKey } = decrypt(sess.sessionKey, r.encSessionKey);
  return { username: sess.username, ticket: r.ticket, sessionKey: fromB64(sessionKey) };
}

// Raw sender (also used by attackers to replay captured requests byte-for-byte)
async function send({ method, path, headers, body }) {
  const r = await fetch(config.urls.rs + path, {
    method,
    headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: r.status, body: await r.json().catch(() => null), serverAuth: r.headers.get('x-server-auth') };
}

// Step 3: access the service with ticket + fresh authenticator; verifies the server (mutual auth)
async function call(svc, method, path, body, extraHeaders = {}) {
  const ts = Date.now();
  const authenticator = encrypt(svc.sessionKey, { user: svc.username, ts, nonce: crypto.randomUUID(), method, path });
  const sent = { method, path, body, headers: { 'X-Ticket': svc.ticket, 'X-Authenticator': authenticator, ...extraHeaders } };
  const res = await send(sent);
  let mutualOk = false;
  if (res.serverAuth) { try { mutualOk = decrypt(svc.sessionKey, res.serverAuth).ts === ts + 1; } catch { mutualOk = false; } }
  return { ...res, mutualOk, sent };
}

async function connect(username, password) { return requestTicket(await login(username, password)); }
module.exports = { login, requestTicket, call, send, connect };
