// Attack simulation: for each attack -> vulnerability, exploit (vulnerable mode), mitigation (secure mode).
process.env.QUIET = '1';
process.env.LOG_FILE = require('path').join(__dirname, '..', 'logs', 'attacks.log');
require('fs').rmSync(process.env.LOG_FILE, { force: true });
const config = require('../src/config');
const kdc = require('../src/kdc'), pdp = require('../src/pdp'), rs = require('../src/resource');
const client = require('../src/client');
const { encrypt, randomKey } = require('../src/crypto');

const h = (t) => console.log(`\n${'='.repeat(70)}\n${t}\n${'='.repeat(70)}`);
const say = (s) => console.log('  ' + s);
const count = async () => (await (await fetch(config.urls.rs + '/_count')).json()).count;

(async () => {
  const servers = await Promise.all([kdc.start(), pdp.start(), rs.start()]);
  config.now = () => new Date(2026, 0, 5, 10, 0, 0);

  //  1 REPLAY
  h('ATTACK 1 - REPLAY');
  say('Vulnerability: server accepts an authenticator more than once (no nonce cache).');
  const bob = await client.connect('bob', 'Bob2005.');
  config.vulnerable = true;
  const before = await count();
  const legit = await client.call(bob, 'POST', '/resource', { department: 'HR', classification: 'public', data: 'payment order' });
  say(`Bob legitimately creates a record -> ${legit.status}. Attacker sniffs the request and resends it 3 times...`);
  for (let i = 0; i < 3; i++) await client.send(legit.sent);
  say(`[VULNERABLE] resources: ${before} -> ${await count()}  (3 duplicates created by replay!)`);
  config.vulnerable = false;
  const mid = await count();
  const legit2 = await client.call(bob, 'POST', '/resource', { department: 'HR', classification: 'public', data: 'payment order 2' });
  const rs1 = await client.send(legit2.sent);
  say(`[MITIGATED] replay -> HTTP ${rs1.status} (${rs1.body.error}); resources: ${mid + 1} -> ${await count()}`);
  say('Mitigation: nonce cache + timestamp window (60s) + authenticator bound to method+path.');

  //  2 TAMPERING
  h('ATTACK 2 - TICKET TAMPERING');
  say('Vulnerability class: tickets that are only encoded/unsigned can be edited by the client.');
  const legacy = Buffer.from(JSON.stringify({ user: 'carol', roles: ['Employee'] })).toString('base64');
  const edited = JSON.parse(Buffer.from(legacy, 'base64')); edited.roles = ['Admin'];
  say(`[LEGACY base64 ticket] attacker edits roles Employee -> ${JSON.parse(Buffer.from(Buffer.from(JSON.stringify(edited)).toString('base64'), 'base64')).roles}  => accepted (no integrity)`);
  const carol = await client.connect('carol', 'Carol2004.');
  const raw = Buffer.from(carol.ticket, 'base64url'); raw[35] ^= 0xff;
  const t1 = await client.call({ ...carol, ticket: raw.toString('base64url') }, 'GET', '/resource/r4');
  say(`[MITIGATED] AES-256-GCM ticket with 1 flipped byte -> HTTP ${t1.status} (${t1.body.error})`);
  const forged = encrypt(randomKey(), { type: 'ST', service: 'resource-server', user: { username: 'carol', roles: ['Admin'], department: 'HR', clearance: 'secret', location: 'internal' }, sessionKey: 'AAAA', exp: Date.now() + 1e7 });
  const t2 = await client.call({ ...carol, ticket: forged }, 'GET', '/resource/r4');
  say(`[MITIGATED] ticket forged with attacker's own key -> HTTP ${t2.status} (${t2.body.error})`);
  say('Mitigation: authenticated encryption; only KDC and the service know the service key.');

  //  3 PRIVILEGE ESCALATION
  h('ATTACK 3 - PRIVILEGE ESCALATION');
  say('Vulnerability: server trusts a client-controlled role (X-Role header) instead of the ticket.');
  config.vulnerable = true;
  const c1 = await client.call(carol, 'DELETE', '/resource/r4', undefined, { 'X-Role': 'Admin' });
  say(`[VULNERABLE] Employee carol sends DELETE with "X-Role: Admin" -> HTTP ${c1.status} ${JSON.stringify(c1.body)}`);
  config.vulnerable = false;
  const carol2 = await client.connect('carol', 'Carol2004.');
  const c2 = await client.call(carol2, 'DELETE', '/resource/r1', undefined, { 'X-Role': 'Admin' });
  say(`[MITIGATED] same attempt -> HTTP ${c2.status} ${JSON.stringify(c2.body.reasons)}`);
  const c3 = await client.call({ ...carol2, sessionKey: randomKey() }, 'GET', '/resource/r4');
  say(`[MITIGATED] stolen ticket without the session key -> HTTP ${c3.status}`);
  say('Mitigation: roles/attributes come ONLY from the encrypted ticket; PDP re-checks RBAC+ABAC each time.');

  //  4 UNAUTHORIZED ACCESS
  h('ATTACK 4 - UNAUTHORIZED ACCESS');
  say('Vulnerability: missing/weak access checks (no ticket, cross-department, clearance, location, hours).');
  const tryIt = async (label, who, pw, id, hour) => {
    if (hour) config.now = () => new Date(2026, 0, 5, hour, 0, 0);
    const c = await client.connect(who, pw);
    const r = await client.call(c, 'GET', '/resource/' + id);
    config.now = () => new Date(2026, 0, 5, 10, 0, 0);
    say(`${label.padEnd(46)} -> HTTP ${r.status} ${r.body.reasons ? JSON.stringify(r.body.reasons) : ''}`);
  };
  say(`no ticket at all                               -> HTTP ${(await client.send({ method: 'GET', path: '/resource/r1', headers: {} })).status}`);
  await tryIt('carol (HR) reads Finance r5', 'carol', 'Carol2004.', 'r5');
  await tryIt('carol (public) reads confidential r1', 'carol', 'Carol2004.', 'r1');
  await tryIt('dave (external) reads secret r2', 'dave', 'Dave2003.', 'r2');
  await tryIt('bob reads r1 at 22:00', 'bob', 'Bob2005.', 'r1', 22);
  say('Mitigation: default-deny PDP, deny-overrides, department isolation, clearance, location, time.');

  //  LOG SUMMARY
  h('SUSPICIOUS EVENTS RECORDED IN logs/attacks.log');
  require('fs').readFileSync(process.env.LOG_FILE, 'utf8').trim().split('\n').map(JSON.parse)
    .filter((l) => l.category === 'SUSPICIOUS').forEach((l) => say(`${l.ts} ${l.event} ${JSON.stringify({ user: l.user, path: l.path })}`));
  servers.forEach((s) => { s.closeAllConnections?.(); s.close(); });
  process.exit(0);
})();
