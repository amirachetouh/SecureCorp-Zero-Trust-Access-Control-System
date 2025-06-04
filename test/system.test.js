process.env.QUIET = '1';
process.env.LOG_FILE = require('os').tmpdir() + '/securecorp-test.log';
const { test, before, after, describe } = require('node:test');
const assert = require('node:assert/strict');
const config = require('../src/config');
const kdc = require('../src/kdc'), pdp = require('../src/pdp'), rs = require('../src/resource');
const client = require('../src/client');
const { encrypt, randomKey } = require('../src/crypto');

let servers = [];
const at = (h) => { config.now = () => new Date(2026, 0, 5, h, 0, 0); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
before(async () => { servers = await Promise.all([kdc.start(), pdp.start(), rs.start()]); at(10); });
after(() => servers.forEach((s) => { s.closeAllConnections?.(); s.close(); }));

describe('VALID scenarios', () => {
  test('Employee reads public resource of own department (+ mutual auth)', async () => {
    const c = await client.connect('carol', 'Carol2004.');
    const r = await client.call(c, 'GET', '/resource/r4');
    assert.equal(r.status, 200); assert.equal(r.mutualOk, true);
  });
  test('Manager inherits Employee read + has write (role hierarchy)', async () => {
    const c = await client.connect('bob', 'Bob2005.');
    assert.equal((await client.call(c, 'GET', '/resource/r1')).status, 200);
    const w = await client.call(c, 'POST', '/resource', { department: 'HR', classification: 'confidential', data: 'new doc' });
    assert.equal(w.status, 201);
  });
  test('Admin deletes resource created by system', async () => {
    const c = await client.connect('alice', 'Alice2004.');
    assert.equal((await client.call(c, 'DELETE', '/resource/r3')).status, 200);
  });
  test('Cleared internal manager reads secret resource of own department', async () => {
    const c = await client.connect('erin', 'Erin2001.');
    assert.equal((await client.call(c, 'GET', '/resource/r2')).status, 200);
  });
});

describe('INVALID scenarios', () => {
  test('wrong password / unknown user -> 401', async () => {
    await assert.rejects(client.login('carol', 'nope'), (e) => e.status === 401);
    await assert.rejects(client.login('ghost', 'nope'), (e) => e.status === 401);
  });
  test('brute force -> account locked (429)', async () => {
    for (let i = 0; i < 5; i++) await client.login('heidi', 'bad' + i).catch(() => {});
    await assert.rejects(client.login('heidi', 'Heidi2002.'), (e) => e.status === 429);
  });
  test('static SoD: Admin+Auditor cannot log in (403)', async () => {
    await assert.rejects(client.login('frank', 'Frank2005.'), (e) => e.status === 403);
  });
  test('no ticket -> 401', async () => {
    const r = await client.send({ method: 'GET', path: '/resource/r4', headers: {} });
    assert.equal(r.status, 401);
  });
  test('RBAC: Employee cannot write; Manager cannot delete', async () => {
    const c = await client.connect('carol', 'Carol2004.');
    assert.equal((await client.call(c, 'POST', '/resource', { department: 'HR', classification: 'public', data: 'x' })).status, 403);
    const b = await client.connect('bob', 'Bob2005.');
    assert.equal((await client.call(b, 'DELETE', '/resource/r4')).status, 403);
  });
  test('ABAC: department isolation', async () => {
    const c = await client.connect('carol', 'Carol2004.');
    const r = await client.call(c, 'GET', '/resource/r6');
    assert.equal(r.status, 403); assert.match(r.body.reasons.join(), /P5/);
  });
  test('ABAC: clearance (public user -> confidential resource)', async () => {
    const c = await client.connect('carol', 'Carol2004.');
    const r = await client.call(c, 'GET', '/resource/r1');
    assert.equal(r.status, 403); assert.match(r.body.reasons.join(), /P6/);
  });
  test('ABAC: external user denied on secret resource', async () => {
    const c = await client.connect('dave', 'Dave2003.');
    const r = await client.call(c, 'GET', '/resource/r2');
    assert.equal(r.status, 403); assert.match(r.body.reasons.join(), /P1/);
  });
  test('ABAC: time-based access (22:00 denied, 10:00 allowed)', async () => {
    const c = await client.connect('bob', 'Bob2005.');
    at(22);
    const r = await client.call(c, 'GET', '/resource/r1');
    assert.equal(r.status, 403); assert.match(r.body.reasons.join(), /P4/);
    at(10);
    assert.equal((await client.call(c, 'GET', '/resource/r1')).status, 200);
  });
  test('dynamic SoD: creator cannot delete own resource, another admin can', async () => {
    const a = await client.connect('alice', 'Alice2004.');
    // alice (Manager via hierarchy) creates an IT resource
    const created = await client.call(a, 'POST', '/resource', { department: 'IT', classification: 'public', data: 'it doc' });
    assert.equal(created.status, 201);
    const id = created.body.id;
    const own = await client.call(a, 'DELETE', '/resource/' + id);
    assert.equal(own.status, 403); assert.match(own.body.reasons.join(), /P7/);
    const g = await client.connect('gina', 'Gina2003.');
    assert.equal((await client.call(g, 'DELETE', '/resource/' + id)).status, 200);
  });
  test('expired ticket -> 401', async () => {
    config.ttl.ticket = 50;
    const c = await client.connect('carol', 'Carol2004.');
    config.ttl.ticket = 10 * 60 * 1000;
    await sleep(120);
    assert.equal((await client.call(c, 'GET', '/resource/r4')).status, 401);
  });
});

describe('ATTACKS are blocked', () => {
  test('replay of a captured request -> 401', async () => {
    const c = await client.connect('carol', 'Carol2004.');
    const first = await client.call(c, 'GET', '/resource/r4');
    assert.equal(first.status, 200);
    assert.equal((await client.send(first.sent)).status, 401);
  });
  test('authenticator re-use on another path -> 401', async () => {
    const c = await client.connect('carol', 'Carol2004.');
    const first = await client.call(c, 'GET', '/resource/r4');
    const hijack = { ...first.sent, path: '/resource/r1' };
    assert.equal((await client.send(hijack)).status, 401);
  });
  test('ticket tampering / forged ticket -> 401', async () => {
    const c = await client.connect('carol', 'Carol2004.');
    const t = Buffer.from(c.ticket, 'base64url'); t[40] ^= 1;
    const r1 = await client.call({ ...c, ticket: t.toString('base64url') }, 'GET', '/resource/r4');
    assert.equal(r1.status, 401);
    const forged = encrypt(randomKey(), { type: 'ST', service: 'resource-server', user: { username: 'carol', roles: ['Admin'] }, sessionKey: 'x', exp: Date.now() + 1e6 });
    assert.equal((await client.call({ ...c, ticket: forged }, 'GET', '/resource/r4')).status, 401);
  });
  test('privilege escalation via X-Role header is ignored', async () => {
    const c = await client.connect('carol', 'Carol2004.');
    const r = await client.call(c, 'DELETE', '/resource/r4', undefined, { 'X-Role': 'Admin' });
    assert.equal(r.status, 403);
  });
  test('stolen ticket without session key is useless', async () => {
    const c = await client.connect('carol', 'Carol2004.');
    const attacker = { ...c, sessionKey: randomKey() };
    assert.equal((await client.call(attacker, 'GET', '/resource/r4')).status, 401);
  });
});
