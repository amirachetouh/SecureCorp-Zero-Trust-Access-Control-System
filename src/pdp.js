// Policy Decision Point: evaluates (user, action, resource, env) against external JSON policies.
const express = require('express');
const crypto = require('crypto');
const config = require('./config');
const { decide, loadPolicies } = require('./policyEngine');
const { log } = require('./logger');

const h = (s) => crypto.createHash('sha256').update(s).digest();
const app = express();
app.use(express.json({ limit: '16kb' }));

app.post('/decide', (req, res) => {
  // Only the resource server (shared secret) may query the PDP.
  if (!crypto.timingSafeEqual(h(req.get('x-pdp-secret') || ''), h(config.keys.pdpSecret)))
    return res.status(401).json({ error: 'unauthorized caller' });
  const { user, action, resource, env, requestId } = req.body || {};
  if (!user || !action || !resource) return res.status(400).json({ error: 'bad request' });
  let result;
  try { result = decide({ user, action, resource, env }, loadPolicies()); }
  catch (e) { result = { decision: 'DENY', reasons: ['policy engine error'], matched: ['ERROR'], trace: [] }; } // fail closed
  log('POLICY', 'evaluation', { requestId, user: user.username, action, resource: resource.id, decision: result.decision, matched: result.matched });
  res.json(result);
});
app.use((err, req, res, next) => res.status(400).json({ error: 'malformed request' }));

function start() { return new Promise((r) => { const s = app.listen(config.ports.pdp, config.host, () => r(s)); }); }
if (require.main === module) start().then(() => console.log(`PDP on :${config.ports.pdp}`));
module.exports = { app, start };
