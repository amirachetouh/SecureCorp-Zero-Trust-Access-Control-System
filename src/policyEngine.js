// Pure policy engine: RBAC (hierarchy + SoD) + ABAC (JSON policies). Default = DENY. Deny overrides.
const fs = require('fs');
const path = require('path');

const POLICY_FILE = process.env.POLICY_FILE || path.join(__dirname, '..', 'policies', 'policies.json');
const LEVELS = { public: 0, confidential: 1, secret: 2 };

let cache = { mtime: 0, doc: null };
function loadPolicies() { // hot reload when the JSON file changes
  const m = fs.statSync(POLICY_FILE).mtimeMs;
  if (m !== cache.mtime) cache = { mtime: m, doc: JSON.parse(fs.readFileSync(POLICY_FILE, 'utf8')) };
  return cache.doc;
}

function expandRoles(roles, hierarchy = {}) { // Admin -> Manager -> Employee
  const out = new Set();
  const stack = [...roles];
  while (stack.length) {
    const r = stack.pop();
    if (out.has(r)) continue;
    out.add(r);
    (hierarchy[r] || []).forEach((x) => stack.push(x));
  }
  return out;
}

// Static Separation of Duties: a user may not hold two conflicting roles.
function checkStaticSod(roles, pairs = []) {
  return pairs.filter(([a, b]) => roles.includes(a) && roles.includes(b));
}

const resolve = (p, ctx) => p.split('.').reduce((o, k) => (o == null ? undefined : o[k]), ctx);
const val = (v, ctx) => (typeof v === 'string' && v.startsWith('$') ? resolve(v.slice(1), ctx) : v);
const OPS = {
  eq: (a, b) => a === b,
  ne: (a, b) => a !== b,
  in: (a, b) => Array.isArray(b) && b.includes(a),
  nin: (a, b) => Array.isArray(b) && !b.includes(a),
  lt: (a, b) => a != null && b != null && a < b,
  lte: (a, b) => a != null && b != null && a <= b,
  gt: (a, b) => a != null && b != null && a > b,
  gte: (a, b) => a != null && b != null && a >= b,
};
function matchCondition(cond, ctx) { // all keys must match (AND)
  return Object.entries(cond).every(([k, spec]) => {
    const a = resolve(k, ctx);
    if (Array.isArray(spec)) return spec.includes(a);
    if (spec && typeof spec === 'object') return Object.entries(spec).every(([op, v]) => OPS[op] && OPS[op](a, val(v, ctx)));
    return a === val(spec, ctx);
  });
}

function decide(req, doc) {
  const { rbac, policies } = doc;
  const trace = [];
  const eff = expandRoles(req.user.roles || [], rbac.hierarchy);
  const perms = new Set();
  eff.forEach((r) => (rbac.permissions[r] || []).forEach((p) => perms.add(p)));

  if (!req.env || typeof req.env.hour !== 'number') // fail closed on missing context
    return { decision: 'DENY', reasons: ['invalid environment context'], matched: ['CONTEXT'], trace };

  const rbacOk = perms.has(req.action);
  trace.push({ check: 'RBAC', effectiveRoles: [...eff], permissions: [...perms], result: rbacOk });
  if (!rbacOk)
    return { decision: 'DENY', reasons: [`RBAC: roles [${[...eff]}] lack permission '${req.action}'`], matched: ['RBAC'], trace };

  const ctx = {
    user: { ...req.user, effectiveRoles: [...eff], clearanceLevel: LEVELS[req.user.clearance] ?? -1 },
    action: req.action,
    resource: { ...req.resource, classificationLevel: LEVELS[req.resource.classification] ?? 99 },
    env: req.env,
  };
  const matched = [];
  for (const p of policies) {
    const applies = !p.action || [].concat(p.action).includes(req.action);
    const hit = applies && matchCondition(p.condition, ctx);
    trace.push({ policy: p.id, effect: p.effect, hit });
    if (hit && p.effect === 'deny') matched.push(p.id);
  }
  if (matched.length) return { decision: 'DENY', reasons: matched.map((id) => `policy ${id}`), matched, trace };
  return { decision: 'ALLOW', reasons: ['RBAC ok, no deny policy matched'], matched: [], trace };
}

module.exports = { decide, loadPolicies, checkStaticSod, expandRoles, matchCondition, LEVELS };
