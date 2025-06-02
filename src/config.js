// Central configuration. In production: keys come from a secret manager / env vars.
const crypto = require('crypto');
const key = (name, dflt) => crypto.createHash('sha256').update(process.env[name] || dflt).digest();
const ports = {
  kdc: +process.env.KDC_PORT || 4001,
  pdp: +process.env.PDP_PORT || 4002,
  rs: +process.env.RS_PORT || 4003,
};
module.exports = {
  host: process.env.HOST || '127.0.0.1',
  ports,
  urls: {
    kdc: process.env.KDC_URL || `http://127.0.0.1:${ports.kdc}`,
    pdp: process.env.PDP_URL || `http://127.0.0.1:${ports.pdp}`,
    rs: process.env.RS_URL || `http://127.0.0.1:${ports.rs}`,
  },
  keys: {
    tgs: key('KEY_TGS', 'dev-tgs-key'),                       // KDC-only: encrypts TGTs
    service: { 'resource-server': key('KEY_RS', 'dev-rs-key') }, // shared KDC <-> resource server
    pdpSecret: process.env.PDP_SECRET || 'dev-pdp-shared-secret', // resource server -> PDP
  },
  ttl: { tgt: 8 * 3600 * 1000, ticket: 10 * 60 * 1000, skew: 60 * 1000 },
  lockout: { maxFails: 5, durationMs: 5 * 60 * 1000 },
  // Switch used ONLY by the attack demos to expose the vulnerable behaviour.
  vulnerable: process.env.VULNERABLE === '1',
  // Clock used for environment attributes (overridable in tests).
  now: () => new Date(),
};
