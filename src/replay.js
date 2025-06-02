// Replay cache: remembers authenticator nonces for a limited window (>= 2x clock skew).
module.exports = class ReplayCache {
  constructor(ttlMs) { this.ttl = ttlMs; this.m = new Map(); }
  seen(key) {
    const now = Date.now();
    for (const [k, exp] of this.m) if (exp < now) this.m.delete(k);
    if (this.m.has(key)) return true;
    this.m.set(key, now + this.ttl);
    return false;
  }
};
