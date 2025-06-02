// AES-256-GCM = confidentiality + integrity (authenticated encryption). Any bit flip => decrypt throws.
const crypto = require('crypto');

function encrypt(key, obj) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(JSON.stringify(obj), 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64url');
}
function decrypt(key, token) {
  const buf = Buffer.from(String(token), 'base64url');
  if (buf.length < 29) throw new Error('malformed token');
  const d = crypto.createDecipheriv('aes-256-gcm', key, buf.subarray(0, 12));
  d.setAuthTag(buf.subarray(12, 28));
  const pt = Buffer.concat([d.update(buf.subarray(28)), d.final()]); // throws if tampered
  return JSON.parse(pt.toString('utf8'));
}
const randomKey = () => crypto.randomBytes(32);
const b64 = (buf) => buf.toString('base64');
const fromB64 = (s) => Buffer.from(s, 'base64');
// Long-term user key (Kerberos-style) derived from the password with scrypt.
const deriveUserKey = (password, username) =>
  crypto.scryptSync(password, crypto.createHash('sha256').update('securecorp:' + username).digest(), 32);

module.exports = { encrypt, decrypt, randomKey, b64, fromB64, deriveUserKey };
