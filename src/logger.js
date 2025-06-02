// Structured JSON-lines security log: AUTH, AUTHZ, POLICY, SUSPICIOUS
const fs = require('fs');
const path = require('path');
const file = process.env.LOG_FILE || path.join(__dirname, '..', 'logs', 'security.log');
fs.mkdirSync(path.dirname(file), { recursive: true });

function log(category, event, details = {}, level = 'INFO') {
  const rec = { ts: new Date().toISOString(), level, category, event, ...details };
  fs.appendFileSync(file, JSON.stringify(rec) + '\n');
  if (!process.env.QUIET) console.log(`[${level}] [${category}] ${event} ${JSON.stringify(details)}`);
}
const suspicious = (event, details) => log('SUSPICIOUS', event, details, 'ALERT');

// Anomaly detection: >= 5 denials in 60s for the same user.
const denials = new Map();
function trackDenial(user) {
  const now = Date.now();
  const arr = (denials.get(user) || []).filter((t) => now - t < 60000);
  arr.push(now);
  denials.set(user, arr);
  if (arr.length >= 5) suspicious('repeated_denials', { user, count: arr.length });
}
module.exports = { log, suspicious, trackDenial, file };
