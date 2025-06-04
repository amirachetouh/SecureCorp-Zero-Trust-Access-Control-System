// Starts KDC + PDP + Resource Server in one process (dev convenience).
const kdc = require('./kdc'), pdp = require('./pdp'), rs = require('./resource');
Promise.all([kdc.start(), pdp.start(), rs.start()]).then(() => console.log('SecureCorp up: KDC:4001 PDP:4002 RS:4003'));
