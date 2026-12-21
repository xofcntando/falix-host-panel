process.env.ADMIN_PASSWORD = 'adminpass123';
process.env.SESSION_SECRET = 'testsecret';
process.env.FALIX_SERVER_ID = '3633416';
process.env.DATA_DIR = '/tmp/hp-test-' + Date.now();
const assert = require('assert');
const { makeApp } = require('./server');
const { createStore } = require('./store');

const calls = [];
let status = 'running';
const fake = {
  status: async (id) => ({ status, server_name: 'Ntando', resources: null, node_ready: true }),
  power: async (id, s) => { calls.push(['power', id, s]); if (s === 'kill' || s === 'stop') status = 'offline'; if (s === 'start') status = 'running'; return { signal: s, state: 'applied' }; },
  command: async (id, c) => { calls.push(['cmd', id, c]); return { accepted: true }; },
  log: async () => ({ lines: ['hello'] }),
};

(async () => {
  const { app, init, enforce } = makeApp(await createStore(), fake);
  await init();
  const srv = app.listen(0); const base = 'http://127.0.0.1:' + srv.address().port;
  const j = async (m, p, b, c) => {
    const r = await fetch(base + p, { method: m, headers: { 'Content-Type': 'application/json', ...(c ? { cookie: c } : {}) }, body: b ? JSON.stringify(b) : undefined });
    return { r, body: await r.json().catch(() => ({})), cookie: (r.headers.get('set-cookie') || '').split(';')[0] };
  };
  assert.equal((await j('GET', '/api/servers')).r.status, 401);
  assert.equal((await j('POST', '/api/login', { username: 'admin', password: 'bad' })).r.status, 401);
  const a = await j('POST', '/api/login', { username: 'admin', password: 'adminpass123' });
  assert.equal(a.body.role, 'admin'); const A = a.cookie;
  let list = (await j('GET', '/api/servers', null, A)).body;
  assert.equal(list.length, 1); assert.equal(list[0].falixId, 3633416); const sid = list[0].id;
  // add + assign user
  const u = await j('POST', '/api/admin/users', { username: 'bob', password: 'bobpass123', servers: [sid] }, A); assert.equal(u.r.status, 200);
  const b = await j('POST', '/api/login', { username: 'bob', password: 'bobpass123' }); assert.equal(b.body.role, 'user'); const B = b.cookie;
  assert.equal((await j('GET', '/api/admin/users', null, B)).r.status, 403);
  assert.equal((await j('GET', '/api/servers', null, B)).body.length, 1);
  assert.equal((await j('POST', `/api/servers/${sid}/command`, { command: 'say hi' }, B)).r.status, 200);
  // lock
  assert.equal((await j('POST', `/api/admin/servers/${sid}/lock`, { locked: true, reason: 'unpaid' }, A)).body.locked, true);
  await new Promise((r) => setTimeout(r, 100));
  assert.ok(calls.some((c) => c[0] === 'power' && c[2] === 'kill'), 'lock should kill running server');
  assert.equal((await j('POST', `/api/servers/${sid}/power`, { signal: 'start' }, B)).r.status, 423);
  assert.equal((await j('POST', `/api/servers/${sid}/command`, { command: 'say hi' }, B)).r.status, 423);
  // someone starts it directly on Falix; watchdog must kill it again
  status = 'running'; calls.length = 0; await enforce(app.locals.x || (await j('GET','/api/servers',null,A)).body && { falixId: 3633416, name: 'Ntando' });
  assert.ok(calls.some((c) => c[2] === 'kill'), 'watchdog re-kills');
  // unlock
  await j('POST', `/api/admin/servers/${sid}/lock`, { locked: false }, A);
  assert.equal((await j('POST', `/api/servers/${sid}/power`, { signal: 'start' }, B)).r.status, 200);
  // tampered cookie
  assert.equal((await j('GET', '/api/me', null, B.slice(0, -2) + 'xx')).r.status, 401);
  // user cannot see other servers
  const other = await j('POST', '/api/servers/nope/power', { signal: 'stop' }, B); assert.equal(other.r.status, 404);
  console.log('ALL TESTS PASSED'); srv.close(); process.exit(0);
})().catch((e) => { console.error('FAIL', e); process.exit(1); });
