const express = require('express');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const { createStore } = require('./store');
const falix = require('./falix');

const PORT = process.env.PORT || 3000;
const ADMIN_USER = process.env.ADMIN_USERNAME || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASSWORD;
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'); // set it on Render so logins survive restarts
const SESSION_DAYS = 30; // log in once, stay in for 30 days
const ACTIVE = new Set(['running', 'starting', 'online']);

function makeApp(store, api = falix) {
  const app = express();
  app.use(express.json({ limit: '20kb' }));
  app.disable('x-powered-by');
  let state = { users: [], servers: [] };
  let writing = Promise.resolve();
  const persist = () => (writing = writing.then(() => store.save(state)));

  // ---------- sessions (signed cookie, no server-side session storage needed) ----------
  const sign = (p) => crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
  function issue(res, sub, role) {
    const exp = Date.now() + SESSION_DAYS * 864e5;
    const p = Buffer.from(JSON.stringify({ sub, role, exp })).toString('base64url');
    res.cookie('sid', `${p}.${sign(p)}`, {
      httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: SESSION_DAYS * 864e5,
    });
  }
  function readSession(req) {
    const m = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie || '');
    if (!m) return null;
    const [p, s] = decodeURIComponent(m[1]).split('.');
    if (!p || !s) return null;
    const a = Buffer.from(sign(p)), b = Buffer.from(s);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    try {
      const d = JSON.parse(Buffer.from(p, 'base64url').toString());
      return d.exp > Date.now() ? d : null;
    } catch { return null; }
  }
  function auth(req, res, next) {
    const s = readSession(req);
    if (!s) return res.status(401).json({ error: 'Not logged in' });
    if (s.role === 'user' && !state.users.find((u) => u.id === s.sub)) return res.status(401).json({ error: 'Account removed' });
    req.user = s;
    next();
  }
  const adminOnly = (req, res, next) => (req.user.role === 'admin' ? next() : res.status(403).json({ error: 'Admin only' }));

  // ---------- login with basic brute-force limit ----------
  const fails = new Map();
  app.post('/api/login', async (req, res) => {
    const ip = req.headers['x-forwarded-for'] || req.ip;
    const f = fails.get(ip) || { n: 0, t: Date.now() };
    if (Date.now() - f.t > 15 * 60e3) { f.n = 0; f.t = Date.now(); }
    if (f.n >= 10) return res.status(429).json({ error: 'Too many attempts. Try again in 15 minutes.' });
    const { username = '', password = '' } = req.body || {};
    let ok = null;
    if (ADMIN_PASS && username === ADMIN_USER && safeEq(password, ADMIN_PASS)) ok = { sub: 'admin', role: 'admin', username };
    else {
      const u = state.users.find((x) => x.username.toLowerCase() === String(username).toLowerCase());
      if (u && (await bcrypt.compare(String(password), u.passHash))) ok = { sub: u.id, role: 'user', username: u.username };
    }
    if (!ok) { f.n++; fails.set(ip, f); return res.status(401).json({ error: 'Wrong username or password' }); }
    issue(res, ok.sub, ok.role);
    res.json({ username: ok.username, role: ok.role });
  });
  app.post('/api/logout', (req, res) => { res.clearCookie('sid'); res.json({ ok: true }); });
  app.get('/api/me', auth, (req, res) => {
    const u = req.user.role === 'admin' ? { username: ADMIN_USER } : state.users.find((x) => x.id === req.user.sub);
    res.json({ username: u.username, role: req.user.role });
  });
  function safeEq(a, b) {
    const x = crypto.createHash('sha256').update(String(a)).digest();
    const y = crypto.createHash('sha256').update(String(b)).digest();
    return crypto.timingSafeEqual(x, y);
  }

  // ---------- server access ----------
  const visible = (req) =>
    req.user.role === 'admin' ? state.servers : state.servers.filter((s) => (state.users.find((u) => u.id === req.user.sub)?.servers || []).includes(s.id));
  function getServer(req, res, next) {
    const s = visible(req).find((x) => x.id === req.params.id);
    if (!s) return res.status(404).json({ error: 'Server not found' });
    req.server = s;
    next();
  }
  const fail = (res, e) => {
    const status = e.status && e.status >= 400 && e.status < 600 ? e.status : 502;
    res.status(status === 401 ? 502 : status).json({ error: e.message, code: e.code, actionUrl: e.actionUrl });
  };
  const pub = (s) => ({ id: s.id, name: s.name, falixId: s.falixId, locked: !!s.locked, lockReason: s.lockReason || '' });

  app.get('/api/servers', auth, async (req, res) => {
    const out = await Promise.all(
      visible(req).map(async (s) => {
        try {
          const st = await api.status(s.falixId);
          return { ...pub(s), status: st.status, resources: st.resources, nodeReady: st.node_ready };
        } catch (e) { return { ...pub(s), status: 'unknown', error: e.message }; }
      })
    );
    res.json(out);
  });

  app.post('/api/servers/:id/power', auth, getServer, async (req, res) => {
    const signal = String((req.body || {}).signal);
    if (!['start', 'stop', 'restart', 'kill'].includes(signal)) return res.status(400).json({ error: 'Bad signal' });
    if (req.server.locked && (signal === 'start' || signal === 'restart'))
      return res.status(423).json({ error: 'This server is locked by the admin.' + (req.server.lockReason ? ' Reason: ' + req.server.lockReason : '') });
    try { res.json(await api.power(req.server.falixId, signal)); } catch (e) { fail(res, e); }
  });
  app.post('/api/servers/:id/command', auth, getServer, async (req, res) => {
    const command = String((req.body || {}).command || '').trim();
    if (!command || command.includes('\n') || command.length > 500) return res.status(400).json({ error: 'Invalid command' });
    if (req.server.locked) return res.status(423).json({ error: 'This server is locked by the admin.' });
    try { res.json(await api.command(req.server.falixId, command)); } catch (e) { fail(res, e); }
  });
  app.get('/api/servers/:id/log', auth, getServer, async (req, res) => {
    try { res.json(await api.log(req.server.falixId)); } catch (e) { fail(res, e); }
  });


  // ---------- deploy tools: files, upload, GitHub / URL deploy, startup ----------
  const writable = (req, res, next) => (req.server.locked ? res.status(423).json({ error: 'This server is locked by the admin.' }) : next());
  const safePath = (p) => { const n = api.norm ? api.norm(p) : '/' + String(p || '/'); return n.includes('..') ? null : n; };
  app.get('/api/servers/:id/files', auth, getServer, async (req, res) => {
    try { const r = await api.files(req.server.falixId, safePath(req.query.dir) || '/'); res.json(r); } catch (e) { fail(res, e); }
  });
  app.get('/api/servers/:id/file', auth, getServer, async (req, res) => {
    const p = safePath(req.query.path); if (!p) return res.status(400).json({ error: 'Bad path' });
    try { res.json(await api.readFile(req.server.falixId, p)); } catch (e) { fail(res, e); }
  });
  app.put('/api/servers/:id/file', auth, getServer, writable, async (req, res) => {
    const p = safePath((req.body || {}).path); if (!p) return res.status(400).json({ error: 'Bad path' });
    try { res.json(await api.writeFile(req.server.falixId, p, String((req.body || {}).content ?? ''))); } catch (e) { fail(res, e); }
  });
  app.post('/api/servers/:id/files/delete', auth, getServer, writable, async (req, res) => {
    const paths = ((req.body || {}).paths || []).map(safePath).filter((p) => p && p !== '/');
    if (!paths.length) return res.status(400).json({ error: 'Nothing to delete' });
    try { res.json(await api.deleteFiles(req.server.falixId, paths)); } catch (e) { fail(res, e); }
  });
  app.post('/api/servers/:id/files/folder', auth, getServer, writable, async (req, res) => {
    const name = String((req.body || {}).name || '').trim();
    if (!name || /[\\/]/.test(name)) return res.status(400).json({ error: 'Invalid folder name' });
    try { res.json(await api.mkdir(req.server.falixId, safePath((req.body || {}).path) || '/', name)); } catch (e) { fail(res, e); }
  });
  // Upload: browser sends the raw file to us, we forward it to the node via Falix's signed upload URL.
  app.post('/api/servers/:id/upload', auth, getServer, writable, express.raw({ type: '*/*', limit: '60mb' }), async (req, res) => {
    const dir = safePath(req.query.dir) || '/'; const name = String(req.query.name || '').replace(/[\\/]/g, '');
    if (!name || !req.body || !req.body.length) return res.status(400).json({ error: 'No file received' });
    try {
      const up = await api.uploadUrl(req.server.falixId);
      const form = new FormData();
      form.append('files', new Blob([req.body]), name);
      const url = up.url + (up.url.includes('?') ? '&' : '?') + 'directory=' + encodeURIComponent(dir);
      const r = await fetch(url, { method: 'POST', body: form, signal: AbortSignal.timeout(120000) });
      if (!r.ok) return res.status(502).json({ error: 'Node rejected upload (' + r.status + ')' });
      res.json({ ok: true, name, dir });
    } catch (e) { fail(res, e); }
  });
  async function pullAndExtract(s, url, dir, fileName, extract) {
    await api.pull(s.falixId, url, dir, fileName);
    if (extract) {
      for (let i = 0; i < 20; i++) { // wait for the download to finish
        const st = await api.pullStatus(s.falixId).catch(() => null);
        if (!st || !(Array.isArray(st) ? st.length : (st.downloads || st.items || []).length)) break;
        await new Promise((r) => setTimeout(r, 1500));
      }
      return api.decompress(s.falixId, dir.replace(/\/$/, '') + '/' + fileName, dir);
    }
  }
  // Deploy any public GitHub repo (downloads the branch zip and extracts it into the server).
  app.post('/api/servers/:id/deploy/github', auth, getServer, writable, async (req, res) => {
    const m = /^(?:https?:\/\/github\.com\/)?([\w.-]+)\/([\w.-]+?)(?:\.git)?\/?$/.exec(String((req.body || {}).repo || '').trim());
    if (!m) return res.status(400).json({ error: 'Enter a public GitHub repo like owner/name' });
    const branch = String((req.body || {}).branch || 'main').replace(/[^\w./-]/g, '');
    const url = `https://codeload.github.com/${m[1]}/${m[2]}/zip/refs/heads/${branch}`;
    try { await pullAndExtract(req.server, url, '/', 'deploy.zip', true); res.json({ ok: true, note: `Deployed ${m[1]}/${m[2]}@${branch}. Files are in a folder named ${m[2]}-${branch}. Set the startup file below, then restart.` }); }
    catch (e) { fail(res, e); }
  });
  app.post('/api/servers/:id/deploy/url', auth, getServer, writable, async (req, res) => {
    const url = String((req.body || {}).url || '').trim();
    if (!/^https?:\/\//i.test(url)) return res.status(400).json({ error: 'Enter a full http(s) URL' });
    const extract = !!(req.body || {}).extract; const name = extract ? 'deploy-url.zip' : undefined;
    try { await pullAndExtract(req.server, url, safePath((req.body || {}).dir) || '/', name, extract); res.json({ ok: true }); } catch (e) { fail(res, e); }
  });
  app.get('/api/servers/:id/startup', auth, getServer, async (req, res) => {
    try {
      const r = await api.startup(req.server.falixId);
      res.json({ command: r.startup_command, image: r.docker_image, variables: (r.variables || []).map((v) => ({ env: v.env_variable, name: v.name, description: v.description, value: v.server_value ?? v.value ?? v.default_value, editable: v.user_editable !== false })) });
    } catch (e) { fail(res, e); }
  });
  app.put('/api/servers/:id/startup/:env', auth, getServer, writable, async (req, res) => {
    if (!/^[A-Z0-9_]{1,64}$/.test(req.params.env)) return res.status(400).json({ error: 'Bad variable' });
    try { res.json(await api.setVariable(req.server.falixId, req.params.env, (req.body || {}).value ?? '')); } catch (e) { fail(res, e); }
  });

  // ---------- admin ----------
  app.post('/api/admin/servers', auth, adminOnly, async (req, res) => {
    const falixId = parseInt(String((req.body || {}).falixId || '').replace(/\D/g, ''), 10);
    if (!falixId) return res.status(400).json({ error: 'Enter the Falix server ID (the number in the console URL)' });
    if (state.servers.some((s) => s.falixId === falixId)) return res.status(409).json({ error: 'Already added' });
    let name = String((req.body || {}).name || '').trim();
    try {
      const st = await api.status(falixId);
      if (!name) name = st.server_name;
    } catch (e) { return res.status(400).json({ error: 'Falix rejected that server: ' + e.message }); }
    const s = { id: crypto.randomUUID(), falixId, name: name || 'Server ' + falixId, locked: false, lockReason: '' };
    state.servers.push(s);
    await persist();
    res.json(pub(s));
  });
  app.delete('/api/admin/servers/:id', auth, adminOnly, async (req, res) => {
    state.servers = state.servers.filter((s) => s.id !== req.params.id);
    state.users.forEach((u) => (u.servers = u.servers.filter((id) => id !== req.params.id)));
    await persist();
    res.json({ ok: true });
  });
  app.post('/api/admin/servers/:id/lock', auth, adminOnly, async (req, res) => {
    const s = state.servers.find((x) => x.id === req.params.id);
    if (!s) return res.status(404).json({ error: 'Server not found' });
    s.locked = !!(req.body || {}).locked;
    s.lockReason = s.locked ? String((req.body || {}).reason || '').slice(0, 200) : '';
    await persist();
    if (s.locked) enforce(s).catch(() => {});
    res.json(pub(s));
  });
  app.get('/api/admin/users', auth, adminOnly, (req, res) =>
    res.json(state.users.map((u) => ({ id: u.id, username: u.username, servers: u.servers }))));
  app.post('/api/admin/users', auth, adminOnly, async (req, res) => {
    const { username = '', password = '', servers = [] } = req.body || {};
    if (!/^[A-Za-z0-9_.-]{3,32}$/.test(username)) return res.status(400).json({ error: 'Username: 3-32 letters, numbers, . _ -' });
    if (String(password).length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
    if (username.toLowerCase() === ADMIN_USER.toLowerCase() || state.users.some((u) => u.username.toLowerCase() === username.toLowerCase()))
      return res.status(409).json({ error: 'Username taken' });
    const u = { id: crypto.randomUUID(), username, passHash: await bcrypt.hash(String(password), 10), servers: servers.filter((id) => state.servers.some((s) => s.id === id)) };
    state.users.push(u);
    await persist();
    res.json({ id: u.id, username: u.username, servers: u.servers });
  });
  app.patch('/api/admin/users/:id', auth, adminOnly, async (req, res) => {
    const u = state.users.find((x) => x.id === req.params.id);
    if (!u) return res.status(404).json({ error: 'User not found' });
    const { servers, password } = req.body || {};
    if (Array.isArray(servers)) u.servers = servers.filter((id) => state.servers.some((s) => s.id === id));
    if (password) { if (String(password).length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' }); u.passHash = await bcrypt.hash(String(password), 10); }
    await persist();
    res.json({ id: u.id, username: u.username, servers: u.servers });
  });
  app.delete('/api/admin/users/:id', auth, adminOnly, async (req, res) => {
    state.users = state.users.filter((u) => u.id !== req.params.id);
    await persist();
    res.json({ ok: true });
  });

  // ---------- lock enforcement watchdog ----------
  async function enforce(s) {
    const st = await api.status(s.falixId);
    if (ACTIVE.has(String(st.status).toLowerCase())) {
      await api.power(s.falixId, 'kill');
      console.log(`[lock] killed locked server ${s.name} (${s.falixId})`);
    }
  }
  let timer = null;
  async function init() {
    state = await store.load();
    state.users ||= []; state.servers ||= [];
    // Seed the first server from env so a fresh Render deploy is usable immediately.
    const m = /server\/(\d+)/.exec(process.env.FALIX_SERVER_ID || '') || /(\d+)/.exec(process.env.FALIX_SERVER_ID || '');
    const seed = m ? parseInt(m[1], 10) : 0;
    if (seed && !state.servers.some((s) => s.falixId === seed)) {
      state.servers.push({ id: crypto.randomUUID(), falixId: seed, name: process.env.FALIX_SERVER_NAME || 'Server ' + seed, locked: false, lockReason: '' });
      await persist();
    }
    timer = setInterval(() => state.servers.filter((s) => s.locked).forEach((s) => enforce(s).catch((e) => console.log('[lock] check failed:', e.message))), 30000);
    timer.unref();
  }

  app.get('/healthz', (req, res) => res.send('ok'));
  app.use(express.static(require('path').join(__dirname, 'public')));
  return { app, init, enforce, getState: () => state };
}

module.exports = { makeApp };

if (require.main === module) {
  (async () => {
    if (!ADMIN_PASS) { console.error('Set ADMIN_PASSWORD (and optionally ADMIN_USERNAME).'); process.exit(1); }
    if (!process.env.SESSION_SECRET) console.warn('SESSION_SECRET not set: logins will reset on every restart.');
    const store = await createStore();
    console.log('Storage:', store.kind);
    const { app, init } = makeApp(store);
    await init();
    app.listen(PORT, () => console.log('Host panel listening on', PORT));
  })();
}
