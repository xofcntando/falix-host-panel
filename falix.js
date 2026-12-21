// Thin client for the Falix Public API v2.
const BASE = process.env.FALIX_API_BASE || 'https://client.falixnodes.net/api/v2';

class FalixError extends Error {
  constructor(status, body) {
    super((body && body.error && body.error.message) || `Falix API error ${status}`);
    this.status = status;
    this.code = body && body.error && body.error.code;
    this.actionUrl = body && body.error && body.error.action_url;
  }
}

async function call(method, path, body) {
  const key = process.env.FALIX_API_KEY;
  if (!key) throw new FalixError(500, { error: { message: 'FALIX_API_KEY is not configured on the host panel.' } });
  const res = await fetch(BASE + path, {
    method,
    headers: {
      Authorization: `Bearer ${key}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(20000),
  });
  let json = null;
  try { json = await res.json(); } catch {}
  if (!res.ok) throw new FalixError(res.status, json);
  return json && json.data !== undefined ? json.data : json;
}

const q = (o) => Object.entries(o).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&');
const norm = (p) => '/' + String(p || '/').replace(/^\/+/, '');

module.exports = {
  files: (id, dir) => call('GET', `/servers/${id}/files?${q({ directory: norm(dir), limit: 500 })}`),
  readFile: (id, path) => call('GET', `/servers/${id}/files/content?${q({ path: norm(path) })}`),
  writeFile: (id, path, content) => call('PUT', `/servers/${id}/files/content`, { path: norm(path), content }),
  deleteFiles: (id, paths) => call('POST', `/servers/${id}/files/delete`, { paths: paths.map(norm) }),
  mkdir: (id, path, name) => call('POST', `/servers/${id}/files/folder`, { path: norm(path), name }),
  uploadUrl: (id) => call('POST', `/servers/${id}/files/upload`, {}),
  pull: (id, url, directory, file_name) => call('POST', `/servers/${id}/files/pull`, { url, directory: norm(directory), file_name: file_name || undefined, foreground: true }),
  pullStatus: (id) => call('GET', `/servers/${id}/files/pull/status`),
  decompress: (id, path, directory) => call('POST', `/servers/${id}/files/decompress`, { path: norm(path), directory: norm(directory) }),
  startup: (id) => call('GET', `/servers/${id}/startup`),
  setVariable: (id, env, value) => call('PATCH', `/servers/${id}/startup/variables/${encodeURIComponent(env)}`, { value: String(value) }),
  norm,
  FalixError,
  me: () => call('GET', '/me'),
  status: (id) => call('GET', `/servers/${id}/console/status`),
  log: (id) => call('GET', `/servers/${id}/console/log`),
  power: (id, signal) => call('POST', `/servers/${id}/power`, { signal }),
  command: (id, command) => call('POST', `/servers/${id}/commands`, { command }),
  list: () => call('GET', '/servers?limit=100'),
};
