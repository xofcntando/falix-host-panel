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

module.exports = {
  FalixError,
  me: () => call('GET', '/me'),
  status: (id) => call('GET', `/servers/${id}/console/status`),
  log: (id) => call('GET', `/servers/${id}/console/log`),
  power: (id, signal) => call('POST', `/servers/${id}/power`, { signal }),
  command: (id, command) => call('POST', `/servers/${id}/commands`, { command }),
  list: () => call('GET', '/servers?limit=100'),
};
