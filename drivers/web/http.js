/**
 * Base HTTP transport driver.
 * Swap `baseUrl` or replace this module to point the independent Web UI at any server.
 */
export function createHttpDriver(baseUrl = '') {
  async function request(method, path, body = undefined) {
    const opts = { method, headers: {} };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(`${baseUrl}${path}`, opts);
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || `HTTP ${res.status} ${res.statusText}`);
    }
    return data;
  }

  return {
    baseUrl,
    get: (path) => request('GET', path),
    post: (path, body) => request('POST', path, body),
  };
}
