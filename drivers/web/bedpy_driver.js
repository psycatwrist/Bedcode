/** Driver for multiple persistent isolated Bedpy Python scripting instances. */

export function createBedpyDriver(http) {
  return {
    listInstances: () => http.get('/api/python/instances'),
    createInstance: (name = '') => http.post('/api/python/instances', { name }),
    closeInstance: (id) => http.post('/api/python/close', { id }),
    renameInstance: (id, name) => http.post('/api/python/rename', { id, name }),
    getState: (id = 0, since = 0, includeScript = false) =>
      http.get(`/api/python?id=${id}&since=${since}&include_script=${includeScript ? 1 : 0}`),
    loadScript: (id, filename, script) =>
      http.post('/api/python/load', { id, filename, script }),
    stop: (id = 0) => http.post('/api/python/stop', { id }),
    exec: (id, input) => http.post('/api/python/exec', { id, input }),
    clearConsole: (id = 0) => http.post('/api/python/clear', { id }),
  };
}
