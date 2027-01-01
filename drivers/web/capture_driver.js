/** Driver for Bedrock capture, BPF filters, virtual interfaces & decoded packets. */

export function createCaptureDriver(http) {
  return {
    listInterfaces: () => http.get('/api/interfaces'),
    listVirtualInterfaces: () => http.get('/api/interfaces/virtual'),
    createVirtualInterface: (spec) => http.post('/api/interfaces/virtual', spec),
    deleteVirtualInterface: (name) => http.post('/api/interfaces/delete', { name }),
    listPresets: () => http.get('/api/filters/presets'),
    validateFilter: (filter) => http.post('/api/filter/validate', { filter }),
    getStatus: () => http.get('/api/status'),
    getStats: () => http.get('/api/stats'),
    getPackets: (since = 0, limit = 200) => http.get(`/api/packets?since=${since}&limit=${limit}`),
    start: (payload) => http.post('/api/capture/start', payload),
    stop: () => http.post('/api/capture/stop', {}),
    applyFilter: (filter) => http.post('/api/capture/filter', { filter }),
    clear: () => http.post('/api/capture/clear', {}),
  };
}
