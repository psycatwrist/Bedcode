/** Driver for Bedrock capture, BPF filters, virtual interfaces & decoded packets. */

export function createCaptureDriver(http) {
  return {
    listInterfaces: () => http.get('/api/interfaces'),
    listVirtualInterfaces: () => http.get('/api/interfaces/virtual'),
    createVirtualInterface: (spec) => http.post('/api/interfaces/virtual', spec),
    deleteVirtualInterface: (name) => http.post('/api/interfaces/delete', { name }),
    setInterfaceState: (name, up) => http.post('/api/interfaces/state', { name, up: up ? 1 : 0 }),
    renameInterface: (name, newName) => http.post('/api/interfaces/rename', { name, new_name: newName }),
    setInterfaceChannel: (name, channel) => http.post('/api/interfaces/channel', { name, channel: Number(channel) }),
    listPresets: () => http.get('/api/filters/presets'),
    validateFilter: (filter) => http.post('/api/filter/validate', { filter }),
    getStatus: () => http.get('/api/status'),
    getStats: () => http.get('/api/stats'),
    getPackets: (since = 0, limit = 200) => http.get(`/api/packets?since=${since}&limit=${limit}`),
    getPacketsPage: (offset = 0, limit = 100) => http.get(`/api/packets/page?offset=${offset}&limit=${limit}`),
    savePcap: (path) => http.post('/api/capture/save', { path }),
    downloadPcapUrl: () => '/api/capture/download',
    start: (payload) => http.post('/api/capture/start', payload),
    stop: () => http.post('/api/capture/stop', {}),
    applyFilter: (filter) => http.post('/api/capture/filter', { filter }),
    clear: () => http.post('/api/capture/clear', {}),
  };
}
