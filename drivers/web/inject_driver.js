/** Driver for Bedcode packet synthesis & Bedrock scheduled packet injection. */

export function createInjectDriver(http) {
  return {
    listSchemas: () => http.get('/api/inject/schemas'),
    getSchema: (bedcodeId) => http.get(`/api/inject/schema?id=${bedcodeId}`),
    build: (bedcodeId, fields) => http.post('/api/inject/build', { bedcode_id: Number(bedcodeId), fields }),
    sendOnce: ({ iface, bedcodeId, fields, hex }) =>
      http.post('/api/inject/send', {
        iface,
        bedcode_id: Number(bedcodeId || 0),
        fields: fields || [],
        hex: hex || '',
      }),
    listJobs: () => http.get('/api/inject/jobs'),
    saveJob: (job) => http.post('/api/inject/jobs', job),
    startJob: (id) => http.post('/api/inject/jobs/start', { id }),
    stopJob: (id) => http.post('/api/inject/jobs/stop', { id }),
    deleteJob: (id) => http.post('/api/inject/jobs/delete', { id }),
  };
}
