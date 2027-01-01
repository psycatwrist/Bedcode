/** Driver for .bedins rules library & dispatch index. */

export function createRulesDriver(http) {
  return {
    getState: () => http.get('/api/bedins'),
    loadPath: (path) => http.post('/api/bedins/load', { path }),
  };
}
