/** Driver for live SSE packet & telemetry streaming. */

export function createStreamDriver(baseUrl = '') {
  let es = null;

  return {
    connect({ onOpen, onError, onPacket, onStats, onStatus, onClear }) {
      this.close();
      es = new EventSource(`${baseUrl}/api/stream?since=0`);
      es.addEventListener('open', () => onOpen?.());
      es.addEventListener('error', () => onError?.());
      es.addEventListener('packet', (e) => {
        try { onPacket?.(JSON.parse(e.data)); } catch { /* ignore */ }
      });
      es.addEventListener('stats', (e) => {
        try { onStats?.(JSON.parse(e.data)); } catch { /* ignore */ }
      });
      es.addEventListener('status', (e) => {
        try { onStatus?.(JSON.parse(e.data)); } catch { /* ignore */ }
      });
      es.addEventListener('clear', () => onClear?.());
    },
    close() {
      if (es) {
        es.close();
        es = null;
      }
    },
  };
}
