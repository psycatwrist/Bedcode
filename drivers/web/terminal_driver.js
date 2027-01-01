/** Driver for Alpine Linux bootstrap & multiple persistent PTY sessions. */
import { b64DecodeBytes, b64EncodeBytes } from '../core/format.js';

export function createTerminalDriver(http, baseUrl = '') {
  const streams = new Map(); // sessionId -> EventSource

  return {
    getStatus: () => http.get('/api/terminal/status'),
    listSessions: () => http.get('/api/terminal/sessions'),
    bootstrapAlpine: () => http.post('/api/terminal/alpine/bootstrap', {}),
    syncPackets: () => http.post('/api/terminal/sync-packets', {}),
    start: (mode = 'alpine', cols = 100, rows = 28, name = '') =>
      http.post('/api/terminal/start', { mode, cols, rows, name }),
    stop: (id = 0) => http.post('/api/terminal/stop', { id }),
    close: (id) => http.post('/api/terminal/close', { id }),
    rename: (id, name) => http.post('/api/terminal/rename', { id, name }),
    resize: (id, cols, rows) => http.post('/api/terminal/resize', { id, cols, rows }),
    sendText: (id, text) => {
      const enc = new TextEncoder().encode(text);
      return http.post('/api/terminal/input', { id, b64: b64EncodeBytes(enc) });
    },
    connectStream(id, { since = 0, onOutput, onState, onClosed, onError }) {
      this.closeStream(id);
      const es = new EventSource(`${baseUrl}/api/terminal/stream?id=${id}&since=${since}`);
      es.addEventListener('output', (e) => {
        try {
          const msg = JSON.parse(e.data);
          onOutput?.(b64DecodeBytes(msg.b64 || ''), msg.seq);
        } catch { /* ignore */ }
      });
      es.addEventListener('state', (e) => {
        try { onState?.(JSON.parse(e.data)); } catch { /* ignore */ }
      });
      es.addEventListener('closed', () => {
        this.closeStream(id);
        onClosed?.();
      });
      es.addEventListener('error', () => {
        onError?.();
      });
      streams.set(id, es);
    },
    hasStream: (id) => streams.has(id),
    closeStream(id) {
      const es = streams.get(id);
      if (es) {
        es.close();
        streams.delete(id);
      }
    },
    closeAllStreams() {
      for (const es of streams.values()) es.close();
      streams.clear();
    },
  };
}
