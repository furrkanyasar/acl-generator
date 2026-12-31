/**
 * Preloadable test environment shim.
 * Must be imported FIRST before any module that evaluates localStorage at module load time (e.g. i18n.js)
 * so ES Module import hoisting never leaves globalThis.localStorage undefined in Node.js.
 */

if (typeof globalThis.localStorage === 'undefined') {
  const store = new Map();
  globalThis.localStorage = {
    getItem(key) {
      return store.has(key) ? store.get(key) : null;
    },
    setItem(key, val) {
      store.set(String(key), String(val));
    },
    removeItem(key) {
      store.delete(String(key));
    },
    clear() {
      store.clear();
    }
  };
}
