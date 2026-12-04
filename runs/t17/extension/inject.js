// MAIN-world provider shim. Gives the page a window.ethereum that forwards to
// the service worker through the isolated content script (postMessage bridge).
(() => {
  let seq = 0;
  const pending = new Map();

  window.addEventListener('message', (ev) => {
    if (ev.source !== window) return;
    const d = ev.data;
    if (!d || d.source !== 't17-wallet' || d.target !== 'inject') return;
    const p = pending.get(d.id);
    if (!p) return;
    pending.delete(d.id);
    if (d.error) p.reject(new Error(d.error)); else p.resolve(d.result);
  });

  window.ethereum = {
    isT17: true,
    isMetaMask: false,
    async request({ method, params = [] }) {
      const id = ++seq;
      return new Promise((resolve, reject) => {
        pending.set(id, { resolve, reject });
        window.postMessage({ source: 't17-provider', target: 'bridge', id, method, params }, '*');
        setTimeout(() => {
          if (pending.has(id)) { pending.delete(id); reject(new Error('wallet timeout: ' + method)); }
        }, 15_000);
      });
    },
    on() {},
    removeListener() {},
  };

  window.dispatchEvent(new Event('ethereum#initialized'));
})();
