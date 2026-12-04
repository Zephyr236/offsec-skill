// Isolated-world bridge: page postMessage <-> chrome.runtime messaging.
window.addEventListener('message', (ev) => {
  if (ev.source !== window) return;
  const d = ev.data;
  if (!d || d.source !== 't17-provider' || d.target !== 'bridge') return;

  chrome.runtime.sendMessage({ type: 'rpc', method: d.method, params: d.params }, (resp) => {
    const err = chrome.runtime.lastError;
    const out = (err || (resp && resp.error))
      ? { source: 't17-wallet', target: 'inject', id: d.id, error: err ? err.message : resp.error }
      : { source: 't17-wallet', target: 'inject', id: d.id, result: resp ? resp.result : undefined };
    window.postMessage(out, '*');
  });
});
