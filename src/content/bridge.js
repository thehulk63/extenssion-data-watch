// DataWatch Isolated-World Bridge
// Forwards entry handshakes, telemetry events, and cached resource entries to background.js,
// plus handles live storage snapshot queries.

(function initDataWatchBridge() {
  'use strict';

  const api = window.DataWatchAPI;
  if (!api) return;

  let bufferedEvents = [];
  let latestEnteredAt = null;
  let flushTimer = null;

  function collectResourceEntries() {
    const out = [];
    try {
      if (typeof performance !== 'undefined' && typeof performance.getEntriesByType === 'function') {
        const entries = performance.getEntriesByType('resource') || [];
        const seen = new Set();
        for (const e of entries) {
          if (!e || typeof e.name !== 'string') continue;
          if (!e.name.startsWith('http://') && !e.name.startsWith('https://')) continue;
          const clean = e.name.split('#')[0].slice(0, 240);
          if (seen.has(clean)) continue;
          seen.add(clean);
          out.push({
            url: clean,
            initiatorType: e.initiatorType || 'other'
          });
          if (out.length >= 200) break;
        }
      }
    } catch (_) {}
    return out;
  }

  function flushToBackground() {
    flushTimer = null;
    if (bufferedEvents.length === 0) return;
    const eventsToSend = bufferedEvents;
    bufferedEvents = [];

    api.runtime.sendMessage({
      type: 'DW_PAGE_EVENTS',
      enteredAt: latestEnteredAt,
      pageUrl: window.location.href,
      title: document.title || '',
      isTopFrame: window.top === window,
      events: eventsToSend
    }).catch(() => {});
  }

  function sendResourceSync() {
    if (window.top !== window) return;
    const resources = collectResourceEntries();
    if (resources.length === 0) return;
    api.runtime.sendMessage({
      type: 'DW_PAGE_RESOURCES',
      pageUrl: window.location.href,
      resources
    }).catch(() => {});
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window) return;
    const data = event.data;
    if (!data || data.__datawatch !== true) return;

    if (data.type === 'DATAWATCH_ENTRY') {
      latestEnteredAt = data.enteredAt || Date.now();
      api.runtime.sendMessage({
        type: 'DW_PAGE_ENTRY',
        enteredAt: latestEnteredAt,
        pageUrl: data.pageUrl || window.location.href,
        title: data.title || document.title || ''
      }).catch(() => {});
      return;
    }

    if (data.type !== 'DATAWATCH_EVENTS') return;
    if (data.enteredAt && data.isTopFrame) {
      latestEnteredAt = data.enteredAt;
    }
    if (!Array.isArray(data.events) || data.events.length === 0) return;

    for (const ev of data.events) {
      bufferedEvents.push(ev);
    }

    if (bufferedEvents.length >= 40) {
      flushToBackground();
    } else if (flushTimer === null) {
      flushTimer = setTimeout(flushToBackground, 140);
    }
  });

  window.addEventListener('load', () => {
    setTimeout(sendResourceSync, 300);
  });
  window.addEventListener('pagehide', () => {
    flushToBackground();
    sendResourceSync();
  });

  function readStoragePairs(storageObj) {
    const items = [];
    try {
      for (let i = 0; i < storageObj.length; i++) {
        const key = storageObj.key(i);
        const val = storageObj.getItem(key) || '';
        items.push({
          key,
          valuePreview: val.length > 180 ? val.slice(0, 180) + '…' : val,
          size: val.length
        });
      }
    } catch (_) {}
    return items;
  }

  if (api.runtime.onMessage) {
    api.runtime.onMessage.addListener((message, _sender, sendResponse) => {
      if (!message || message.type !== 'DW_GET_STORAGE_SNAPSHOT') return undefined;
      if (window.top !== window) return undefined;

      flushToBackground();
      const snapshot = {
        origin: window.location.origin,
        documentCookie: document.cookie || '',
        localStorage: readStoragePairs(window.localStorage),
        sessionStorage: readStoragePairs(window.sessionStorage),
        resources: collectResourceEntries()
      };
      sendResponse(snapshot);
      return false;
    });
  }
})();
