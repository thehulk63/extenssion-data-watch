// Cross-browser WebExtension API compatibility layer
// Works across Chrome, Edge, Brave, Opera, Vivaldi, Arc, Firefox, and Safari WebExtensions.

(function initDataWatchApi(globalScope) {
  'use strict';

  const hasBrowser = typeof globalScope.browser !== 'undefined' && globalScope.browser !== null;
  const raw = hasBrowser ? globalScope.browser : globalScope.chrome;

  function promisify(fn, ctx) {
    return function wrappedApi(...args) {
      if (!fn) {
        return Promise.reject(new Error('Extension API method unavailable'));
      }
      if (hasBrowser) {
        try {
          return Promise.resolve(fn.apply(ctx, args));
        } catch (err) {
          return Promise.reject(err);
        }
      }
      return new Promise((resolve, reject) => {
        try {
          const maybePromise = fn.call(ctx, ...args, (result) => {
            const lastErr = globalScope.chrome && globalScope.chrome.runtime && globalScope.chrome.runtime.lastError;
            if (lastErr) {
              reject(new Error(lastErr.message || String(lastErr)));
            } else {
              resolve(result);
            }
          });
          if (maybePromise && typeof maybePromise.then === 'function') {
            maybePromise.then(resolve, reject);
          }
        } catch (err) {
          reject(err);
        }
      });
    };
  }

  const dwApi = {
    raw,
    isFirefox: hasBrowser && typeof navigator !== 'undefined' && /Firefox/i.test(navigator.userAgent || ''),

    runtime: {
      sendMessage: (msg) => promisify(raw.runtime && raw.runtime.sendMessage, raw.runtime)(msg),
      getURL: (path) => (raw.runtime && raw.runtime.getURL ? raw.runtime.getURL(path) : path),
      getManifest: () => (raw.runtime && raw.runtime.getManifest ? raw.runtime.getManifest() : {}),
      onMessage: raw.runtime && raw.runtime.onMessage
    },

    tabs: {
      query: (info) => promisify(raw.tabs && raw.tabs.query, raw.tabs)(info),
      get: (tabId) => promisify(raw.tabs && raw.tabs.get, raw.tabs)(tabId),
      create: (props) => promisify(raw.tabs && raw.tabs.create, raw.tabs)(props),
      reload: (tabId) => promisify(raw.tabs && raw.tabs.reload, raw.tabs)(tabId),
      sendMessage: (tabId, msg) => promisify(raw.tabs && raw.tabs.sendMessage, raw.tabs)(tabId, msg),
      onRemoved: raw.tabs && raw.tabs.onRemoved,
      onUpdated: raw.tabs && raw.tabs.onUpdated
    },

    storage: {
      localGet: (keys) => promisify(raw.storage && raw.storage.local && raw.storage.local.get, raw.storage && raw.storage.local)(keys),
      localSet: (items) => promisify(raw.storage && raw.storage.local && raw.storage.local.set, raw.storage && raw.storage.local)(items),
      sessionGet: (keys) => {
        const area = (raw.storage && raw.storage.session) || (raw.storage && raw.storage.local);
        return promisify(area && area.get, area)(keys);
      },
      sessionSet: (items) => {
        const area = (raw.storage && raw.storage.session) || (raw.storage && raw.storage.local);
        return promisify(area && area.set, area)(items);
      },
      sessionRemove: (keys) => {
        const area = (raw.storage && raw.storage.session) || (raw.storage && raw.storage.local);
        return promisify(area && area.remove, area)(keys);
      }
    },

    cookies: {
      getAll: (details) => {
        if (!raw.cookies || !raw.cookies.getAll) {
          return Promise.resolve([]);
        }
        return promisify(raw.cookies.getAll, raw.cookies)(details);
      }
    },

    action: {
      setBadgeText: (details) => {
        const act = raw.action || raw.browserAction;
        if (!act || !act.setBadgeText) return Promise.resolve();
        return promisify(act.setBadgeText, act)(details).catch(() => {});
      },
      setBadgeBackgroundColor: (details) => {
        const act = raw.action || raw.browserAction;
        if (!act || !act.setBadgeBackgroundColor) return Promise.resolve();
        return promisify(act.setBadgeBackgroundColor, act)(details).catch(() => {});
      }
    },

    webRequest: raw.webRequest
  };

  globalScope.DataWatchAPI = dwApi;
})(typeof globalThis !== 'undefined' ? globalThis : self);
