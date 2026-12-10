// DataWatch Background Inspector
// Observes network requests, third-party trackers, HTTP headers, cookies,
// chronological entry timeline, and aggregates page-world silent data collection per tab.

if (typeof importScripts === 'function' && typeof DataWatchAPI === 'undefined') {
  importScripts('../shared/browser-api.js', '../shared/catalog.js');
}

(function initDataWatchBackground() {
  'use strict';

  const api = DataWatchAPI;
  const catalog = DataWatchCatalog;

  const STORAGE_KEY_TABS = 'dw_tab_records_v3';
  const STORAGE_KEY_PAUSED = 'dw_paused_v1';
  const MAX_EVENTS_PER_TAB = 500;
  const MAX_THIRD_PARTIES_PER_TAB = 120;
  const MAX_AUTO_HEADERS_PER_TAB = 40;
  const MAX_TIMELINE_PER_TAB = 300;

  const INTERESTING_HEADERS = new Set([
    'user-agent',
    'accept-language',
    'referer',
    'cookie',
    'dnt',
    'sec-ch-ua',
    'sec-ch-ua-platform',
    'sec-ch-ua-mobile',
    'sec-ch-ua-full-version-list',
    'sec-ch-ua-arch',
    'sec-ch-ua-model',
    'x-client-data'
  ]);

  let tabRecords = {};
  let isPaused = false;
  let loadPromise = null;
  let persistTimer = null;

  function ensureLoaded() {
    if (!loadPromise) {
      loadPromise = (async () => {
        try {
          const [sess, loc] = await Promise.all([
            api.storage.sessionGet([STORAGE_KEY_TABS]),
            api.storage.localGet([STORAGE_KEY_PAUSED])
          ]);
          if (sess && sess[STORAGE_KEY_TABS] && typeof sess[STORAGE_KEY_TABS] === 'object') {
            tabRecords = sess[STORAGE_KEY_TABS];
          }
          if (loc && typeof loc[STORAGE_KEY_PAUSED] === 'boolean') {
            isPaused = loc[STORAGE_KEY_PAUSED];
          }
        } catch (_) {}
      })();
    }
    return loadPromise;
  }

  function schedulePersist() {
    if (persistTimer !== null) return;
    persistTimer = setTimeout(async () => {
      persistTimer = null;
      try {
        await api.storage.sessionSet({ [STORAGE_KEY_TABS]: tabRecords });
      } catch (_) {}
    }, 80);
  }

  function stripHash(urlStr) {
    return typeof urlStr === 'string' ? urlStr.split('#')[0] : '';
  }

  function createEmptyTabRecord(tabId, url, title, enteredAt, capturedFromEntry) {
    const startTs = enteredAt || Date.now();
    return {
      tabId,
      url: url || '',
      hostname: catalog.extractHostname(url || ''),
      title: title || '',
      enteredAt: startTs,
      navigatedAt: startTs,
      startedAt: startTs,
      updatedAt: startTs,
      capturedFromEntry: Boolean(capturedFromEntry),
      events: {},
      thirdParties: {},
      autoHeaders: {},
      cookiesSet: {},
      timeline: url
        ? [
            {
              kind: 'entry',
              timestamp: startTs,
              offsetMs: 0,
              category: 'entry',
              area: 'Website Entry',
              api: 'Entered Website',
              value: url,
              detail: 'Monitoring active from page entry (document_start).',
              source: null
            }
          ]
        : []
    };
  }

  function getOrCreateTabRecord(tabId, url, title) {
    const key = String(tabId);
    if (!tabRecords[key]) {
      tabRecords[key] = createEmptyTabRecord(tabId, url, title, Date.now(), false);
    } else {
      if (url && !tabRecords[key].url) {
        tabRecords[key].url = url;
        tabRecords[key].hostname = catalog.extractHostname(url);
      }
      if (title) {
        tabRecords[key].title = title;
      }
      tabRecords[key].updatedAt = Date.now();
    }
    return tabRecords[key];
  }

  function resetTabRecord(tabId, url, title, enteredAt, capturedFromEntry) {
    const key = String(tabId);
    tabRecords[key] = createEmptyTabRecord(tabId, url, title, enteredAt, capturedFromEntry);
    schedulePersist();
    updateBadge(tabId);
    return tabRecords[key];
  }

  function appendTimeline(rec, item) {
    if (!Array.isArray(rec.timeline)) rec.timeline = [];
    if (rec.timeline.length >= MAX_TIMELINE_PER_TAB) return;
    rec.timeline.push(item);
  }

  const BADGE_COLORS = {
    Low: '#10b981',
    Moderate: '#f59e0b',
    High: '#f97316',
    Critical: '#ef4444'
  };

  async function updateBadge(tabId) {
    if (tabId < 0) return;
    if (isPaused) {
      await api.action.setBadgeText({ tabId, text: 'OFF' });
      await api.action.setBadgeBackgroundColor({ tabId, color: '#64748b' });
      return;
    }
    const rec = tabRecords[String(tabId)];
    if (!rec) {
      await api.action.setBadgeText({ tabId, text: '' });
      return;
    }
    const silentEventCount = Object.values(rec.events).filter(
      (ev) => !catalog.getCategoryMeta(ev.category).permissionRequired
    ).length;
    const summary = catalog.computeExposureSummary(rec);
    const tpCount = summary.externalThirdPartyCount || 0;
    const total = silentEventCount + tpCount;

    await api.action.setBadgeText({ tabId, text: total > 0 ? String(Math.min(999, total)) : '' });
    await api.action.setBadgeBackgroundColor({
      tabId,
      color: BADGE_COLORS[summary.level] || '#10b981'
    });
  }

  function isTrackableUrl(url) {
    return typeof url === 'string' && (url.startsWith('http://') || url.startsWith('https://'));
  }

  function summarizeCookieHeader(headerVal) {
    const names = String(headerVal || '')
      .split(';')
      .map((p) => p.trim().split('=')[0])
      .filter(Boolean);
    return names.length
      ? `${names.length} cookie(s) sent: ${names.slice(0, 10).join(', ')}${names.length > 10 ? '…' : ''}`
      : '(empty)';
  }

  function addSafeWebRequestListener(eventObj, callback, filter, extraSpecsWithExtraHeaders, extraSpecsFallback) {
    if (!eventObj || !eventObj.addListener) return;
    try {
      eventObj.addListener(callback, filter, extraSpecsWithExtraHeaders);
    } catch (_) {
      try {
        eventObj.addListener(callback, filter, extraSpecsFallback);
      } catch (__) {}
    }
  }

  function recordNetworkHost(rec, pageUrl, targetUrl, resourceType, sentCookie, sentReferer, frameId, now, incrementRequest) {
    const targetHost = catalog.extractHostname(targetUrl);
    if (!targetHost) return;
    const adTracking = catalog.isKnownAdTracker(targetUrl);
    const hostTier = catalog.getHostTier(pageUrl, targetUrl, { adTracking });
    if (hostTier === 'first_party') return;

    const isNew = !rec.thirdParties[targetHost];
    if (isNew && Object.keys(rec.thirdParties).length >= MAX_THIRD_PARTIES_PER_TAB) {
      return;
    }

    const ts = now || Date.now();
    const offsetMs = Math.max(0, ts - (rec.enteredAt || ts));
    const entry = rec.thirdParties[targetHost] || {
      domain: targetHost,
      baseDomain: catalog.getBaseDomain(targetHost),
      tier: hostTier,
      adTracking,
      requestCount: 0,
      resourceTypes: [],
      sentCookies: false,
      sentReferer: false,
      sampleUrls: [],
      firstSeen: ts,
      firstOffsetMs: offsetMs,
      lastSeen: ts
    };

    if (adTracking) {
      entry.adTracking = true;
      entry.tier = 'external_third_party';
    } else {
      entry.tier = hostTier;
    }

    if (incrementRequest || isNew) {
      entry.requestCount += 1;
    }
    entry.lastSeen = ts;
    if (sentCookie) entry.sentCookies = true;
    if (sentReferer) entry.sentReferer = true;
    if (resourceType && !entry.resourceTypes.includes(resourceType)) {
      entry.resourceTypes.push(resourceType);
    }
    const trimmedUrl = String(targetUrl || '').slice(0, 240);
    if (trimmedUrl && entry.sampleUrls.length < 4 && !entry.sampleUrls.includes(trimmedUrl)) {
      entry.sampleUrls.push(trimmedUrl);
    }
    rec.thirdParties[targetHost] = entry;

    if (isNew) {
      const isExternal = entry.tier === 'external_third_party';
      const areaLabel = isExternal
        ? (adTracking ? 'Ad / Tracker Domain Contact' : 'External 3rd-Party Contact')
        : entry.tier === 'trusted_functional'
          ? 'Trusted Functional 3rd-Party'
          : 'Related Infrastructure / CDN';
      const apiPrefix = isExternal ? 'External' : entry.tier === 'trusted_functional' ? 'Trusted' : 'Related CDN';
      appendTimeline(rec, {
        kind: 'network',
        timestamp: ts,
        offsetMs,
        category: 'network_beacon',
        area: areaLabel,
        api: `${apiPrefix} ${resourceType || 'request'} to ${targetHost}`,
        value: trimmedUrl.slice(0, 220),
        detail: `${sentCookie ? 'Cookies attached · ' : ''}${sentReferer ? 'Referer attached' : 'No referer'}`,
        source: {
          scriptUrl: trimmedUrl.slice(0, 180),
          scriptHost: targetHost,
          hostTier: entry.tier,
          frameType: frameId === 0 ? 'Main Page' : 'Iframe',
          isThirdParty: isExternal
        }
      });
    }
  }

  // Detect main-frame navigation early & observe subresources (including cached ones before short-circuit)
  if (api.webRequest && api.webRequest.onBeforeRequest) {
    api.webRequest.onBeforeRequest.addListener(
      async (details) => {
        await ensureLoaded();
        if (isPaused || details.tabId < 0 || !isTrackableUrl(details.url)) return;
        if (details.type === 'main_frame') {
          resetTabRecord(details.tabId, details.url, '', Date.now(), true);
          return;
        }
        const rec = tabRecords[String(details.tabId)];
        if (rec) {
          const pageUrl = rec.url || details.initiator || details.documentUrl || details.url;
          recordNetworkHost(rec, pageUrl, details.url, details.type, false, false, details.frameId, Date.now(), true);
          schedulePersist();
          updateBadge(details.tabId);
        }
      },
      { urls: ['<all_urls>'] }
    );
  }

  // Inspect outgoing request headers & third-party network destinations
  if (api.webRequest && api.webRequest.onBeforeSendHeaders) {
    addSafeWebRequestListener(
      api.webRequest.onBeforeSendHeaders,
      async (details) => {
        await ensureLoaded();
        if (isPaused || details.tabId < 0 || !isTrackableUrl(details.url)) return;

        let rec = tabRecords[String(details.tabId)];
        if (!rec) {
          let tabUrl = details.initiator || details.documentUrl || '';
          if (!tabUrl && details.type === 'main_frame') tabUrl = details.url;
          rec = getOrCreateTabRecord(details.tabId, tabUrl, '');
        }
        const pageUrl = rec.url || details.initiator || details.documentUrl || details.url;
        const targetHost = catalog.extractHostname(details.url);
        const headers = Array.isArray(details.requestHeaders) ? details.requestHeaders : [];
        const now = Date.now();
        const offsetMs = Math.max(0, now - (rec.enteredAt || now));

        // Capture automatic browser headers on main_frame or first-party requests
        if (details.type === 'main_frame' || Object.keys(rec.autoHeaders).length < MAX_AUTO_HEADERS_PER_TAB) {
          for (const h of headers) {
            const lname = String(h.name || '').toLowerCase();
            if (!INTERESTING_HEADERS.has(lname)) continue;
            const value = lname === 'cookie' ? summarizeCookieHeader(h.value) : String(h.value || '').slice(0, 220);
            if (!rec.autoHeaders[lname]) {
              rec.autoHeaders[lname] = {
                name: h.name,
                value,
                sentToHosts: [targetHost],
                count: 1,
                firstSeen: now,
                offsetMs
              };
            } else {
              rec.autoHeaders[lname].count += 1;
              if (value) rec.autoHeaders[lname].value = value;
              if (rec.autoHeaders[lname].sentToHosts.length < 8 && !rec.autoHeaders[lname].sentToHosts.includes(targetHost)) {
                rec.autoHeaders[lname].sentToHosts.push(targetHost);
              }
            }
          }
        }

        const sentCookie = headers.some((h) => String(h.name || '').toLowerCase() === 'cookie');
        const sentReferer = headers.some((h) => String(h.name || '').toLowerCase() === 'referer');
        recordNetworkHost(rec, pageUrl, details.url, details.type, sentCookie, sentReferer, details.frameId, now, false);

        schedulePersist();
        updateBadge(details.tabId);
      },
      { urls: ['<all_urls>'] },
      ['requestHeaders', 'extraHeaders'],
      ['requestHeaders']
    );
  }

  // Inspect Set-Cookie response headers (including third-party cookies)
  if (api.webRequest && api.webRequest.onHeadersReceived) {
    addSafeWebRequestListener(
      api.webRequest.onHeadersReceived,
      async (details) => {
        await ensureLoaded();
        if (isPaused || details.tabId < 0 || !isTrackableUrl(details.url)) return;
        const rec = tabRecords[String(details.tabId)];
        if (!rec) return;

        const respHeaders = Array.isArray(details.responseHeaders) ? details.responseHeaders : [];
        const targetHost = catalog.extractHostname(details.url);
        const thirdParty = catalog.isThirdPartyUrl(rec.url || details.url, details.url);

        for (const h of respHeaders) {
          if (String(h.name || '').toLowerCase() !== 'set-cookie') continue;
          const cookieName = String(h.value || '').split('=')[0].trim();
          if (!cookieName) continue;
          const key = `${targetHost}::${cookieName}`;
          rec.cookiesSet[key] = {
            name: cookieName,
            host: targetHost,
            thirdParty,
            httpOnly: /;\s*httponly/i.test(h.value || ''),
            secure: /;\s*secure/i.test(h.value || ''),
            timestamp: Date.now()
          };
        }
        schedulePersist();
      },
      { urls: ['<all_urls>'] },
      ['responseHeaders', 'extraHeaders'],
      ['responseHeaders']
    );
  }

  // Keep tab URL / title up to date without wiping SPA pushState navigations, and clean up closed tabs
  if (api.tabs.onUpdated) {
    api.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
      await ensureLoaded();
      const rec = tabRecords[String(tabId)];
      if (!rec) return;
      if (changeInfo.url && isTrackableUrl(changeInfo.url)) {
        rec.url = changeInfo.url;
        rec.hostname = catalog.extractHostname(changeInfo.url);
      }
      if (changeInfo.title || (tab && tab.title)) {
        rec.title = changeInfo.title || tab.title;
      }
      schedulePersist();
    });
  }

  if (api.tabs.onRemoved) {
    api.tabs.onRemoved.addListener(async (tabId) => {
      await ensureLoaded();
      if (tabRecords[String(tabId)]) {
        delete tabRecords[String(tabId)];
        schedulePersist();
      }
    });
  }

  async function buildTabReport(tabId) {
    await ensureLoaded();
    let tabInfo = null;
    try {
      tabInfo = await api.tabs.get(tabId);
    } catch (_) {}

    const url = (tabInfo && tabInfo.url) || (tabRecords[String(tabId)] && tabRecords[String(tabId)].url) || '';
    const title = (tabInfo && tabInfo.title) || (tabRecords[String(tabId)] && tabRecords[String(tabId)].title) || '';
    const rec = tabRecords[String(tabId)] || createEmptyTabRecord(tabId, url, title, Date.now(), false);
    if (url && !rec.url) {
      rec.url = url;
      rec.hostname = catalog.extractHostname(url);
    }
    if (title) rec.title = title;

    let cookies = [];
    if (isTrackableUrl(url)) {
      try {
        cookies = await api.cookies.getAll({ url });
      } catch (_) {}
    }

    let storageSnapshot = null;
    if (isTrackableUrl(url)) {
      try {
        storageSnapshot = await api.tabs.sendMessage(tabId, { type: 'DW_GET_STORAGE_SNAPSHOT' });
        if (storageSnapshot && Array.isArray(storageSnapshot.resources)) {
          const now = Date.now();
          for (const res of storageSnapshot.resources) {
            if (res && res.url) {
              recordNetworkHost(rec, url, res.url, res.initiatorType || 'resource', false, false, 0, now, false);
            }
          }
          schedulePersist();
          updateBadge(tabId);
        }
      } catch (_) {}
    }

    const exposure = catalog.computeExposureSummary(rec);
    const websiteDetails = catalog.buildWebsiteDetails(rec);

    return {
      paused: isPaused,
      record: rec,
      exposure,
      websiteDetails,
      liveCookies: cookies.map((c) => ({
        name: c.name,
        domain: c.domain,
        path: c.path,
        httpOnly: Boolean(c.httpOnly),
        secure: Boolean(c.secure),
        sameSite: c.sameSite || 'unspecified',
        session: Boolean(c.session),
        valuePreview: String(c.value || '').length > 140 ? String(c.value).slice(0, 140) + '…' : String(c.value || '')
      })),
      storageSnapshot
    };
  }

  function annotateSource(src, pageUrl) {
    if (!src) return null;
    const pageHost = catalog.extractHostname(pageUrl);
    const scriptHost = src.scriptHost || pageHost;
    const targetForTier = (src.scriptUrl && src.scriptUrl.startsWith('http')) ? src.scriptUrl : scriptHost;
    const hostTier = pageHost && scriptHost
      ? catalog.getHostTier(pageHost, targetForTier)
      : 'first_party';
    return {
      scriptUrl: src.scriptUrl || '',
      scriptHost,
      hostTier,
      lineCol: src.lineCol || '',
      frameType: src.frameType || 'Main Page',
      frameUrl: src.frameUrl || '',
      isThirdParty: hostTier === 'external_third_party'
    };
  }

  if (api.runtime.onMessage) {
    api.runtime.onMessage.addListener((message, sender, sendResponse) => {
      if (!message || !message.type) return undefined;

      (async () => {
        await ensureLoaded();

        if (message.type === 'DW_PAGE_ENTRY') {
          if (isPaused) {
            sendResponse({ ok: true, paused: true });
            return;
          }
          const tabId = sender && sender.tab ? sender.tab.id : -1;
          if (tabId < 0) {
            sendResponse({ ok: false });
            return;
          }
          const tabUrl = message.pageUrl || (sender.tab && sender.tab.url) || '';
          const tabTitle = message.title || (sender.tab && sender.tab.title) || '';
          const existing = tabRecords[String(tabId)];
          const sameNavWindow = existing && (Date.now() - (existing.navigatedAt || existing.enteredAt || 0) < 4000);

          if (!existing || (!sameNavWindow && stripHash(existing.url) !== stripHash(tabUrl))) {
            resetTabRecord(tabId, tabUrl, tabTitle, message.enteredAt || Date.now(), true);
          } else {
            existing.url = tabUrl || existing.url;
            existing.hostname = catalog.extractHostname(existing.url);
            existing.enteredAt = message.enteredAt || existing.enteredAt;
            existing.startedAt = existing.enteredAt;
            existing.capturedFromEntry = true;
            if (tabTitle) existing.title = tabTitle;
            if (existing.timeline && existing.timeline[0] && existing.timeline[0].kind === 'entry') {
              existing.timeline[0].timestamp = existing.enteredAt;
              existing.timeline[0].value = existing.url;
            }
            schedulePersist();
          }
          sendResponse({ ok: true });
          return;
        }

        if (message.type === 'DW_PAGE_RESOURCES') {
          if (isPaused) {
            sendResponse({ ok: true, paused: true });
            return;
          }
          const tabId = sender && sender.tab ? sender.tab.id : -1;
          if (tabId < 0) {
            sendResponse({ ok: false });
            return;
          }
          const rec = tabRecords[String(tabId)];
          if (rec && Array.isArray(message.resources)) {
            const pageUrl = rec.url || message.pageUrl || '';
            const now = Date.now();
            for (const res of message.resources) {
              if (res && res.url) {
                recordNetworkHost(rec, pageUrl, res.url, res.initiatorType || 'resource', false, false, 0, now, false);
              }
            }
            schedulePersist();
            updateBadge(tabId);
          }
          sendResponse({ ok: true });
          return;
        }

        if (message.type === 'DW_PAGE_EVENTS') {
          if (isPaused) {
            sendResponse({ ok: true, paused: true });
            return;
          }
          const tabId = sender && sender.tab ? sender.tab.id : -1;
          if (tabId < 0) {
            sendResponse({ ok: false });
            return;
          }
          const tabUrl = (sender.tab && sender.tab.url) || message.pageUrl || '';
          const tabTitle = message.title || (sender.tab && sender.tab.title) || '';
          const rec = getOrCreateTabRecord(tabId, message.isTopFrame ? message.pageUrl : tabUrl, tabTitle);
          rec.capturedFromEntry = true;
          if (message.isTopFrame && message.enteredAt && (!rec.enteredAt || Math.abs(rec.enteredAt - message.enteredAt) < 10000)) {
            rec.enteredAt = message.enteredAt;
            rec.startedAt = message.enteredAt;
          }
          const frameHost = catalog.extractHostname(message.pageUrl || tabUrl);

          for (const ev of message.events || []) {
            if (!ev || !ev.key) continue;
            const src = annotateSource(ev.source, rec.url || tabUrl);
            const meta = catalog.getCategoryMeta(ev.category);
            const existing = rec.events[ev.key];
            if (!existing && Object.keys(rec.events).length >= MAX_EVENTS_PER_TAB) {
              continue;
            }
            if (existing) {
              existing.count += ev.count || 1;
              existing.lastSeen = ev.lastSeen || Date.now();
              existing.lastOffsetMs = typeof ev.lastOffsetMs === 'number'
                ? ev.lastOffsetMs
                : Math.max(0, existing.lastSeen - (rec.enteredAt || existing.lastSeen));
              if (ev.value && ev.value !== 'undefined') {
                existing.value = ev.value;
              }
              if (ev.detail) {
                existing.detail = ev.detail;
              }
              if (ev.targetHost) existing.targetHost = ev.targetHost;
              if (ev.hasFormData) existing.hasFormData = true;
              if (frameHost && existing.frames && !existing.frames.includes(frameHost) && existing.frames.length < 6) {
                existing.frames.push(frameHost);
              }
              if (src && Array.isArray(existing.sources) && existing.sources.length < 5) {
                const dup = existing.sources.some((s) => s.scriptUrl === src.scriptUrl && s.lineCol === src.lineCol);
                if (!dup) existing.sources.push(src);
              }
            } else {
              const firstSeen = ev.firstSeen || Date.now();
              const firstOffsetMs = typeof ev.firstOffsetMs === 'number'
                ? ev.firstOffsetMs
                : Math.max(0, firstSeen - (rec.enteredAt || firstSeen));
              rec.events[ev.key] = {
                key: ev.key,
                category: ev.category,
                area: meta.dataArea,
                api: ev.api,
                value: ev.value || '',
                detail: ev.detail || '',
                targetHost: ev.targetHost || '',
                hasFormData: Boolean(ev.hasFormData),
                count: ev.count || 1,
                firstSeen,
                lastSeen: ev.lastSeen || firstSeen,
                firstOffsetMs,
                lastOffsetMs: typeof ev.lastOffsetMs === 'number' ? ev.lastOffsetMs : firstOffsetMs,
                frames: frameHost ? [frameHost] : [],
                sources: src ? [src] : []
              };

              appendTimeline(rec, {
                kind: meta.permissionRequired ? 'permissioned' : 'silent',
                timestamp: firstSeen,
                offsetMs: firstOffsetMs,
                category: ev.category,
                area: meta.dataArea,
                api: ev.api,
                value: ev.value || '',
                detail: ev.detail || '',
                source: src
              });
            }
          }

          schedulePersist();
          updateBadge(tabId);
          sendResponse({ ok: true });
          return;
        }

        if (message.type === 'DW_GET_TAB_REPORT') {
          const report = await buildTabReport(message.tabId);
          sendResponse(report);
          return;
        }

        if (message.type === 'DW_GET_ALL_TABS_REPORT') {
          const tabs = await api.tabs.query({});
          const items = [];
          for (const t of tabs) {
            const rec = tabRecords[String(t.id)] || createEmptyTabRecord(t.id, t.url, t.title, Date.now(), false);
            if (t.url && !rec.url) {
              rec.url = t.url;
              rec.hostname = catalog.extractHostname(t.url);
            }
            if (t.title) rec.title = t.title;
            const tabExposure = catalog.computeExposureSummary(rec);
            items.push({
              tabId: t.id,
              active: Boolean(t.active),
              url: rec.url,
              hostname: rec.hostname,
              title: rec.title,
              enteredAt: rec.enteredAt,
              capturedFromEntry: rec.capturedFromEntry,
              exposure: tabExposure,
              silentEventCount: Object.values(rec.events).filter(
                (ev) => !catalog.getCategoryMeta(ev.category).permissionRequired
              ).length,
              permissionedEventCount: Object.values(rec.events).filter(
                (ev) => catalog.getCategoryMeta(ev.category).permissionRequired
              ).length,
              thirdPartyCount: tabExposure.externalThirdPartyCount || 0,
              relatedInfraCount: (tabExposure.relatedInfraCount || 0) + (tabExposure.trustedFunctionalCount || 0),
              autoHeaderCount: Object.keys(rec.autoHeaders).length,
              updatedAt: rec.updatedAt
            });
          }
          sendResponse({ paused: isPaused, tabs: items });
          return;
        }

        if (message.type === 'DW_RELOAD_TAB') {
          await api.tabs.reload(message.tabId);
          sendResponse({ ok: true });
          return;
        }

        if (message.type === 'DW_CLEAR_TAB') {
          const tabId = message.tabId;
          let url = '';
          let title = '';
          try {
            const t = await api.tabs.get(tabId);
            url = t.url || '';
            title = t.title || '';
          } catch (_) {}
          resetTabRecord(tabId, url, title, Date.now(), false);
          sendResponse({ ok: true });
          return;
        }

        if (message.type === 'DW_CLEAR_ALL') {
          tabRecords = {};
          await api.storage.sessionRemove([STORAGE_KEY_TABS]);
          const tabs = await api.tabs.query({});
          for (const t of tabs) {
            updateBadge(t.id);
          }
          sendResponse({ ok: true });
          return;
        }

        if (message.type === 'DW_SET_PAUSED') {
          isPaused = Boolean(message.paused);
          await api.storage.localSet({ [STORAGE_KEY_PAUSED]: isPaused });
          const tabs = await api.tabs.query({});
          for (const t of tabs) {
            updateBadge(t.id);
          }
          sendResponse({ ok: true, paused: isPaused });
          return;
        }

        if (message.type === 'DW_GET_STATUS') {
          sendResponse({ paused: isPaused });
        }
      })();

      return true;
    });
  }
})();
