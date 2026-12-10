// DataWatch Popup Controller

(function initDataWatchPopup() {
  'use strict';

  const api = DataWatchAPI;
  const catalog = DataWatchCatalog;
  const ui = DataWatchUI;

  let activeTabId = null;
  let currentReport = null;
  let activeView = 'privacycheck';
  let privacyCheckFilter = 'all';
  let dataTakenFilter = 'all';
  let searchQuery = '';
  let highValueOnly = true;

  const el = {
    siteHost: document.getElementById('siteHost'),
    siteUrl: document.getElementById('siteUrl'),
    exposureBadge: document.getElementById('exposureBadge'),
    exposureScore: document.getElementById('exposureScore'),
    websiteDetailsContainer: document.getElementById('websiteDetailsContainer'),
    statSilent: document.getElementById('statSilent'),
    statThirdParty: document.getElementById('statThirdParty'),
    statCookies: document.getElementById('statCookies'),
    statPermissioned: document.getElementById('statPermissioned'),
    searchInput: document.getElementById('searchInput'),
    chkHighValueOnly: document.getElementById('chkHighValueOnly'),
    tabContent: document.getElementById('tabContent'),
    btnPause: document.getElementById('btnPause'),
    btnClear: document.getElementById('btnClear'),
    btnExport: document.getElementById('btnExport'),
    btnDashboard: document.getElementById('btnDashboard'),
    btnRefresh: document.getElementById('btnRefresh')
  };

  function renderNetworkTab(report) {
    const rec = report.record || {};
    const pageUrl = rec.url || '';
    const { jsNetworkEvents } = ui.splitReportEvents(rec, catalog);
    const allHosts = Object.values(rec.thirdParties || {}).sort((a, b) => b.requestCount - a.requestCount);
    const getTier = (h) => (h.adTracking ? 'external_third_party' : (h.tier || catalog.getHostTier(pageUrl, h.domain)));
    const externalHosts = allHosts.filter((h) => getTier(h) === 'external_third_party');
    const trustedHosts = allHosts.filter((h) => getTier(h) === 'trusted_functional');
    const relatedCdnHosts = allHosts.filter((h) => getTier(h) === 'related_infra');
    const autoHeaders = Object.values(rec.autoHeaders || {});

    const sections = [];

    sections.push(
      ui.renderCategoryGroupsHtml(
        jsNetworkEvents,
        catalog,
        searchQuery,
        highValueOnly ? 'No external or high-risk JavaScript network beacons detected.' : 'No JavaScript sendBeacon / fetch / XHR tracking calls matching filter.',
        pageUrl,
        highValueOnly
      )
    );

    function renderHostCards(list, emptyMsg) {
      const filtered = list.filter((tp) =>
        ui.filterTextMatches(searchQuery, tp.domain, tp.resourceTypes.join(' '), tp.sampleUrls.join(' '))
      );
      if (!filtered.length) return { count: 0, html: `<div class="empty-state">${ui.escapeHtml(emptyMsg)}</div>` };
      const html = filtered
        .map((tp) => `
          <div class="event-card">
            <div class="event-top">
              <span class="event-api">${ui.escapeHtml(tp.domain)}</span>
              <span class="event-time">${ui.escapeHtml(ui.formatTime(tp.firstSeen))} (${ui.escapeHtml(ui.formatOffset(tp.firstOffsetMs))}) · ${tp.requestCount} req</span>
            </div>
            <div class="event-detail">
              Types: ${ui.escapeHtml(tp.resourceTypes.join(', ') || 'other')}
              ${tp.sentCookies ? ' · <strong style="color:#fbbf24">Cookies sent</strong>' : ''}
              ${tp.sentReferer ? ' · Referer sent' : ''}
            </div>
            ${tp.sampleUrls.length ? `<pre class="event-value">${ui.escapeHtml(tp.sampleUrls[0])}</pre>` : ''}
          </div>
        `)
        .join('');
      return { count: filtered.length, html };
    }

    const extView = renderHostCards(externalHosts, 'No external 3rd-party domains recorded for this tab.');
    sections.push(`
      <section class="category-group">
        <div class="category-header">
          <div>
            <span class="sev-dot sev-high"></span>
            <span class="category-title">External 3rd-Party Domains</span>
            <span class="pill-tag">3rd-Party Tracking / Storage</span>
          </div>
          <span class="category-count">${extView.count}</span>
        </div>
        <p class="category-desc">Unrelated external ad, analytics, or third-party hosts contacted by this site.</p>
        <div class="event-list">${extView.html}</div>
      </section>
    `);

    const trustedView = renderHostCards(trustedHosts, 'No trusted functional 3rd-party domains recorded.');
    sections.push(`
      <section class="category-group">
        <div class="category-header">
          <div>
            <span class="sev-dot sev-low"></span>
            <span class="category-title">Trusted Functional 3rd-Party Services</span>
            <span class="pill-tag">Auth / Captcha / Embeds</span>
          </div>
          <span class="category-count">${trustedView.count}</span>
        </div>
        <p class="category-desc">Trusted functional domains (e.g., auth, reCAPTCHA, embedded video, payments) with no ad-tracking detected.</p>
        <div class="event-list">${trustedView.html}</div>
      </section>
    `);

    const cdnView = renderHostCards(relatedCdnHosts, 'No companion CDN/asset domains recorded.');
    sections.push(`
      <section class="category-group">
        <div class="category-header">
          <div>
            <span class="sev-dot sev-low"></span>
            <span class="category-title">Related Infrastructure / CDN Hosts</span>
            <span class="pill-tag">Standard Browser API</span>
          </div>
          <span class="category-count">${cdnView.count}</span>
        </div>
        <p class="category-desc">Companion CDN and static asset domains belonging to this site's ecosystem (no risk penalty).</p>
        <div class="event-list">${cdnView.html}</div>
      </section>
    `);

    const filteredHeaders = autoHeaders.filter((h) =>
      ui.filterTextMatches(searchQuery, h.name, h.value, (h.sentToHosts || []).join(' '))
    );
    const hdrHtml = filteredHeaders.length
      ? filteredHeaders
          .map((h) => `
            <div class="event-card">
              <div class="event-top">
                <span class="event-api">${ui.escapeHtml(h.name)}</span>
                <span class="event-time">${ui.escapeHtml(ui.formatTime(h.firstSeen))} (${ui.escapeHtml(ui.formatOffset(h.offsetMs))}) · ×${h.count}</span>
              </div>
              <pre class="event-value">${ui.escapeHtml(h.value)}</pre>
              <div class="event-detail">Sent to: ${ui.escapeHtml((h.sentToHosts || []).join(', '))}</div>
            </div>
          `)
          .join('')
      : '<div class="empty-state">No automatic HTTP headers captured yet (reload page to capture from entry).</div>';

    sections.push(`
      <section class="category-group">
        <div class="category-header">
          <div>
            <span class="sev-dot sev-low"></span>
            <span class="category-title">HTTP Headers Sent Automatically by Browser</span>
            <span class="pill-tag">No JS Required</span>
          </div>
          <span class="category-count">${filteredHeaders.length}</span>
        </div>
        <p class="category-desc">Metadata your browser attaches to HTTP requests without prompting you.</p>
        <div class="event-list">${hdrHtml}</div>
      </section>
    `);

    return sections.join('');
  }

  function renderStorageTab(report) {
    const cookies = report.liveCookies || [];
    const snap = report.storageSnapshot || { localStorage: [], sessionStorage: [] };
    const filteredCookies = cookies.filter((c) =>
      ui.filterTextMatches(searchQuery, c.name, c.domain, c.valuePreview)
    );
    const filteredLocal = (snap.localStorage || []).filter((i) =>
      ui.filterTextMatches(searchQuery, i.key, i.valuePreview)
    );
    const filteredSession = (snap.sessionStorage || []).filter((i) =>
      ui.filterTextMatches(searchQuery, i.key, i.valuePreview)
    );

    const cookieHtml = filteredCookies.length
      ? filteredCookies
          .map((c) => `
            <div class="event-card">
              <div class="event-top">
                <span class="event-api">${ui.escapeHtml(c.name)}</span>
                <span class="event-time">${c.httpOnly ? 'HttpOnly · ' : ''}${c.secure ? 'Secure · ' : ''}${ui.escapeHtml(c.sameSite)}</span>
              </div>
              <div class="event-detail">Domain: ${ui.escapeHtml(c.domain)} (path ${ui.escapeHtml(c.path)})</div>
              <pre class="event-value">${ui.escapeHtml(c.valuePreview || '(empty)')}</pre>
            </div>
          `)
          .join('')
      : '<div class="empty-state">No stored cookies found for this URL.</div>';

    const renderPairs = (items, emptyMsg) =>
      items.length
        ? items
            .map((i) => `
              <div class="event-card">
                <div class="event-top">
                  <span class="event-api">${ui.escapeHtml(i.key)}</span>
                  <span class="event-time">${i.size} chars</span>
                </div>
                <pre class="event-value">${ui.escapeHtml(i.valuePreview)}</pre>
              </div>
            `)
            .join('')
        : `<div class="empty-state">${ui.escapeHtml(emptyMsg)}</div>`;

    return `
      <section class="category-group">
        <div class="category-header">
          <div>
            <span class="sev-dot sev-medium"></span>
            <span class="category-title">Stored Cookies (including HttpOnly)</span>
          </div>
          <span class="category-count">${filteredCookies.length}</span>
        </div>
        <div class="event-list">${cookieHtml}</div>
      </section>
      <section class="category-group">
        <div class="category-header">
          <div>
            <span class="sev-dot sev-low"></span>
            <span class="category-title">localStorage Keys</span>
          </div>
          <span class="category-count">${filteredLocal.length}</span>
        </div>
        <div class="event-list">${renderPairs(filteredLocal, 'No localStorage items on this origin.')}</div>
      </section>
      <section class="category-group">
        <div class="category-header">
          <div>
            <span class="sev-dot sev-low"></span>
            <span class="category-title">sessionStorage Keys</span>
          </div>
          <span class="category-count">${filteredSession.length}</span>
        </div>
        <div class="event-list">${renderPairs(filteredSession, 'No sessionStorage items on this origin.')}</div>
      </section>
    `;
  }

  function renderView() {
    if (!currentReport) return;
    const rec = currentReport.record || {};
    const exposure = currentReport.exposure || { level: 'Low', score: 0, reasons: [] };
    const { silentDataEvents, permissionedEvents } = ui.splitReportEvents(rec, catalog);

    el.siteHost.textContent = rec.hostname || 'Special / Browser Page';
    el.siteUrl.textContent = rec.url || 'No inspectable HTTP(S) URL';
    el.exposureBadge.textContent = exposure.level;
    el.exposureBadge.className = `exposure-badge ${ui.levelClass(exposure.level)}`;
    el.exposureScore.textContent = `${exposure.score}/100`;

    el.websiteDetailsContainer.innerHTML = currentReport.paused
      ? '<div class="website-details-card">Monitoring is currently PAUSED. Click Resume to continue capturing data.</div>'
      : ui.renderWebsiteSummaryCardHtml(currentReport);

    const reloadBtn = document.getElementById('btnReloadCapture');
    if (reloadBtn) {
      reloadBtn.addEventListener('click', async () => {
        if (activeTabId === null) return;
        await api.runtime.sendMessage({ type: 'DW_RELOAD_TAB', tabId: activeTabId });
        setTimeout(loadReport, 1200);
      });
    }

    el.btnPause.textContent = currentReport.paused ? 'Resume' : 'Pause';

    el.statSilent.textContent = String(silentDataEvents.length);
    el.statThirdParty.textContent = String(
      typeof exposure.externalThirdPartyCount === 'number'
        ? exposure.externalThirdPartyCount
        : Object.keys(rec.thirdParties || {}).length
    );
    el.statCookies.textContent = String((currentReport.liveCookies || []).length);
    el.statPermissioned.textContent = String(permissionedEvents.length);

    if (activeView === 'privacycheck') {
      el.tabContent.innerHTML = ui.renderPrivacyChecklistHtml(currentReport, catalog, searchQuery, {
        filterMode: privacyCheckFilter,
        layout: 'cards'
      });
      el.tabContent.querySelectorAll('.pc-filter-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          privacyCheckFilter = btn.getAttribute('data-pc-filter') || 'all';
          renderView();
        });
      });
      const copyCheckBtn = document.getElementById('btnCopyChecklist');
      if (copyCheckBtn) {
        copyCheckBtn.addEventListener('click', async () => {
          const text = ui.buildPrivacyChecklistText(currentReport, catalog);
          try {
            await navigator.clipboard.writeText(text);
            copyCheckBtn.textContent = 'Copied!';
            setTimeout(() => { copyCheckBtn.textContent = 'Copy Check'; }, 1400);
          } catch (_) {
            ui.triggerDownload(`datawatch-check-${rec.hostname || 'site'}-${Date.now()}.txt`, text, 'text/plain');
          }
        });
      }
    } else if (activeView === 'datataken') {
      el.tabContent.innerHTML = ui.renderDataTakenHtml(currentReport, catalog, searchQuery, {
        filterMode: dataTakenFilter,
        layout: 'cards'
      });
      el.tabContent.querySelectorAll('.dt-filter-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          dataTakenFilter = btn.getAttribute('data-dt-filter') || 'all';
          renderView();
        });
      });
      const copyBtn = document.getElementById('btnCopyDataTaken');
      if (copyBtn) {
        copyBtn.addEventListener('click', async () => {
          const text = ui.buildDataTakenTextList(currentReport, catalog);
          try {
            await navigator.clipboard.writeText(text);
            copyBtn.textContent = 'Copied!';
            setTimeout(() => { copyBtn.textContent = 'Copy List'; }, 1400);
          } catch (_) {
            ui.triggerDownload(`datawatch-taken-${rec.hostname || 'site'}-${Date.now()}.txt`, text, 'text/plain');
          }
        });
      }
    } else if (activeView === 'silent') {
      el.tabContent.innerHTML = ui.renderCategoryGroupsHtml(
        silentDataEvents,
        catalog,
        searchQuery,
        highValueOnly
          ? 'No high-risk tracking or unauthorized fingerprinting detected (uncheck "High-risk only" to view routine 1st-party SPA APIs).'
          : 'No browser API reads captured yet on this page. Reload the page to capture from entry (0.00s).',
        rec.url || '',
        highValueOnly
      );
    } else if (activeView === 'timeline') {
      el.tabContent.innerHTML = ui.renderTimelineHtml(rec.timeline, searchQuery);
    } else if (activeView === 'network') {
      el.tabContent.innerHTML = renderNetworkTab(currentReport);
    } else if (activeView === 'storage') {
      el.tabContent.innerHTML = renderStorageTab(currentReport);
    } else if (activeView === 'permissioned') {
      el.tabContent.innerHTML = ui.renderCategoryGroupsHtml(
        permissionedEvents,
        catalog,
        searchQuery,
        'This site has not called any sensitive or permissioned APIs (Location, Camera/Mic, Screen, Clipboard, Credential Fields).',
        rec.url || ''
      );
    }
  }

  async function loadReport() {
    try {
      if (activeTabId === null) {
        const tabs = await api.tabs.query({ active: true, currentWindow: true });
        if (tabs && tabs[0]) {
          activeTabId = tabs[0].id;
        }
      }
      if (activeTabId === null) {
        el.tabContent.innerHTML = '<div class="empty-state">No active browser tab found.</div>';
        return;
      }
      currentReport = await api.runtime.sendMessage({
        type: 'DW_GET_TAB_REPORT',
        tabId: activeTabId
      });
      renderView();
    } catch (err) {
      el.tabContent.innerHTML = `<div class="empty-state">Unable to inspect tab: ${ui.escapeHtml(err && err.message ? err.message : String(err))}</div>`;
    }
  }

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      activeView = btn.getAttribute('data-tab') || 'silent';
      renderView();
    });
  });

  el.searchInput.addEventListener('input', (e) => {
    searchQuery = e.target.value || '';
    renderView();
  });

  if (el.chkHighValueOnly) {
    el.chkHighValueOnly.addEventListener('change', (e) => {
      highValueOnly = Boolean(e.target.checked);
      renderView();
    });
  }

  el.btnRefresh.addEventListener('click', loadReport);

  el.btnClear.addEventListener('click', async () => {
    if (activeTabId === null) return;
    await api.runtime.sendMessage({ type: 'DW_CLEAR_TAB', tabId: activeTabId });
    await loadReport();
  });

  el.btnPause.addEventListener('click', async () => {
    const nextPaused = !(currentReport && currentReport.paused);
    await api.runtime.sendMessage({ type: 'DW_SET_PAUSED', paused: nextPaused });
    await loadReport();
  });

  el.btnExport.addEventListener('click', () => {
    if (!currentReport) return;
    const host = (currentReport.record && currentReport.record.hostname) || 'site';
    const json = ui.buildJsonReport(currentReport, catalog);
    ui.triggerDownload(`datawatch-${host}-${Date.now()}.json`, json, 'application/json');
  });

  el.btnDashboard.addEventListener('click', () => {
    const dashUrl = api.runtime.getURL(`dashboard/dashboard.html${activeTabId !== null ? '?tabId=' + activeTabId : ''}`);
    api.tabs.create({ url: dashUrl });
  });

  loadReport();
})();
