// DataWatch Full-Tab Safety Dashboard

(function initDataWatchDashboard() {
  'use strict';

  const api = DataWatchAPI;
  const catalog = DataWatchCatalog;
  const ui = DataWatchUI;

  const params = new URLSearchParams(window.location.search);
  let selectedTabId = params.has('tabId') ? Number(params.get('tabId')) : null;
  let allTabs = [];
  let currentReport = null;
  let searchQuery = '';
  let highValueOnly = true;
  let dataTakenFilter = 'all';
  let privacyCheckFilter = 'all';

  const el = {
    tabList: document.getElementById('tabList'),
    dashHost: document.getElementById('dashHost'),
    dashUrl: document.getElementById('dashUrl'),
    dashBadge: document.getElementById('dashBadge'),
    dashScore: document.getElementById('dashScore'),
    dashWebsiteDetails: document.getElementById('dashWebsiteDetails'),
    dashSearch: document.getElementById('dashSearch'),
    chkDashHighValue: document.getElementById('chkDashHighValue'),
    dashContent: document.getElementById('dashContent'),
    btnRefreshAll: document.getElementById('btnRefreshAll'),
    btnClearAll: document.getElementById('btnClearAll'),
    btnPauseDash: document.getElementById('btnPauseDash'),
    btnExportTxt: document.getElementById('btnExportTxt'),
    btnExportDash: document.getElementById('btnExportDash')
  };

  function renderSidebar() {
    if (!allTabs.length) {
      el.tabList.innerHTML = '<div class="empty-state">No open tabs found.</div>';
      return;
    }

    el.tabList.innerHTML = allTabs
      .map((t) => {
        const activeClass = t.tabId === selectedTabId ? 'active' : '';
        const host = t.hostname || t.title || `Tab #${t.tabId}`;
        return `
          <button class="tab-item ${activeClass}" data-tab-id="${t.tabId}">
            <div class="tab-item-top">
              <span class="tab-item-host">${ui.escapeHtml(host)}</span>
              <span class="exposure-badge ${ui.levelClass(t.exposure.level)}">${ui.escapeHtml(t.exposure.level)}</span>
            </div>
            <div class="tab-item-sub">
              ${t.silentEventCount} API read(s) · ${t.thirdPartyCount} external 3rd-party${t.relatedInfraCount ? ` · ${t.relatedInfraCount} CDN` : ''}
            </div>
          </button>
        `;
      })
      .join('');

    el.tabList.querySelectorAll('.tab-item').forEach((btn) => {
      btn.addEventListener('click', () => {
        selectedTabId = Number(btn.getAttribute('data-tab-id'));
        renderSidebar();
        loadSelectedTabReport();
      });
    });
  }

  function renderThirdPartyTable(thirdParties, pageUrl) {
    const filtered = thirdParties.filter((tp) =>
      ui.filterTextMatches(searchQuery, tp.domain, tp.tier, tp.resourceTypes.join(' '), tp.sampleUrls.join(' '))
    );
    if (!filtered.length) {
      return '<div class="empty-state">No external or CDN hosts recorded for this tab.</div>';
    }
    const rows = filtered
      .map((tp) => {
        const tier = tp.adTracking ? 'external_third_party' : (tp.tier || catalog.getHostTier(pageUrl, tp.domain));
        const tierBadge = tier === 'external_third_party'
          ? `<span class="party-tag party-3p">${tp.adTracking ? 'Ad / Tracker' : 'External 3rd-Party'}</span>`
          : tier === 'trusted_functional'
            ? '<span class="party-tag party-cdn">Trusted Functional</span>'
            : '<span class="party-tag party-cdn">Related CDN / Infra</span>';
        return `
        <tr>
          <td class="mono">${ui.escapeHtml(tp.domain)}</td>
          <td>${tierBadge}</td>
          <td class="mono">${ui.escapeHtml(ui.formatTime(tp.firstSeen))} (${ui.escapeHtml(ui.formatOffset(tp.firstOffsetMs))})</td>
          <td>${tp.requestCount}</td>
          <td>${ui.escapeHtml(tp.resourceTypes.join(', '))}</td>
          <td>${tp.sentCookies ? 'Yes' : 'No'}</td>
          <td>${tp.sentReferer ? 'Yes' : 'No'}</td>
          <td class="mono">${ui.escapeHtml(tp.sampleUrls[0] || '')}</td>
        </tr>
      `;
      })
      .join('');
    return `
      <table class="data-table">
        <thead>
          <tr>
            <th>Domain</th>
            <th>Classification</th>
            <th>First Contacted</th>
            <th>Requests</th>
            <th>Types</th>
            <th>Cookies Sent</th>
            <th>Referer Sent</th>
            <th>Sample URL</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    `;
  }

  function renderHeadersTable(autoHeaders) {
    const filtered = autoHeaders.filter((h) =>
      ui.filterTextMatches(searchQuery, h.name, h.value, (h.sentToHosts || []).join(' '))
    );
    if (!filtered.length) {
      return '<div class="empty-state">No automatic HTTP headers captured yet for this tab.</div>';
    }
    const rows = filtered
      .map((h) => `
        <tr>
          <td><strong>${ui.escapeHtml(h.name)}</strong></td>
          <td class="mono">${ui.escapeHtml(h.value)}</td>
          <td class="mono">${ui.escapeHtml(ui.formatTime(h.firstSeen))} (${ui.escapeHtml(ui.formatOffset(h.offsetMs))})</td>
          <td>${h.count}</td>
          <td>${ui.escapeHtml((h.sentToHosts || []).join(', '))}</td>
        </tr>
      `)
      .join('');
    return `
      <table class="data-table">
        <thead>
          <tr>
            <th>Header Name</th>
            <th>Actual Value Sent</th>
            <th>First Sent</th>
            <th>Count</th>
            <th>Recipients</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    `;
  }

  function renderCookiesTable(cookies) {
    const filtered = cookies.filter((c) =>
      ui.filterTextMatches(searchQuery, c.name, c.domain, c.valuePreview)
    );
    if (!filtered.length) {
      return '<div class="empty-state">No stored cookies for this URL.</div>';
    }
    const rows = filtered
      .map((c) => `
        <tr>
          <td><strong>${ui.escapeHtml(c.name)}</strong></td>
          <td>${ui.escapeHtml(c.domain)}</td>
          <td>${c.httpOnly ? 'HttpOnly ' : ''}${c.secure ? 'Secure ' : ''}${ui.escapeHtml(c.sameSite)}</td>
          <td class="mono">${ui.escapeHtml(c.valuePreview)}</td>
        </tr>
      `)
      .join('');
    return `
      <table class="data-table">
        <thead>
          <tr>
            <th>Cookie Name</th>
            <th>Domain</th>
            <th>Flags</th>
            <th>Value Preview</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    `;
  }

  function renderSelectedReport() {
    if (!currentReport) return;
    const rec = currentReport.record || {};
    const exposure = currentReport.exposure || { level: 'Low', score: 0, reasons: [] };
    const { silentDataEvents, jsNetworkEvents, permissionedEvents } = ui.splitReportEvents(rec, catalog);

    el.dashHost.textContent = rec.hostname || rec.title || 'Special / Browser Page';
    el.dashUrl.textContent = rec.url || '';
    el.dashBadge.textContent = exposure.level;
    el.dashBadge.className = `exposure-badge ${ui.levelClass(exposure.level)}`;
    el.dashScore.textContent = `${exposure.score}/100`;
    el.btnPauseDash.textContent = currentReport.paused ? 'Resume' : 'Pause';

    el.dashWebsiteDetails.innerHTML = currentReport.paused
      ? '<div class="website-details-card">Monitoring is currently PAUSED.</div>'
      : ui.renderWebsiteSummaryCardHtml(currentReport);

    const reloadBtn = document.getElementById('btnReloadCapture');
    if (reloadBtn) {
      reloadBtn.addEventListener('click', async () => {
        if (selectedTabId === null) return;
        await api.runtime.sendMessage({ type: 'DW_RELOAD_TAB', tabId: selectedTabId });
        setTimeout(refreshAll, 1200);
      });
    }

    const thirdParties = Object.values(rec.thirdParties || {}).sort((a, b) => b.requestCount - a.requestCount);
    const autoHeaders = Object.values(rec.autoHeaders || {});
    const cookies = currentReport.liveCookies || [];
    const timeline = rec.timeline || [];
    const pageUrl = rec.url || '';

    el.dashContent.innerHTML = `
      <section>
        <h3 class="section-heading">1. Specific Privacy Check: IP, Photo, Personal Details, Location &amp; More</h3>
        ${ui.renderPrivacyChecklistHtml(currentReport, catalog, searchQuery, {
          filterMode: privacyCheckFilter,
          layout: 'grid'
        })}
      </section>

      <section>
        <h3 class="section-heading">2. My Data Taken by This Website</h3>
        ${ui.renderDataTakenHtml(currentReport, catalog, searchQuery, {
          filterMode: dataTakenFilter,
          layout: 'table'
        })}
      </section>

      <section>
        <h3 class="section-heading">3. Chronological Timeline Starting From Page Entry (${timeline.length} events)</h3>
        ${ui.renderTimelineHtml(timeline, searchQuery)}
      </section>

      <section>
        <h3 class="section-heading">4. Privacy &amp; Tracking Signals (${silentDataEvents.length} total captured)</h3>
        ${ui.renderCategoryGroupsHtml(
          silentDataEvents,
          catalog,
          searchQuery,
          highValueOnly
            ? 'No high-risk tracking or unauthorized fingerprinting detected (uncheck "High-risk only" to view routine 1st-party SPA APIs).'
            : 'No browser API reads observed on this page.',
          pageUrl,
          highValueOnly
        )}
      </section>

      <section>
        <h3 class="section-heading">5. JavaScript Outbound Beacons &amp; Payloads (${jsNetworkEvents.length})</h3>
        ${ui.renderCategoryGroupsHtml(
          jsNetworkEvents,
          catalog,
          searchQuery,
          highValueOnly ? 'No external or high-risk JavaScript beacons detected.' : 'No sendBeacon / fetch / XHR tracking calls recorded.',
          pageUrl,
          highValueOnly
        )}
      </section>

      <section>
        <h3 class="section-heading">6. External 3rd-Party &amp; Related CDN Hosts (${thirdParties.length})</h3>
        ${renderThirdPartyTable(thirdParties, pageUrl)}
      </section>

      <section>
        <h3 class="section-heading">7. HTTP Headers Exposed Automatically by Your Browser (${autoHeaders.length})</h3>
        ${renderHeadersTable(autoHeaders)}
      </section>

      <section>
        <h3 class="section-heading">8. Stored Cookies for This Site (${cookies.length})</h3>
        ${renderCookiesTable(cookies)}
      </section>

      <section>
        <h3 class="section-heading">9. Sensitive Access / Permissioned APIs (${permissionedEvents.length})</h3>
        ${ui.renderCategoryGroupsHtml(permissionedEvents, catalog, searchQuery, 'No sensitive or permissioned APIs called by this tab.', pageUrl)}
      </section>
    `;

    el.dashContent.querySelectorAll('.pc-filter-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        privacyCheckFilter = btn.getAttribute('data-pc-filter') || 'all';
        renderSelectedReport();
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

    el.dashContent.querySelectorAll('.dt-filter-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        dataTakenFilter = btn.getAttribute('data-dt-filter') || 'all';
        renderSelectedReport();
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
  }

  async function loadSelectedTabReport() {
    if (selectedTabId === null || Number.isNaN(selectedTabId)) return;
    currentReport = await api.runtime.sendMessage({
      type: 'DW_GET_TAB_REPORT',
      tabId: selectedTabId
    });
    renderSelectedReport();
  }

  async function refreshAll() {
    const res = await api.runtime.sendMessage({ type: 'DW_GET_ALL_TABS_REPORT' });
    allTabs = (res && res.tabs) || [];
    if (selectedTabId === null || !allTabs.some((t) => t.tabId === selectedTabId)) {
      const candidate = allTabs.find((t) => t.url && (t.url.startsWith('http://') || t.url.startsWith('https://'))) || allTabs[0];
      selectedTabId = candidate ? candidate.tabId : null;
    }
    renderSidebar();
    await loadSelectedTabReport();
  }

  el.dashSearch.addEventListener('input', (e) => {
    searchQuery = e.target.value || '';
    renderSelectedReport();
  });

  if (el.chkDashHighValue) {
    el.chkDashHighValue.addEventListener('change', (e) => {
      highValueOnly = Boolean(e.target.checked);
      renderSelectedReport();
    });
  }

  el.btnRefreshAll.addEventListener('click', refreshAll);

  el.btnClearAll.addEventListener('click', async () => {
    await api.runtime.sendMessage({ type: 'DW_CLEAR_ALL' });
    await refreshAll();
  });

  el.btnPauseDash.addEventListener('click', async () => {
    const nextPaused = !(currentReport && currentReport.paused);
    await api.runtime.sendMessage({ type: 'DW_SET_PAUSED', paused: nextPaused });
    await refreshAll();
  });

  el.btnExportDash.addEventListener('click', () => {
    if (!currentReport) return;
    const host = (currentReport.record && currentReport.record.hostname) || 'site';
    const json = ui.buildJsonReport(currentReport, catalog);
    ui.triggerDownload(`datawatch-${host}-${Date.now()}.json`, json, 'application/json');
  });

  el.btnExportTxt.addEventListener('click', () => {
    if (!currentReport) return;
    const host = (currentReport.record && currentReport.record.hostname) || 'site';
    const txt = ui.buildTextReport(currentReport, catalog);
    ui.triggerDownload(`datawatch-${host}-${Date.now()}.txt`, txt, 'text/plain');
  });

  refreshAll();
})();
