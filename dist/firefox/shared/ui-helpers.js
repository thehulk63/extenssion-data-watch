// Shared UI rendering, formatting, timeline, website details, and export helpers.

(function initDataWatchUIHelpers(globalScope) {
  'use strict';

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatTime(ts) {
    if (!ts) return '';
    try {
      const d = new Date(ts);
      const hh = String(d.getHours()).padStart(2, '0');
      const mm = String(d.getMinutes()).padStart(2, '0');
      const ss = String(d.getSeconds()).padStart(2, '0');
      const ms = String(d.getMilliseconds()).padStart(3, '0');
      return `${hh}:${mm}:${ss}.${ms}`;
    } catch (_) {
      return '';
    }
  }

  function formatDateTime(ts) {
    if (!ts) return 'Unknown';
    try {
      return new Date(ts).toLocaleString([], {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit'
      });
    } catch (_) {
      return '';
    }
  }

  function formatOffset(offsetMs) {
    if (typeof offsetMs !== 'number' || Number.isNaN(offsetMs) || offsetMs < 0) return '+0.00s';
    if (offsetMs < 1000) return `+${offsetMs}ms`;
    return `+${(offsetMs / 1000).toFixed(2)}s`;
  }

  function levelClass(level) {
    switch (String(level || '').toLowerCase()) {
      case 'critical': return 'badge-critical';
      case 'high': return 'badge-high';
      case 'moderate': return 'badge-moderate';
      default: return 'badge-low';
    }
  }

  function severityClass(severity) {
    switch (String(severity || '').toLowerCase()) {
      case 'high': return 'sev-high';
      case 'medium': return 'sev-medium';
      case 'info': return 'sev-info';
      default: return 'sev-low';
    }
  }

  function splitReportEvents(record, catalog) {
    const events = Object.values((record && record.events) || {});
    const silentDataEvents = [];
    const jsNetworkEvents = [];
    const permissionedEvents = [];

    for (const ev of events) {
      const meta = catalog.getCategoryMeta(ev.category);
      if (meta.permissionRequired) {
        permissionedEvents.push(ev);
      } else if (ev.category === 'network_beacon') {
        jsNetworkEvents.push(ev);
      } else {
        silentDataEvents.push(ev);
      }
    }

    const sevRank = { high: 0, medium: 1, low: 2, info: 3 };
    silentDataEvents.sort((a, b) => {
      const ra = sevRank[catalog.getCategoryMeta(a.category).severity] ?? 9;
      const rb = sevRank[catalog.getCategoryMeta(b.category).severity] ?? 9;
      if (ra !== rb) return ra - rb;
      return (a.firstSeen || 0) - (b.firstSeen || 0);
    });
    jsNetworkEvents.sort((a, b) => (a.firstSeen || 0) - (b.firstSeen || 0));
    permissionedEvents.sort((a, b) => (a.firstSeen || 0) - (b.firstSeen || 0));

    return { silentDataEvents, jsNetworkEvents, permissionedEvents };
  }

  function groupByCategory(events, catalog) {
    const groups = new Map();
    for (const ev of events) {
      const catId = ev.category || 'unknown';
      if (!groups.has(catId)) {
        groups.set(catId, {
          meta: catalog.getCategoryMeta(catId),
          items: []
        });
      }
      groups.get(catId).items.push(ev);
    }
    return Array.from(groups.values());
  }

  function filterTextMatches(query, ...fields) {
    if (!query) return true;
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return fields.some((f) => String(f || '').toLowerCase().includes(q));
  }

  function formatSourcesHtml(sources) {
    if (!Array.isArray(sources) || sources.length === 0) return '';
    return sources
      .map((s) => {
        const tier = s.hostTier || (s.isThirdParty ? 'external_third_party' : 'first_party');
        const partyBadge =
          tier === 'external_third_party'
            ? '<span class="party-tag party-3p">External 3rd-Party</span>'
            : tier === 'trusted_functional'
              ? '<span class="party-tag party-cdn">Trusted Functional</span>'
              : tier === 'related_infra'
                ? '<span class="party-tag party-cdn">Related CDN</span>'
                : '<span class="party-tag party-1p">First-Party</span>';
        const loc = s.lineCol ? `:${s.lineCol}` : '';
        return `
          <div class="source-row">
            ${partyBadge}
            <span class="party-tag">${escapeHtml(s.frameType || 'Main Page')}</span>
            <span class="source-url">${escapeHtml((s.scriptUrl || s.scriptHost || 'inline script') + loc)}</span>
          </div>
        `;
      })
      .join('');
  }

  function renderWebsiteSummaryCardHtml(report) {
    const details = (report && report.websiteDetails) || {};
    const exposure = (report && report.exposure) || { reasons: [] };
    const protoBadge = details.isHttps
      ? '<span class="proto-tag proto-https">HTTPS Encrypted</span>'
      : `<span class="proto-tag proto-http">${escapeHtml(details.protocol || 'HTTP')}</span>`;
    const entryBadge = details.capturedFromEntry
      ? '<span class="entry-tag entry-ok">Captured from entry (0.00s)</span>'
      : '<span class="entry-tag entry-partial">Opened before monitor — reload for 0.00s capture</span>';

    const scriptsHtml =
      Array.isArray(details.scriptSources) && details.scriptSources.length
        ? details.scriptSources
            .slice(0, 6)
            .map((s) => {
              const tier = s.hostTier || (s.isThirdParty ? 'external_third_party' : 'first_party');
              const cls = tier === 'external_third_party' ? 'chip-3p' : (tier === 'related_infra' || tier === 'trusted_functional') ? 'chip-cdn' : 'chip-1p';
              return `<span class="script-chip ${cls}">${escapeHtml(s.host)} (${s.readCount})</span>`;
            })
            .join('')
        : '<span class="muted-inline">None observed yet</span>';

    const riskFactorsHtml = Array.isArray(exposure.reasons) && exposure.reasons.length
      ? `<div class="wd-scripts" style="margin-top:4px;"><span class="wd-k">Risk drivers:</span> <span class="wd-v">${escapeHtml(exposure.reasons.join(' · '))}</span></div>`
      : '';

    return `
      <div class="website-details-card">
        <div class="wd-row">
          <div class="wd-meta-badges">
            ${protoBadge}
            ${entryBadge}
            ${!details.capturedFromEntry ? '<button id="btnReloadCapture" class="btn btn-mini">Reload &amp; Capture From Entry</button>' : ''}
          </div>
        </div>
        <div class="wd-grid">
          <div><span class="wd-k">Page Title:</span> <span class="wd-v">${escapeHtml(details.title || '(no title)')}</span></div>
          <div><span class="wd-k">Domain / Base:</span> <span class="wd-v">${escapeHtml(details.hostname || 'unknown')} (${escapeHtml(details.baseDomain || '-')})</span></div>
          <div><span class="wd-k">Entered At:</span> <span class="wd-v">${escapeHtml(formatDateTime(details.enteredAt))}</span></div>
          <div><span class="wd-k">Path:</span> <span class="wd-v mono-inline">${escapeHtml(details.path || '/')}</span></div>
        </div>
        <div class="wd-verdict">${escapeHtml(details.plainVerdict || '')}</div>
        <div class="wd-scripts">
          <span class="wd-k">Scripts calling APIs:</span> ${scriptsHtml}
        </div>
        ${riskFactorsHtml}
      </div>
    `;
  }

  function renderCategoryGroupsHtml(events, catalog, searchQuery, emptyMsg, pageUrl, highValueOnly) {
    const filtered = events.filter((ev) => {
      if (highValueOnly && typeof catalog.isValuableSignal === 'function' && !catalog.isValuableSignal(ev, pageUrl || '')) {
        return false;
      }
      const srcText = (ev.sources || []).map((s) => `${s.scriptUrl} ${s.scriptHost} ${s.frameType}`).join(' ');
      return filterTextMatches(searchQuery, ev.api, ev.value, ev.detail, ev.area, ev.category, srcText);
    });
    if (filtered.length === 0) {
      return `<div class="empty-state">${escapeHtml(emptyMsg)}</div>`;
    }

    const groups = groupByCategory(filtered, catalog);
    return groups
      .map((group) => {
        let groupAccessLabel = group.meta.accessClass || 'Standard Browser API';
        if (typeof catalog.getEventAccessClassification === 'function' && group.items.length > 0) {
          const itemClasses = group.items.map((it) => catalog.getEventAccessClassification(it, pageUrl || ''));
          if (itemClasses.includes('Sensitive Access / Permissioned')) {
            groupAccessLabel = 'Sensitive Access / Permissioned';
          } else if (itemClasses.includes('3rd-Party Tracking / Storage')) {
            groupAccessLabel = '3rd-Party Tracking / Storage';
          } else if (itemClasses.includes('First-Party / Functional Storage')) {
            groupAccessLabel = 'First-Party / Functional Storage';
          } else {
            groupAccessLabel = 'Standard Browser API';
          }
        }

        const itemsHtml = group.items
          .map((ev) => {
            const firstTimeStr = formatTime(ev.firstSeen || ev.lastSeen);
            const offsetStr = formatOffset(ev.firstOffsetMs);
            const countText = ev.count > 1 ? ` · repeated ×${ev.count}` : '';
            const areaText = ev.area || group.meta.dataArea;
            const accessBadge = typeof catalog.getEventAccessClassification === 'function'
              ? catalog.getEventAccessClassification(ev, pageUrl || '')
              : groupAccessLabel;
            return `
              <div class="event-card">
                <div class="event-top">
                  <span class="event-api">${escapeHtml(ev.api)}</span>
                  <span class="event-time" title="Time captured after entering page">${escapeHtml(firstTimeStr)} (${escapeHtml(offsetStr)})${escapeHtml(countText)}</span>
                </div>
                <div class="event-area-line">
                  <span class="wd-k">Area:</span> <span class="area-pill">${escapeHtml(areaText)}</span>
                  <span class="pill-tag">${escapeHtml(accessBadge)}</span>
                </div>
                <div class="event-value-label">Actual content / value observed:</div>
                <pre class="event-value">${escapeHtml(ev.value || '(no return value)')}</pre>
                ${ev.detail ? `<div class="event-detail">${escapeHtml(ev.detail)}</div>` : ''}
                ${formatSourcesHtml(ev.sources)}
              </div>
            `;
          })
          .join('');

        return `
          <section class="category-group">
            <div class="category-header">
              <div>
                <span class="sev-dot ${severityClass(group.meta.severity)}"></span>
                <span class="category-title">${escapeHtml(group.meta.label)}</span>
                <span class="pill-tag">${escapeHtml(groupAccessLabel)}</span>
              </div>
              <span class="category-count">${group.items.length}</span>
            </div>
            <p class="category-desc">${escapeHtml(group.meta.description)}</p>
            <div class="event-list">${itemsHtml}</div>
          </section>
        `;
      })
      .join('');
  }

  function renderTimelineHtml(timeline, searchQuery) {
    const items = Array.isArray(timeline) ? timeline.slice().sort((a, b) => (a.offsetMs || 0) - (b.offsetMs || 0)) : [];
    const filtered = items.filter((item) =>
      filterTextMatches(
        searchQuery,
        item.api,
        item.area,
        item.value,
        item.detail,
        item.source && item.source.scriptUrl,
        item.source && item.source.scriptHost
      )
    );
    if (filtered.length === 0) {
      return '<div class="empty-state">No chronological events captured yet. Reload the page to capture from entry (0.00s).</div>';
    }

    return `
      <div class="timeline-list">
        ${filtered
          .map((item) => {
            const kindClass = item.kind === 'entry' ? 'tl-entry' : item.kind === 'network' ? 'tl-network' : item.kind === 'permissioned' ? 'tl-perm' : 'tl-silent';
            const srcHtml = item.source ? formatSourcesHtml([item.source]) : '';
            return `
              <div class="timeline-row ${kindClass}">
                <div class="tl-time-col">
                  <div class="tl-offset">${escapeHtml(formatOffset(item.offsetMs))}</div>
                  <div class="tl-clock">${escapeHtml(formatTime(item.timestamp))}</div>
                </div>
                <div class="tl-body-col">
                  <div class="tl-head">
                    <span class="tl-area">${escapeHtml(item.area || item.category)}</span>
                    <span class="tl-api">${escapeHtml(item.api)}</span>
                  </div>
                  <pre class="event-value">${escapeHtml(item.value || '')}</pre>
                  ${item.detail ? `<div class="event-detail">${escapeHtml(item.detail)}</div>` : ''}
                  ${srcHtml}
                </div>
              </div>
            `;
          })
          .join('')}
      </div>
    `;
  }

  function matchesDataTakenFilter(item, filterMode) {
    if (!filterMode || filterMode === 'all') return true;
    if (filterMode === 'risky') {
      return (
        item.sensitivity === 'critical' ||
        item.sensitivity === 'high' ||
        item.accessClass === '3rd-Party Tracking / Storage' ||
        item.accessClass === 'Sensitive Access / Permissioned'
      );
    }
    if (filterMode === 'storage') {
      return item.group === 'identity';
    }
    if (filterMode === 'device') {
      return item.group === 'device' || item.group === 'context';
    }
    return true;
  }

  function sensitivityDotClass(sensitivity) {
    if (sensitivity === 'critical' || sensitivity === 'high') return 'sev-high';
    if (sensitivity === 'medium') return 'sev-medium';
    return 'sev-low';
  }

  function formatActorsHtml(actors) {
    if (!Array.isArray(actors) || actors.length === 0) return '';
    return actors
      .map((a) => {
        const cls = a.tier === 'external_third_party'
          ? 'party-3p'
          : (a.tier === 'related_infra' || a.tier === 'trusted_functional')
            ? 'party-cdn'
            : 'party-1p';
        const label = a.tier === 'external_third_party'
          ? '3rd-Party'
          : a.tier === 'trusted_functional'
            ? 'Trusted'
            : a.tier === 'related_infra'
              ? 'CDN'
              : '1st-Party';
        return `<span class="party-tag ${cls}">${escapeHtml(label)}: ${escapeHtml(a.host)}</span>`;
      })
      .join(' ');
  }

  function renderDataTakenHtml(report, catalog, searchQuery, options) {
    if (!catalog || typeof catalog.buildDataTakenInventory !== 'function') {
      return '<div class="empty-state">Data inventory helper unavailable.</div>';
    }
    const opts = options || {};
    const filterMode = opts.filterMode || 'all';
    const layout = opts.layout || 'cards';
    const inventory = catalog.buildDataTakenInventory(report);

    const filtered = inventory.items.filter((item) => {
      if (!matchesDataTakenFilter(item, filterMode)) return false;
      const actorText = (item.takenBy || []).map((a) => a.host).join(' ');
      const sentText = (item.sentTo || []).join(' ');
      return filterTextMatches(
        searchQuery,
        item.dataName,
        item.groupLabel,
        item.valueSummary,
        (item.howTaken || []).join(' '),
        actorText,
        sentText,
        item.accessClass
      );
    });

    const summaryBarHtml = `
      <div class="dt-summary-bar">
        <div class="dt-counts">
          <span class="dt-total"><strong>${inventory.totalItems}</strong> data item(s) taken</span>
          <span class="dt-pill dt-pill-risk">${inventory.sensitiveCount} sensitive/high</span>
          <span class="dt-pill dt-pill-3p">${inventory.thirdPartyCount} 3rd-party</span>
        </div>
        <div class="dt-actions-row">
          <div class="dt-filter-pills">
            <button type="button" class="dt-filter-btn ${filterMode === 'all' ? 'active' : ''}" data-dt-filter="all">All (${inventory.totalItems})</button>
            <button type="button" class="dt-filter-btn ${filterMode === 'risky' ? 'active' : ''}" data-dt-filter="risky">3rd-Party &amp; Sensitive</button>
            <button type="button" class="dt-filter-btn ${filterMode === 'storage' ? 'active' : ''}" data-dt-filter="storage">Cookies &amp; Storage</button>
            <button type="button" class="dt-filter-btn ${filterMode === 'device' ? 'active' : ''}" data-dt-filter="device">Device &amp; Headers</button>
          </div>
          <button type="button" id="btnCopyDataTaken" class="btn btn-mini" title="Copy plain-text list of data taken">Copy List</button>
        </div>
      </div>
    `;

    if (filtered.length === 0) {
      const emptyMsg = inventory.totalItems === 0
        ? 'No website data collection observed yet on this tab. Reload the page to capture from entry (0.00s).'
        : 'No taken data items match the current filter/search.';
      return `${summaryBarHtml}<div class="empty-state">${escapeHtml(emptyMsg)}</div>`;
    }

    if (layout === 'table') {
      const rowsHtml = filtered
        .map((item) => {
          const timeStr = item.firstSeen ? `${formatTime(item.firstSeen)} (${formatOffset(item.firstOffsetMs)})` : 'On inspect';
          const actorsHtml = formatActorsHtml(item.takenBy);
          const sentHtml = item.sentTo && item.sentTo.length
            ? `<div class="event-detail">Sent to: ${escapeHtml(item.sentTo.join(', '))}</div>`
            : '';
          return `
            <tr>
              <td>
                <div><span class="sev-dot ${sensitivityDotClass(item.sensitivity)}"></span><strong>${escapeHtml(item.dataName)}</strong></div>
                <div class="event-detail">${escapeHtml(item.groupLabel)} · <span class="pill-tag">${escapeHtml(item.accessClass)}</span></div>
              </td>
              <td class="mono">${escapeHtml(item.valueSummary || '(accessed)')}</td>
              <td>${escapeHtml((item.howTaken || []).join(', '))}${item.count > 1 ? ` (×${item.count})` : ''}</td>
              <td>${actorsHtml}${sentHtml}</td>
              <td class="mono">${escapeHtml(timeStr)}</td>
            </tr>
          `;
        })
        .join('');

      return `
        ${summaryBarHtml}
        <table class="data-table">
          <thead>
            <tr>
              <th>My Data Taken</th>
              <th>Actual Value Observed</th>
              <th>How Taken</th>
              <th>Taken By / Sent To</th>
              <th>When</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      `;
    }

    const groupMap = new Map();
    for (const item of filtered) {
      if (!groupMap.has(item.group)) {
        groupMap.set(item.group, { label: item.groupLabel, items: [] });
      }
      groupMap.get(item.group).items.push(item);
    }

    const groupsHtml = Array.from(groupMap.values())
      .map((grp) => {
        const itemsHtml = grp.items
          .map((item) => {
            const timePart = item.firstSeen
              ? `${formatTime(item.firstSeen)} (${formatOffset(item.firstOffsetMs)})`
              : 'Snapshot';
            const countPart = item.count > 1 ? ` · ×${item.count}` : '';
            const sentLine = item.sentTo && item.sentTo.length
              ? `<div class="event-detail"><strong>Sent to:</strong> ${escapeHtml(item.sentTo.join(', '))}</div>`
              : '';
            const actorsHtml = formatActorsHtml(item.takenBy);
            return `
              <div class="event-card">
                <div class="event-top">
                  <span class="event-api"><span class="sev-dot ${sensitivityDotClass(item.sensitivity)}"></span>${escapeHtml(item.dataName)}</span>
                  <span class="event-time">${escapeHtml(timePart)}${escapeHtml(countPart)}</span>
                </div>
                <div class="event-area-line">
                  <span class="pill-tag">${escapeHtml(item.accessClass)}</span>
                  <span class="wd-k">Via:</span> <span class="wd-v">${escapeHtml((item.howTaken || []).join(', '))}</span>
                </div>
                <pre class="event-value">${escapeHtml(item.valueSummary || '(accessed)')}</pre>
                ${sentLine}
                ${actorsHtml ? `<div class="source-row">${actorsHtml}</div>` : ''}
              </div>
            `;
          })
          .join('');

        return `
          <section class="category-group">
            <div class="category-header">
              <div>
                <span class="category-title">${escapeHtml(grp.label)}</span>
              </div>
              <span class="category-count">${grp.items.length}</span>
            </div>
            <div class="event-list">${itemsHtml}</div>
          </section>
        `;
      })
      .join('');

    return `${summaryBarHtml}${groupsHtml}`;
  }

  function checklistStatusClass(status) {
    if (status === 'taken') return 'pc-status-taken';
    if (status === 'connection' || status === 'inferred') return 'pc-status-warn';
    return 'pc-status-clear';
  }

  function renderPrivacyChecklistHtml(report, catalog, searchQuery, options) {
    if (!catalog || typeof catalog.buildPrivacyChecklist !== 'function') {
      return '<div class="empty-state">Privacy checklist helper unavailable.</div>';
    }
    const opts = options || {};
    const filterMode = opts.filterMode || 'all';
    const layout = opts.layout || 'cards';
    const checklist = catalog.buildPrivacyChecklist(report);

    const filtered = checklist.items.filter((item) => {
      if (filterMode === 'taken' && item.status === 'not_detected') return false;
      if (filterMode === 'clear' && item.status !== 'not_detected') return false;
      return filterTextMatches(
        searchQuery,
        item.title,
        item.statusLabel,
        item.summary,
        (item.evidence || []).join(' '),
        (item.recipients || []).join(' ')
      );
    });

    const summaryBarHtml = `
      <div class="pc-summary-bar">
        <div class="pc-counts">
          <span class="pc-pill pc-pill-taken"><strong>${checklist.summary.takenCount}</strong> Taken / Probed</span>
          <span class="pc-pill pc-pill-warn"><strong>${checklist.summary.exposedOrInferredCount}</strong> Connection / Inferred</span>
          <span class="pc-pill pc-pill-clear"><strong>${checklist.summary.clearCount}</strong> Not Detected</span>
        </div>
        <div class="dt-actions-row">
          <div class="dt-filter-pills">
            <button type="button" class="pc-filter-btn ${filterMode === 'all' ? 'active' : ''}" data-pc-filter="all">All (${checklist.items.length})</button>
            <button type="button" class="pc-filter-btn ${filterMode === 'taken' ? 'active' : ''}" data-pc-filter="taken">Active / Exposed</button>
            <button type="button" class="pc-filter-btn ${filterMode === 'clear' ? 'active' : ''}" data-pc-filter="clear">Not Detected</button>
          </div>
          <button type="button" id="btnCopyChecklist" class="btn btn-mini" title="Copy IP, Photo, Personal Details & Location summary">Copy Check</button>
        </div>
      </div>
    `;

    if (filtered.length === 0) {
      return `${summaryBarHtml}<div class="empty-state">No privacy check items match the current filter/search.</div>`;
    }

    const cardsHtml = filtered
      .map((item) => {
        const stCls = checklistStatusClass(item.status);
        const evHtml = Array.isArray(item.evidence) && item.evidence.length
          ? `<ul class="pc-evidence-list">${item.evidence.map((e) => `<li>${escapeHtml(e)}</li>`).join('')}</ul>`
          : '';
        const recHtml = Array.isArray(item.recipients) && item.recipients.length
          ? `<div class="event-detail"><strong>Servers / Recipients:</strong> ${escapeHtml(item.recipients.join(', '))}</div>`
          : '';
        return `
          <div class="pc-card ${stCls}">
            <div class="pc-card-top">
              <div class="pc-title-wrap">
                <span class="pc-tag">${escapeHtml(item.tag)}</span>
                <span class="pc-title">${escapeHtml(item.title)}</span>
              </div>
              <span class="pc-status-badge ${stCls}">${escapeHtml(item.statusLabel)}</span>
            </div>
            <p class="pc-summary">${escapeHtml(item.summary)}</p>
            ${evHtml}
            ${recHtml}
          </div>
        `;
      })
      .join('');

    const containerCls = layout === 'grid' ? 'pc-grid' : 'pc-list';
    return `${summaryBarHtml}<div class="${containerCls}">${cardsHtml}</div>`;
  }

  function buildPrivacyChecklistText(report, catalog) {
    const rec = (report && report.record) || {};
    const wd = (report && report.websiteDetails) || {};
    const checklist = catalog && typeof catalog.buildPrivacyChecklist === 'function'
      ? catalog.buildPrivacyChecklist(report)
      : { items: [], summary: { takenCount: 0, exposedOrInferredCount: 0, clearCount: 0 } };
    const lines = [
      `PRIVACY CHECKLIST FOR: ${wd.hostname || rec.hostname || '(unknown)'}`,
      `URL: ${wd.url || rec.url || ''}`,
      `Summary: ${checklist.summary.takenCount} Taken/Probed | ${checklist.summary.exposedOrInferredCount} Connection/Inferred | ${checklist.summary.clearCount} Not Detected`,
      ''
    ];
    for (const item of checklist.items) {
      lines.push(`[${item.statusLabel.toUpperCase()}] ${item.title}: ${item.summary}`);
      if (item.evidence && item.evidence.length) {
        lines.push(`  Evidence: ${item.evidence.join(' ; ')}`);
      }
      if (item.recipients && item.recipients.length) {
        lines.push(`  Recipients: ${item.recipients.join(', ')}`);
      }
    }
    return lines.join('\n');
  }

  function buildDataTakenTextList(report, catalog) {
    const rec = (report && report.record) || {};
    const wd = (report && report.websiteDetails) || {};
    const inventory = catalog && typeof catalog.buildDataTakenInventory === 'function'
      ? catalog.buildDataTakenInventory(report)
      : { totalItems: 0, items: [] };

    const lines = [
      `MY DATA TAKEN BY WEBSITE: ${wd.hostname || rec.hostname || '(unknown)'}`,
      `URL: ${wd.url || rec.url || ''}`,
      `Total Data Items Taken: ${inventory.totalItems}`,
      ''
    ];
    if (inventory.items.length === 0) {
      lines.push('No website data collection observed yet.');
      return lines.join('\n');
    }
    let currentGroup = '';
    let idx = 1;
    for (const item of inventory.items) {
      if (item.groupLabel !== currentGroup) {
        currentGroup = item.groupLabel;
        lines.push(`[${currentGroup}]`);
      }
      const actors = (item.takenBy || []).map((a) => `${a.host} (${a.tier})`).join(', ');
      const sentTo = (item.sentTo || []).join(', ');
      lines.push(`${idx}. ${item.dataName} [${item.accessClass}]`);
      if (item.valueSummary) lines.push(`   Value: ${item.valueSummary}`);
      if (item.howTaken && item.howTaken.length) lines.push(`   Via: ${item.howTaken.join(', ')}`);
      if (actors) lines.push(`   Taken by: ${actors}`);
      if (sentTo) lines.push(`   Sent to: ${sentTo}`);
      idx += 1;
    }
    return lines.join('\n');
  }

  function buildJsonReport(report, catalog) {
    const rec = report && report.record ? report.record : {};
    const cat = catalog || (typeof globalScope.DataWatchCatalog !== 'undefined' ? globalScope.DataWatchCatalog : null);
    const privacyChecklist = cat && typeof cat.buildPrivacyChecklist === 'function'
      ? cat.buildPrivacyChecklist(report)
      : null;
    const myDataTaken = cat && typeof cat.buildDataTakenInventory === 'function'
      ? cat.buildDataTakenInventory(report)
      : null;
    return JSON.stringify(
      {
        exportedAt: new Date().toISOString(),
        tool: 'DataWatch - Website Data Inspector',
        websiteDetails: (report && report.websiteDetails) || null,
        exposure: report ? report.exposure : null,
        privacyChecklist,
        myDataTaken,
        chronologicalTimelineFromEntry: rec.timeline || [],
        silentAndPermissionedEvents: Object.values(rec.events || {}),
        thirdParties: Object.values(rec.thirdParties || {}),
        autoExposedHttpHeaders: Object.values(rec.autoHeaders || {}),
        cookiesSetViaHeaders: Object.values(rec.cookiesSet || {}),
        liveCookies: (report && report.liveCookies) || [],
        storageSnapshot: (report && report.storageSnapshot) || null
      },
      null,
      2
    );
  }

  function buildTextReport(report, catalog) {
    const rec = (report && report.record) || {};
    const wd = (report && report.websiteDetails) || {};
    const exp = (report && report.exposure) || { level: 'Low', score: 0, reasons: [] };
    const { silentDataEvents, jsNetworkEvents, permissionedEvents } = splitReportEvents(rec, catalog);
    const lines = [
      '=== DATAWATCH WEBSITE PRIVACY & SAFETY REPORT ===',
      `Exported At: ${new Date().toISOString()}`,
      `Website: ${wd.title || '(no title)'} | ${wd.url || ''}`,
      `Protocol: ${wd.protocol || ''} | Domain: ${wd.hostname || ''} (Base: ${wd.baseDomain || ''})`,
      `Entered Website At: ${formatDateTime(wd.enteredAt)}`,
      `Captured From Entry: ${wd.capturedFromEntry ? 'Yes (document_start)' : 'Partial (tab opened prior to DataWatch)'}`,
      `Exposure Score: ${exp.level} (${exp.score}/100)`,
      `Summary: ${wd.plainVerdict || ''}`,
      '',
      '--- PRIVACY CHECKLIST (IP, PHOTO, PERSONAL DETAILS, LOCATION) ---',
      buildPrivacyChecklistText(report, catalog),
      '',
      '--- MY DATA TAKEN BY THIS WEBSITE ---',
      buildDataTakenTextList(report, catalog),
      '',
      '--- CHRONOLOGICAL TIMELINE FROM ENTRY ---'
    ];
    for (const item of rec.timeline || []) {
      const src = item.source ? ` | Source: ${item.source.scriptUrl}${item.source.lineCol ? ':' + item.source.lineCol : ''} [${item.source.frameType}]` : '';
      lines.push(`[${formatTime(item.timestamp)} | ${formatOffset(item.offsetMs)}] (${item.area}) ${item.api} => ${item.value}${src}`);
    }
    lines.push('', `--- STANDARD BROWSER API & TRACKING/STORAGE READS (${silentDataEvents.length}) ---`);
    for (const ev of silentDataEvents) {
      const src = (ev.sources || [])
        .map((s) => `${s.scriptUrl}${s.lineCol ? ':' + s.lineCol : ''} (${s.hostTier || (s.isThirdParty ? 'external_third_party' : 'first_party')})`)
        .join(', ');
      const accessCls = typeof catalog.getEventAccessClassification === 'function'
        ? catalog.getEventAccessClassification(ev, wd.url || '')
        : '';
      lines.push(`* [${accessCls} | ${ev.area}] ${ev.api} @ ${formatTime(ev.firstSeen)} (${formatOffset(ev.firstOffsetMs)}) x${ev.count}`);
      lines.push(`  Value: ${ev.value}`);
      if (src) lines.push(`  Called by: ${src}`);
    }
    lines.push('', `--- OUTBOUND JS NETWORK CALLS (${jsNetworkEvents.length}) ---`);
    for (const ev of jsNetworkEvents) {
      lines.push(`* ${ev.api} @ ${formatTime(ev.firstSeen)} (${formatOffset(ev.firstOffsetMs)}) -> ${ev.value} ${ev.detail || ''}`);
    }
    lines.push('', `--- SENSITIVE ACCESS / PERMISSIONED APIS (${permissionedEvents.length}) ---`);
    for (const ev of permissionedEvents) {
      lines.push(`* ${ev.api} @ ${formatTime(ev.firstSeen)} (${formatOffset(ev.firstOffsetMs)}) -> ${ev.value}`);
    }
    return lines.join('\n');
  }

  function triggerDownload(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType || 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => {
      URL.revokeObjectURL(url);
      a.remove();
    }, 500);
  }

  globalScope.DataWatchUI = {
    escapeHtml,
    formatTime,
    formatDateTime,
    formatOffset,
    levelClass,
    severityClass,
    splitReportEvents,
    filterTextMatches,
    renderWebsiteSummaryCardHtml,
    renderCategoryGroupsHtml,
    renderTimelineHtml,
    renderDataTakenHtml,
    renderPrivacyChecklistHtml,
    buildPrivacyChecklistText,
    buildDataTakenTextList,
    buildJsonReport,
    buildTextReport,
    triggerDownload
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
