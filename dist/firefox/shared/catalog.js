// Shared DataWatch taxonomy, 4-tier host classification (including trusted functional & ad/trackers),
// calibrated risk scoring, and valuable-signal filtering helpers.

(function initDataWatchCatalog(globalScope) {
  'use strict';

  const HOST_TIERS = {
    first_party: { id: 'first_party', label: 'First-Party' },
    related_infra: { id: 'related_infra', label: 'Related Infrastructure / CDN' },
    trusted_functional: { id: 'trusted_functional', label: 'Trusted Functional 3rd-Party' },
    external_third_party: { id: 'external_third_party', label: 'External 3rd-Party' }
  };

  // Companion asset/API domains owned by the same organization as the visited site.
  const ECOSYSTEM_COMPANIONS = [
    {
      owners: ['chatgpt.com', 'openai.com'],
      companions: ['openai.com', 'oaistatic.com', 'oaiusercontent.com', 'chatgpt.com']
    },
    {
      owners: ['google.com', 'youtube.com', 'gmail.com', 'google.co.in', 'google.co.uk', 'google.de', 'google.fr', 'google.co.jp', 'google.ca', 'google.com.au'],
      companions: ['gstatic.com', 'googleapis.com', 'googleusercontent.com', 'ggpht.com', 'ytimg.com', 'googlevideo.com', 'gvt1.com', 'gvt2.com']
    },
    {
      owners: ['facebook.com', 'fb.com', 'instagram.com', 'messenger.com', 'threads.net'],
      companions: ['fbcdn.net', 'fbsbx.com', 'cdninstagram.com']
    },
    {
      owners: ['x.com', 'twitter.com'],
      companions: ['twimg.com', 't.co']
    },
    {
      owners: ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'bing.com'],
      companions: ['msecnd.net', 'msftauth.net', 'aspnetcdn.com', 'office.net']
    },
    {
      owners: ['github.com'],
      companions: ['githubusercontent.com', 'githubassets.com', 'github.io']
    },
    {
      owners: ['linkedin.com'],
      companions: ['licdn.com']
    },
    {
      owners: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'amazon.de', 'amazon.co.jp', 'amazon.ca'],
      companions: ['media-amazon.com', 'ssl-images-amazon.com', 'images-amazon.com']
    },
    {
      owners: ['apple.com', 'icloud.com'],
      companions: ['mzstatic.com', 'cdn-apple.com', 'apple-cloudkit.com']
    },
    {
      owners: ['reddit.com'],
      companions: ['redd.it', 'redditstatic.com', 'redditmedia.com']
    },
    {
      owners: ['wikipedia.org', 'wikimedia.org'],
      companions: ['wikimedia.org', 'wikipedia.org', 'wikibooks.org']
    }
  ];

  // Shared static asset / cloud CDN domains used to host images, scripts, and media.
  const STATIC_CDN_DOMAINS = new Set([
    'cloudfront.net',
    'amazonaws.com',
    'akamaized.net',
    'akamaihd.net',
    'fastly.net',
    'jsdelivr.net',
    'unpkg.com',
    'cloudflare.com',
    'azureedge.net',
    'b-cdn.net'
  ]);

  // Trusted functional third-party domains (auth, captcha, video embeds, payments, bot protection).
  // Lowered/zero risk penalty UNLESS they exhibit cross-site ad-tracking behavior.
  const TRUSTED_FUNCTIONAL_DOMAINS = new Set([
    'google.com',
    'gstatic.com',
    'googleapis.com',
    'recaptcha.net',
    'youtube.com',
    'youtube-nocookie.com',
    'ytimg.com',
    'hcaptcha.com',
    'arkoselabs.com',
    'funcaptcha.com',
    'stripe.com',
    'stripe.network',
    'paypal.com',
    'auth0.com',
    'okta.com',
    'msftauth.net',
    'sentry.io',
    'intercom.io',
    'intercomcdn.com',
    'vimeo.com',
    'vimeocdn.com',
    'gravatar.com',
    'typekit.net',
    'fontawesome.com',
    'statsigapi.net',
    'featuregates.org',
    'launchdarkly.com',
    'datadoghq-browser-agent.com',
    'browser-intake-datadoghq.com',
    'cdn-apple.com'
  ]);

  // Known cross-site advertising, fingerprinting, and tracking domains.
  const KNOWN_AD_TRACKER_DOMAINS = new Set([
    'doubleclick.net',
    'googlesyndication.com',
    'googleadservices.com',
    'google-analytics.com',
    'googletagmanager.com',
    'adservice.google.com',
    'facebook.net',
    'ads-twitter.com',
    'amazon-adsystem.com',
    'criteo.com',
    'criteo.net',
    'taboola.com',
    'outbrain.com',
    'scorecardresearch.com',
    'quantserve.com',
    'adnxs.com',
    'pubmatic.com',
    'rubiconproject.com',
    'openx.net',
    'casalemedia.com',
    'hotjar.com',
    'fullstory.com',
    'clarity.ms',
    'mixpanel.com',
    'amplitude.com',
    'segment.io',
    'segment.com',
    'appsflyer.com',
    'branch.io',
    'omtrdc.net',
    'demdex.net',
    'krxd.net',
    'adsrvr.org',
    'rlcdn.com',
    'bidswitch.net',
    'mathtag.com',
    'fingerprintjs.com',
    'fpjs.io'
  ]);

  const AD_TRACKING_URL_PATTERNS = /([/.](pagead|adview|adsense|adsystem|doubleclick|gtag\/js|gtm\.js|analytics\.js|fbevents\.js|pixel|track(er|ing)?|telemetry\/ad|collect\?))/i;

  const CATEGORIES = {
    device_hardware: {
      id: 'device_hardware',
      label: 'Device & Hardware Identity',
      dataArea: 'Device CPU, RAM, OS & Sensors',
      permissionRequired: false,
      severity: 'low',
      accessClass: 'Standard Browser API',
      description: 'Routine browser/device capabilities (userAgent, platform, CPU cores, RAM, connection) read by scripts.'
    },
    screen_locale: {
      id: 'screen_locale',
      label: 'Screen, Display & Timezone',
      dataArea: 'Monitor, Window Size, Timezone & Language',
      permissionRequired: false,
      severity: 'low',
      accessClass: 'Standard Browser API',
      description: 'Routine layout, monitor resolution, pixel ratio, timezone, and language checks.'
    },
    browsing_context: {
      id: 'browsing_context',
      label: 'Referrer, History & Preferences',
      dataArea: 'Previous Page, Tab History & OS Theme',
      permissionRequired: false,
      severity: 'low',
      accessClass: 'Standard Browser API',
      description: 'Reads document.referrer, tab history length, window.name, or CSS media-query preferences.'
    },
    canvas_fingerprint: {
      id: 'canvas_fingerprint',
      label: 'Canvas Image / Fingerprinting',
      dataArea: 'Canvas Graphics Buffer',
      permissionRequired: false,
      severity: 'medium',
      accessClass: '3rd-Party Tracking / Storage',
      description: 'Extracts rendered pixel data via toDataURL(), toBlob(), or getImageData().'
    },
    webgl_gpu: {
      id: 'webgl_gpu',
      label: 'GPU & WebGL Capabilities',
      dataArea: 'Graphics Card (GPU) & WebGL Renderer',
      permissionRequired: false,
      severity: 'low',
      accessClass: 'Standard Browser API',
      description: 'Reads graphics capabilities and renderer strings (common in 3D/map/chart libraries and fingerprinting).'
    },
    audio_fingerprint: {
      id: 'audio_fingerprint',
      label: 'Audio Stack Processing',
      dataArea: 'Audio Hardware & Signal Processing',
      permissionRequired: false,
      severity: 'medium',
      accessClass: '3rd-Party Tracking / Storage',
      description: 'Processes audio signals via AudioContext/OfflineAudioContext.'
    },
    fonts_media: {
      id: 'fonts_media',
      label: 'Installed Fonts & Media Devices',
      dataArea: 'System Fonts & Media Device List',
      permissionRequired: false,
      severity: 'low',
      accessClass: 'Standard Browser API',
      description: 'Probes installed fonts or lists available audio/video device types.'
    },
    webrtc_probe: {
      id: 'webrtc_probe',
      label: 'WebRTC / ICE Interfaces',
      dataArea: 'WebRTC Network & ICE Interfaces',
      permissionRequired: false,
      severity: 'medium',
      accessClass: '3rd-Party Tracking / Storage',
      description: 'Uses RTCPeerConnection / ICE candidates which can expose network interfaces.'
    },
    storage_cookies: {
      id: 'storage_cookies',
      label: 'Cookies & Browser Storage',
      dataArea: 'Browser Cookies, localStorage & IndexedDB',
      permissionRequired: false,
      severity: 'low',
      accessClass: 'First-Party / Functional Storage',
      description: 'Reads or writes cookies, localStorage, sessionStorage, or IndexedDB.'
    },
    network_beacon: {
      id: 'network_beacon',
      label: 'Network Beacons & Payloads',
      dataArea: 'Outbound Network Requests & Payloads',
      permissionRequired: false,
      severity: 'medium',
      accessClass: '3rd-Party Tracking / Storage',
      description: 'Sends analytics, beacons, XHR/fetch payloads, or browser headers to servers.'
    },
    permission_probe: {
      id: 'permission_probe',
      label: 'Permission State Check',
      dataArea: 'Browser Permission Status Registry',
      permissionRequired: false,
      severity: 'low',
      accessClass: 'Standard Browser API',
      description: 'Checks whether permissions (location, mic, notifications, clipboard) were granted.'
    },
    sensitive_input: {
      id: 'sensitive_input',
      label: 'Hidden Credential / Sensitive Field Read',
      dataArea: 'Password / Email Input Field',
      permissionRequired: true,
      severity: 'critical',
      accessClass: 'Sensitive Access / Permissioned',
      description: 'Script read a hidden password/email input field or credential field via an external script.'
    },
    permissioned_api: {
      id: 'permissioned_api',
      label: 'Sensitive & Permissioned APIs',
      dataArea: 'Camera, Mic, Screen, Clipboard & Location',
      permissionRequired: true,
      severity: 'high',
      accessClass: 'Sensitive Access / Permissioned',
      description: 'High-sensitivity APIs: geolocation, camera/mic, screen capture, clipboard read, or notifications.'
    },
    user_data: {
      id: 'user_data',
      label: 'User-Entered & Selected Text Data',
      dataArea: 'Form Submissions, Pasted & Highlighted Text',
      permissionRequired: false,
      severity: 'medium',
      accessClass: 'Sensitive Access / Permissioned',
      description: 'Captures form fields submitted, pasted text read by scripts, or highlighted page text accessed via JS.'
    }
  };

  function getCategoryMeta(categoryId) {
    return CATEGORIES[categoryId] || {
      id: categoryId || 'unknown',
      label: categoryId || 'Other Data',
      dataArea: 'Browser Context',
      permissionRequired: false,
      severity: 'low',
      accessClass: 'Standard Browser API',
      description: 'Observed website API or network access.'
    };
  }

  function extractHostname(urlStr) {
    if (!urlStr || typeof urlStr !== 'string') return '';
    if (!urlStr.includes('://') && !urlStr.includes('/')) {
      return urlStr.trim().toLowerCase();
    }
    try {
      const u = new URL(urlStr);
      return u.hostname.toLowerCase();
    } catch (_) {
      return '';
    }
  }

  const TWO_PART_TLDS = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au',
    'co.jp', 'ne.jp', 'or.jp', 'co.in', 'net.in', 'org.in', 'com.br',
    'com.mx', 'com.cn', 'com.tw', 'co.kr', 'co.nz', 'com.sg', 'co.za'
  ]);

  function getBaseDomain(hostname) {
    if (!hostname) return '';
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) {
      return hostname;
    }
    const parts = hostname.split('.').filter(Boolean);
    if (parts.length <= 2) return hostname;
    const lastTwo = parts.slice(-2).join('.');
    if (TWO_PART_TLDS.has(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return lastTwo;
  }

  function isSameOrSubdomain(host, base) {
    return host === base || host.endsWith('.' + base);
  }

  function isKnownAdTracker(targetUrlOrHost) {
    const host = extractHostname(targetUrlOrHost);
    if (!host) return false;
    const base = getBaseDomain(host);
    if (KNOWN_AD_TRACKER_DOMAINS.has(host) || KNOWN_AD_TRACKER_DOMAINS.has(base)) {
      return true;
    }
    for (const d of KNOWN_AD_TRACKER_DOMAINS) {
      if (isSameOrSubdomain(host, d)) return true;
    }
    if (typeof targetUrlOrHost === 'string' && targetUrlOrHost.includes('://') && AD_TRACKING_URL_PATTERNS.test(targetUrlOrHost)) {
      return true;
    }
    return false;
  }

  function getHostTier(pageUrlOrHost, targetUrlOrHost, options) {
    const pageHost = extractHostname(pageUrlOrHost);
    const targetHost = extractHostname(targetUrlOrHost);
    if (!pageHost || !targetHost) return 'first_party';

    const pageBase = getBaseDomain(pageHost);
    const targetBase = getBaseDomain(targetHost);
    if (pageBase === targetBase) return 'first_party';

    // Explicit ad/tracker domains or cross-site ad-tracking URLs are never downgraded to trusted/CDN.
    const hasAdTrackingBehavior = Boolean(options && options.adTracking) || isKnownAdTracker(targetUrlOrHost);
    if (hasAdTrackingBehavior) {
      return 'external_third_party';
    }

    for (const eco of ECOSYSTEM_COMPANIONS) {
      const matchesOwner = eco.owners.some((o) => isSameOrSubdomain(pageHost, o) || pageBase === o);
      if (matchesOwner) {
        const matchesCompanion = eco.companions.some((c) => isSameOrSubdomain(targetHost, c) || targetBase === c);
        if (matchesCompanion) return 'related_infra';
      }
    }

    if (STATIC_CDN_DOMAINS.has(targetBase) || Array.from(STATIC_CDN_DOMAINS).some((d) => isSameOrSubdomain(targetHost, d))) {
      return 'related_infra';
    }

    if (TRUSTED_FUNCTIONAL_DOMAINS.has(targetBase) || Array.from(TRUSTED_FUNCTIONAL_DOMAINS).some((d) => isSameOrSubdomain(targetHost, d))) {
      return 'trusted_functional';
    }

    return 'external_third_party';
  }

  function classifyHost(pageUrlOrHost, targetUrlOrHost, options) {
    const tier = getHostTier(pageUrlOrHost, targetUrlOrHost, options);
    return HOST_TIERS[tier] || HOST_TIERS.external_third_party;
  }

  function isThirdPartyUrl(pageUrl, targetUrl, options) {
    return getHostTier(pageUrl, targetUrl, options) === 'external_third_party';
  }

  function isExternalSourceList(sources, pageUrl) {
    if (!Array.isArray(sources)) return false;
    return sources.some((s) => {
      const target = (s && (s.scriptUrl && s.scriptUrl.startsWith('http') ? s.scriptUrl : s.scriptHost)) || '';
      if (target && pageUrl) {
        return getHostTier(pageUrl, target) === 'external_third_party';
      }
      if (s && s.hostTier) return s.hostTier === 'external_third_party';
      return Boolean(s && s.isThirdParty);
    });
  }

  function getEventAccessClassification(ev, pageUrl) {
    const cat = ev && ev.category ? ev.category : '';
    if (cat === 'sensitive_input' || cat === 'permissioned_api') {
      return 'Sensitive Access / Permissioned';
    }
    const hasExternalSource = isExternalSourceList(ev && ev.sources, pageUrl);
    if (cat === 'user_data') {
      if (hasExternalSource) return '3rd-Party Tracking / Storage';
      const targetHost = (ev && ev.targetHost) || '';
      if (targetHost && pageUrl && getHostTier(pageUrl, targetHost) === 'external_third_party') {
        return '3rd-Party Tracking / Storage';
      }
      return 'Sensitive Access / Permissioned';
    }
    if (cat === 'storage_cookies') {
      return hasExternalSource ? '3rd-Party Tracking / Storage' : 'First-Party / Functional Storage';
    }
    if (hasExternalSource) {
      return '3rd-Party Tracking / Storage';
    }
    if (cat === 'canvas_fingerprint' || cat === 'audio_fingerprint' || cat === 'webrtc_probe') {
      return '3rd-Party Tracking / Storage';
    }
    if (cat === 'network_beacon') {
      const targetHost = (ev && ev.targetHost) || extractHostname((ev && ev.value) || '');
      if (targetHost && pageUrl && getHostTier(pageUrl, (ev && ev.value) || targetHost) === 'external_third_party') {
        return '3rd-Party Tracking / Storage';
      }
    }
    return 'Standard Browser API';
  }

  function isValuableSignal(ev, pageUrl) {
    if (!ev) return false;
    const cat = ev.category || '';
    if (cat === 'sensitive_input' || cat === 'permissioned_api' || cat === 'user_data') return true;
    if (cat === 'canvas_fingerprint' || cat === 'audio_fingerprint' || cat === 'webrtc_probe') return true;
    if (isExternalSourceList(ev.sources, pageUrl)) return true;
    if (cat === 'network_beacon') {
      const targetHost = ev.targetHost || extractHostname(ev.value || '');
      const fullTarget = ev.value || targetHost;
      if (targetHost && pageUrl && getHostTier(pageUrl, fullTarget) === 'external_third_party') return true;
      if (ev.hasFormData && targetHost && pageUrl && getHostTier(pageUrl, targetHost) === 'external_third_party') return true;
    }
    return false;
  }

  function isSensitivePermissionApi(apiStr) {
    const api = String(apiStr || '').toLowerCase();
    return (
      api.includes('clipboard.read') ||
      api.includes('getusermedia') ||
      api.includes('getdisplaymedia') ||
      api.includes('geolocation')
    );
  }

  function getSensitivePermissionPoints(apiStr) {
    const api = String(apiStr || '').toLowerCase();
    if (api.includes('getdisplaymedia')) return 40;
    if (api.includes('getusermedia') || api.includes('clipboard.read')) return 35;
    if (api.includes('geolocation')) return 30;
    return 25;
  }

  function isRoutineLayoutOrWebGL(ev) {
    const cat = ev && ev.category;
    const api = String((ev && ev.api) || '').toLowerCase();
    if (cat === 'webgl_gpu' || cat === 'screen_locale' || cat === 'permission_probe' || cat === 'browsing_context') return true;
    if (api.includes('matchmedia') || api.includes('innerwidth') || api.includes('innerheight') || api.includes('outerwidth') || api.includes('outerheight')) {
      return true;
    }
    return false;
  }

  const RISK_THRESHOLDS = {
    lowMax: 19,
    moderateMax: 44,
    highMax: 79,
    criticalMin: 80
  };

  function computeExposureSummary(tabRecord) {
    if (!tabRecord) {
      return {
        level: 'Low',
        score: 0,
        reasons: [],
        externalThirdPartyCount: 0,
        relatedInfraCount: 0,
        trustedFunctionalCount: 0,
        adTrackerCount: 0
      };
    }

    const pageUrl = tabRecord.url || tabRecord.hostname || '';
    const events = Object.values(tabRecord.events || {}).slice().sort((a, b) =>
      String(a.key || a.api || '').localeCompare(String(b.key || b.api || ''))
    );

    // Aggregate events into deterministic buckets so arrival order / caching timing never changes the score.
    const aggregatedGroups = new Map();
    for (const ev of events) {
      if (!ev) continue;
      const apiBase = String(ev.api || '').split('(')[0].trim();
      const targetUrlOrHost = ev.value || ev.targetHost || '';
      const targetHost = ev.targetHost || extractHostname(targetUrlOrHost);
      const dedupeKey = ev.category === 'network_beacon'
        ? `network_beacon::${targetHost || apiBase}`
        : `${ev.category}::${apiBase}`;

      const fromExternal3p = isExternalSourceList(ev.sources, pageUrl);
      const externalAdScript = Array.isArray(ev.sources) && ev.sources.some((s) => s.scriptHost && isKnownAdTracker(s.scriptUrl || s.scriptHost));

      const existing = aggregatedGroups.get(dedupeKey);
      if (!existing) {
        aggregatedGroups.set(dedupeKey, {
          category: ev.category,
          api: ev.api,
          apiBase,
          value: ev.value || '',
          targetHost,
          targetUrlOrHost,
          hasFormData: Boolean(ev.hasFormData),
          fromExternal3p,
          externalAdScript
        });
      } else {
        existing.fromExternal3p = existing.fromExternal3p || fromExternal3p;
        existing.externalAdScript = existing.externalAdScript || externalAdScript;
        existing.hasFormData = existing.hasFormData || Boolean(ev.hasFormData);
        if (!existing.targetHost && targetHost) existing.targetHost = targetHost;
        if (!existing.targetUrlOrHost && targetUrlOrHost) existing.targetUrlOrHost = targetUrlOrHost;
      }
    }

    let routinePoints = 0;
    let mediumPoints = 0;
    let criticalRiskPoints = 0;

    let hasUnauthorizedFingerprinting = false;
    let hasSensitivePermission = false;
    let hasAdTrackerExfiltration = false;
    let hasHiddenCredentialRead = false;

    const fingerprintCategoriesSeen = new Set();
    const reasons = [];
    const seenReasons = new Set();

    function addReason(msg) {
      if (!seenReasons.has(msg)) {
        seenReasons.add(msg);
        reasons.push(msg);
      }
    }

    for (const ev of aggregatedGroups.values()) {
      const { apiBase, fromExternal3p, externalAdScript } = ev;

      // 1. High-sensitivity credential input reads
      if (ev.category === 'sensitive_input') {
        hasHiddenCredentialRead = true;
        criticalRiskPoints += 40;
        addReason(`Sensitive credential field read: ${ev.api}`);
        continue;
      }

      // 2. Sensitive permissioned APIs (camera, mic, screen capture, location, clipboard read)
      if (ev.category === 'permissioned_api') {
        if (isSensitivePermissionApi(ev.api)) {
          hasSensitivePermission = true;
          criticalRiskPoints += getSensitivePermissionPoints(ev.api);
          addReason(`Sensitive permission API: ${ev.api}`);
        } else {
          routinePoints += 1;
        }
        continue;
      }

      // 3. First-party / trusted SPA storage (localStorage, sessionStorage, cookies, IndexedDB)
      if (ev.category === 'storage_cookies') {
        if (fromExternal3p) {
          mediumPoints += externalAdScript ? 14 : 9;
          addReason(`External 3rd-party storage/cookie access (${apiBase})`);
        }
        // High-volume first-party / trusted CDN localStorage, IndexedDB, and session cookies incur 0 penalty.
        continue;
      }

      // 4. Active Fingerprinting Vectors (Canvas, Audio, WebRTC)
      if (ev.category === 'canvas_fingerprint' || ev.category === 'audio_fingerprint' || ev.category === 'webrtc_probe') {
        if (fromExternal3p || externalAdScript) {
          fingerprintCategoriesSeen.add(ev.category);
          hasUnauthorizedFingerprinting = true;
          criticalRiskPoints += externalAdScript ? 28 : 22;
          addReason(`Unauthorized external ${getCategoryMeta(ev.category).label.toLowerCase()}`);
        } else {
          // First-party canvas/audio (e.g., charts, avatars, WebRTC calls) is much lower risk unless multi-vector
          fingerprintCategoriesSeen.add('1p_' + ev.category);
          mediumPoints += 5;
        }
        continue;
      }

      // 5. Outbound JS network calls (fetch / XHR / sendBeacon)
      if (ev.category === 'network_beacon') {
        const targetUrlOrHost = ev.targetUrlOrHost || ev.value || ev.targetHost || '';
        const targetHost = ev.targetHost || extractHostname(targetUrlOrHost);
        const targetTier = targetHost && pageUrl ? getHostTier(pageUrl, targetUrlOrHost) : 'first_party';
        const isAdTarget = targetHost && isKnownAdTracker(targetUrlOrHost);

        if (isAdTarget) {
          if (ev.hasFormData) {
            hasAdTrackerExfiltration = true;
            criticalRiskPoints += 40;
            addReason(`Form/sensitive payload sent to ad/tracker domain (${targetHost})`);
          } else {
            mediumPoints += 12;
            addReason(`Tracking beacon sent to ${targetHost}`);
          }
        } else if (targetTier === 'external_third_party') {
          if (ev.hasFormData) {
            hasAdTrackerExfiltration = true;
            criticalRiskPoints += 32;
            addReason(`Form data sent to external 3rd-party (${targetHost})`);
          } else {
            mediumPoints += 4;
          }
        }
        // First-party, Related CDN, and Trusted Functional network calls add 0 penalty
        continue;
      }

      // 6. User-entered form submissions, pasted data, and highlighted text reads
      if (ev.category === 'user_data') {
        const targetHost = ev.targetHost || extractHostname(ev.targetUrlOrHost || '');
        const targetTier = targetHost && pageUrl ? getHostTier(pageUrl, targetHost) : 'first_party';
        if (targetTier === 'external_third_party' || fromExternal3p) {
          if (ev.hasFormData) {
            hasAdTrackerExfiltration = true;
            criticalRiskPoints += 32;
            addReason(`User form/input data accessed by external 3rd-party (${targetHost || 'script'})`);
          } else {
            mediumPoints += 10;
            addReason(`User text/input accessed by external script (${apiBase})`);
          }
        }
        continue;
      }

      // 6. Routine browser/layout/device/WebGL reads — 0 penalty for 1st-party/trusted, minimal for external
      if (fromExternal3p) {
        routinePoints += isRoutineLayoutOrWebGL(ev) ? 1 : 2;
      }
    }

    // Multi-vector 1st-party fingerprinting (Canvas + Audio + WebRTC together)
    const firstPartyFpCount = Array.from(fingerprintCategoriesSeen).filter((k) => k.startsWith('1p_')).length;
    if (firstPartyFpCount >= 3) {
      hasUnauthorizedFingerprinting = true;
      criticalRiskPoints += 30;
      addReason('Multi-vector browser fingerprinting detected (Canvas + Audio + WebRTC)');
    }

    const cappedRoutine = Math.min(8, routinePoints);
    const cappedMedium = Math.min(32, mediumPoints);

    // Inspect contacted network domains across the 4 tiers in deterministic domain order
    const allRecordedHosts = Object.values(tabRecord.thirdParties || {}).slice().sort((a, b) =>
      String(a.domain || '').localeCompare(String(b.domain || ''))
    );
    let externalTpCount = 0;
    let relatedInfraCount = 0;
    let trustedFunctionalCount = 0;
    let adTrackerCount = 0;
    let externalCookiesSentCount = 0;

    for (const hostEntry of allRecordedHosts) {
      const sampleUrl = (hostEntry.sampleUrls && hostEntry.sampleUrls[0]) || hostEntry.domain;
      const adBehavior = Boolean(hostEntry.adTracking) || isKnownAdTracker(sampleUrl) || isKnownAdTracker(hostEntry.domain);
      const tier = adBehavior
        ? 'external_third_party'
        : (hostEntry.tier || (pageUrl ? getHostTier(pageUrl, sampleUrl) : 'external_third_party'));

      if (tier === 'external_third_party') {
        externalTpCount += 1;
        if (adBehavior) adTrackerCount += 1;
        if (hostEntry.sentCookies) externalCookiesSentCount += 1;
      } else if (tier === 'trusted_functional') {
        trustedFunctionalCount += 1;
      } else if (tier === 'related_infra') {
        relatedInfraCount += 1;
      }
    }

    // Trusted functional & related CDN hosts contribute 0 penalty unless exhibiting ad-tracking.
    let tpPoints = Math.min(20, externalTpCount * 3 + externalCookiesSentCount * 2) + Math.min(28, adTrackerCount * 8);

    // Heavy ad/tracker exfiltration qualifies as high-risk exfiltration
    const heavyAdExfiltration = adTrackerCount >= 5 && externalCookiesSentCount >= 3;
    if (heavyAdExfiltration) {
      hasAdTrackerExfiltration = true;
      tpPoints = Math.min(45, tpPoints + 15);
    }

    if (adTrackerCount > 0) {
      addReason(`${adTrackerCount} known ad/tracker domain${adTrackerCount === 1 ? '' : 's'} contacted`);
    } else if (externalTpCount > 0) {
      addReason(`${externalTpCount} external 3rd-party domain${externalTpCount === 1 ? '' : 's'} contacted`);
    }

    let score = Math.min(100, cappedRoutine + cappedMedium + criticalRiskPoints + tpPoints);

    // Strictly reserve CRITICAL (80+) for unauthorized fingerprinting, sensitive permissions,
    // hidden credential reads, or data exfiltration to ad/tracker domains.
    const qualifiesForCritical =
      hasUnauthorizedFingerprinting ||
      hasSensitivePermission ||
      hasHiddenCredentialRead ||
      hasAdTrackerExfiltration;

    if (!qualifiesForCritical && score >= RISK_THRESHOLDS.criticalMin) {
      score = RISK_THRESHOLDS.highMax;
    }

    let level = 'Low';
    if (score >= RISK_THRESHOLDS.criticalMin) level = 'Critical';
    else if (score > RISK_THRESHOLDS.moderateMax) level = 'High';
    else if (score > RISK_THRESHOLDS.lowMax) level = 'Moderate';

    return {
      level,
      score,
      reasons,
      externalThirdPartyCount: externalTpCount,
      relatedInfraCount,
      trustedFunctionalCount,
      adTrackerCount
    };
  }

  function buildWebsiteDetails(tabRecord) {
    const urlStr = (tabRecord && tabRecord.url) || '';
    let protocol = 'unknown';
    let hostname = (tabRecord && tabRecord.hostname) || '';
    let path = '/';
    try {
      const u = new URL(urlStr);
      protocol = u.protocol.replace(':', '').toUpperCase();
      hostname = u.hostname.toLowerCase();
      path = u.pathname + (u.search ? u.search.slice(0, 60) : '');
    } catch (_) {}

    const baseDomain = getBaseDomain(hostname);
    const events = Object.values((tabRecord && tabRecord.events) || {});
    const silentAreas = new Set();
    const scriptHostMap = new Map();

    let firstPartyOrCdnReads = 0;
    let externalThirdPartyReads = 0;
    let sensitiveReads = 0;

    for (const ev of events) {
      const meta = getCategoryMeta(ev.category);
      if (isValuableSignal(ev, urlStr)) {
        silentAreas.add(meta.dataArea);
      }

      const srcs = Array.isArray(ev.sources) ? ev.sources : [];
      let evHasExternal = false;
      for (const src of srcs) {
        const host = src.scriptHost || (src.scriptUrl ? extractHostname(src.scriptUrl) : '') || hostname;
        if (!host) continue;
        const hostTier = src.hostTier || (hostname ? getHostTier(hostname, src.scriptUrl || host) : 'first_party');
        if (hostTier === 'external_third_party') evHasExternal = true;
        const prev = scriptHostMap.get(host) || {
          host,
          hostTier,
          isThirdParty: hostTier === 'external_third_party',
          readCount: 0
        };
        prev.readCount += 1;
        scriptHostMap.set(host, prev);
      }

      if (ev.category === 'sensitive_input' || (ev.category === 'permissioned_api' && isSensitivePermissionApi(ev.api))) {
        sensitiveReads += 1;
      } else if (ev.category !== 'network_beacon') {
        if (evHasExternal) externalThirdPartyReads += 1;
        else firstPartyOrCdnReads += 1;
      }
    }

    const hostEntries = Object.values((tabRecord && tabRecord.thirdParties) || {});
    let externalDomainCount = 0;
    let relatedInfraCount = 0;
    let trustedFunctionalCount = 0;
    for (const h of hostEntries) {
      const sampleUrl = (h.sampleUrls && h.sampleUrls[0]) || h.domain;
      const tier = h.adTracking ? 'external_third_party' : (h.tier || (hostname ? getHostTier(hostname, sampleUrl) : 'external_third_party'));
      if (tier === 'external_third_party') externalDomainCount += 1;
      else if (tier === 'trusted_functional') trustedFunctionalCount += 1;
      else if (tier === 'related_infra') relatedInfraCount += 1;
    }

    const scriptSources = Array.from(scriptHostMap.values()).sort((a, b) => b.readCount - a.readCount);
    const externalScriptCount = scriptSources.filter((s) => s.hostTier === 'external_third_party').length;
    const relatedScriptCount = scriptSources.filter((s) => s.hostTier === 'related_infra' || s.hostTier === 'trusted_functional').length;

    const summaryParts = [];
    if (firstPartyOrCdnReads > 0) {
      summaryParts.push(`First-party/CDN scripts called ${firstPartyOrCdnReads} standard browser API(s)`);
    }
    if (externalThirdPartyReads > 0) {
      summaryParts.push(`${externalScriptCount} external 3rd-party script(s) made ${externalThirdPartyReads} tracking/storage read(s)`);
    }
    if (sensitiveReads > 0) {
      summaryParts.push(`${sensitiveReads} sensitive/permissioned access call(s) occurred`);
    }
    if (externalDomainCount > 0) {
      summaryParts.push(`contacted ${externalDomainCount} external 3rd-party domain(s)`);
    }
    if (trustedFunctionalCount > 0) {
      summaryParts.push(`used ${trustedFunctionalCount} trusted functional service(s)`);
    }
    if (relatedInfraCount > 0) {
      summaryParts.push(`loaded assets from ${relatedInfraCount} related CDN host(s)`);
    }

    const plainVerdict = summaryParts.length
      ? `${summaryParts.join('; ')}.`
      : 'No high-risk tracking or external data collection observed on this page.';

    return {
      url: urlStr,
      protocol,
      isHttps: protocol === 'HTTPS',
      hostname,
      baseDomain,
      path,
      title: (tabRecord && tabRecord.title) || '',
      enteredAt: (tabRecord && tabRecord.enteredAt) || (tabRecord && tabRecord.startedAt) || 0,
      capturedFromEntry: Boolean(tabRecord && tabRecord.capturedFromEntry),
      silentAreas: Array.from(silentAreas),
      scriptSources,
      firstPartyOrCdnReads,
      externalThirdPartyReads,
      sensitiveReads,
      relatedScriptCount,
      thirdPartyScriptCount: externalScriptCount,
      relatedInfraCount,
      trustedFunctionalCount,
      thirdPartyDomainCount: externalDomainCount,
      plainVerdict
    };
  }

  const DATA_TAKEN_GROUPS = {
    sensitive: { id: 'sensitive', label: 'Personal, Form & Sensitive Data', order: 0 },
    identity: { id: 'identity', label: 'Identity, Cookies & Browser Storage', order: 1 },
    device: { id: 'device', label: 'Device, Hardware & Fingerprinting', order: 2 },
    context: { id: 'context', label: 'Browsing Context & Auto-Sent Headers', order: 3 },
    outbound: { id: 'outbound', label: 'Data Sent Over Network', order: 4 }
  };

  function describeEventForInventory(ev, pageUrl) {
    const cat = ev.category || '';
    const api = String(ev.api || '');
    const apiLower = api.toLowerCase();

    if (cat === 'sensitive_input') {
      return {
        id: `sens::${api}`,
        group: 'sensitive',
        dataName: `Hidden Credential Field Read (${api})`,
        sensitivity: 'critical'
      };
    }

    if (cat === 'permissioned_api') {
      if (apiLower.includes('geolocation')) {
        return { id: 'perm_geolocation', group: 'sensitive', dataName: 'Precise Physical Location (Geolocation)', sensitivity: 'critical' };
      }
      if (apiLower.includes('getusermedia')) {
        return { id: 'perm_camera_mic', group: 'sensitive', dataName: 'Camera & Microphone Access', sensitivity: 'critical' };
      }
      if (apiLower.includes('getdisplaymedia')) {
        return { id: 'perm_screen_capture', group: 'sensitive', dataName: 'Screen / Window Capture Access', sensitivity: 'critical' };
      }
      if (apiLower.includes('imagecapture')) {
        return { id: 'perm_image_capture', group: 'sensitive', dataName: 'Camera Photo / Frame Capture', sensitivity: 'critical' };
      }
      if (apiLower.includes('showopenfilepicker')) {
        return { id: 'perm_file_picker', group: 'sensitive', dataName: 'Local Photo / File Picker Access', sensitivity: 'high' };
      }
      if (apiLower.includes('mediarecorder') || apiLower.includes('speechrecognition')) {
        return { id: 'perm_audio_record', group: 'sensitive', dataName: 'Microphone Audio / Speech Recording', sensitivity: 'critical' };
      }
      if (apiLower.includes('credentials')) {
        return { id: 'perm_credentials', group: 'sensitive', dataName: 'Saved Password / Passkey Credential API', sensitivity: 'critical' };
      }
      if (apiLower.includes('paymentrequest')) {
        return { id: 'perm_payment', group: 'sensitive', dataName: 'Browser Payment / Billing / Shipping API', sensitivity: 'critical' };
      }
      if (apiLower.includes('contacts')) {
        return { id: 'perm_contacts', group: 'sensitive', dataName: 'Device Contacts List Access', sensitivity: 'critical' };
      }
      if (apiLower.includes('clipboard.read')) {
        return { id: 'perm_clipboard_read', group: 'sensitive', dataName: 'Clipboard Contents (Read)', sensitivity: 'critical' };
      }
      if (apiLower.includes('clipboard.write')) {
        return { id: 'perm_clipboard_write', group: 'sensitive', dataName: 'Clipboard Write Access', sensitivity: 'medium' };
      }
      return { id: `perm::${api}`, group: 'sensitive', dataName: 'Browser Notification Permission', sensitivity: 'low' };
    }

    if (cat === 'user_data') {
      if (apiLower.includes('photo') || apiLower.includes('image') || apiLower.includes('file selected') || apiLower.includes('file attached')) {
        return { id: 'user_photo_file', group: 'sensitive', dataName: 'Photos / Files Selected or Attached', sensitivity: 'high' };
      }
      if (apiLower.includes('form submit')) {
        const host = ev.targetHost || extractHostname(ev.value || '') || extractHostname(pageUrl) || 'site';
        return { id: `user_form::${host}`, group: 'sensitive', dataName: `Form Data Submitted to ${host}`, sensitivity: ev.hasFormData ? 'high' : 'medium' };
      }
      if (apiLower.includes('datatransfer')) {
        return { id: 'user_paste', group: 'sensitive', dataName: 'Pasted / Dropped Text Read by Website', sensitivity: 'high' };
      }
      return { id: 'user_selection', group: 'sensitive', dataName: 'Highlighted Text Read by Website', sensitivity: 'medium' };
    }

    if (cat === 'storage_cookies') {
      if (apiLower.includes('document.cookie (read)')) {
        return { id: 'cookie_js_read', group: 'identity', dataName: 'Website Cookies Read by Scripts', sensitivity: 'medium' };
      }
      if (apiLower.includes('document.cookie (write)')) {
        return { id: 'cookie_js_write', group: 'identity', dataName: 'Website Cookies Written by Scripts', sensitivity: 'medium' };
      }
      if (apiLower.startsWith('localstorage')) {
        return { id: 'local_storage_js', group: 'identity', dataName: 'localStorage Data Read / Written', sensitivity: 'low' };
      }
      if (apiLower.startsWith('sessionstorage')) {
        return { id: 'session_storage_js', group: 'identity', dataName: 'sessionStorage Data Read / Written', sensitivity: 'low' };
      }
      if (apiLower.includes('indexeddb')) {
        return { id: 'indexeddb_js', group: 'identity', dataName: 'IndexedDB Database Accessed', sensitivity: 'low' };
      }
      return { id: `storage::${api}`, group: 'identity', dataName: 'Browser Storage Data Accessed', sensitivity: 'low' };
    }

    if (cat === 'canvas_fingerprint') {
      return { id: 'fp_canvas', group: 'device', dataName: 'Canvas Graphics Fingerprint', sensitivity: 'high' };
    }
    if (cat === 'audio_fingerprint') {
      return { id: 'fp_audio', group: 'device', dataName: 'Audio Hardware Signal Fingerprint', sensitivity: 'high' };
    }
    if (cat === 'webrtc_probe') {
      return { id: 'fp_webrtc', group: 'device', dataName: 'WebRTC Network & Local IP / ICE Candidates', sensitivity: 'high' };
    }
    if (cat === 'webgl_gpu') {
      return { id: 'dev_gpu_webgl', group: 'device', dataName: 'Graphics Card (GPU) & WebGL Renderer', sensitivity: 'low' };
    }
    if (cat === 'fonts_media') {
      if (apiLower.includes('enumeratedevices')) {
        return { id: 'dev_media_devices', group: 'device', dataName: 'Connected Cameras, Mics & Speakers List', sensitivity: 'medium' };
      }
      return { id: 'dev_fonts', group: 'device', dataName: 'Installed System Fonts', sensitivity: 'low' };
    }
    if (cat === 'device_hardware') {
      if (apiLower.includes('useragentdata')) {
        return { id: 'dev_uadata', group: 'device', dataName: 'Browser & OS Client Hints (userAgentData)', sensitivity: 'low' };
      }
      if (apiLower.includes('useragent') || apiLower.includes('navigator.vendor')) {
        return { id: 'dev_ua', group: 'device', dataName: 'Browser & OS Identity (User-Agent)', sensitivity: 'low' };
      }
      if (apiLower.includes('platform') || apiLower.includes('oscpu')) {
        return { id: 'dev_platform', group: 'device', dataName: 'Operating System & Platform', sensitivity: 'low' };
      }
      if (apiLower.includes('hardwareconcurrency')) {
        return { id: 'dev_cpu', group: 'device', dataName: 'CPU Core Count', sensitivity: 'low' };
      }
      if (apiLower.includes('devicememory')) {
        return { id: 'dev_ram', group: 'device', dataName: 'Device RAM Capacity', sensitivity: 'low' };
      }
      if (apiLower.includes('maxtouchpoints')) {
        return { id: 'dev_touch', group: 'device', dataName: 'Touchscreen Support', sensitivity: 'low' };
      }
      if (apiLower.includes('connection.')) {
        return { id: 'dev_network_info', group: 'device', dataName: 'Network Speed & Connection Type', sensitivity: 'low' };
      }
      if (apiLower.includes('getbattery')) {
        return { id: 'dev_battery', group: 'device', dataName: 'Battery Level & Charging Status', sensitivity: 'medium' };
      }
      if (apiLower.includes('getgamepads')) {
        return { id: 'dev_gamepads', group: 'device', dataName: 'Connected Gamepads / Controllers', sensitivity: 'low' };
      }
      if (apiLower.includes('storage.estimate')) {
        return { id: 'dev_disk', group: 'device', dataName: 'Available Disk / Storage Quota', sensitivity: 'low' };
      }
      if (apiLower.includes('sensor')) {
        return { id: 'dev_sensors', group: 'device', dataName: 'Device Motion & Orientation Sensors', sensitivity: 'medium' };
      }
      if (apiLower.includes('webdriver')) {
        return { id: 'dev_webdriver', group: 'device', dataName: 'Automation / Bot Check Flag (webdriver)', sensitivity: 'low' };
      }
      if (apiLower.includes('plugins') || apiLower.includes('mimetypes')) {
        return { id: 'dev_plugins', group: 'device', dataName: 'Browser Plugins & MIME Types', sensitivity: 'low' };
      }
      return { id: 'dev_browser_flags', group: 'device', dataName: 'Browser Privacy & Feature Flags', sensitivity: 'low' };
    }
    if (cat === 'screen_locale') {
      if (apiLower.startsWith('screen.')) {
        return { id: 'loc_screen', group: 'device', dataName: 'Monitor Screen Resolution & Color Depth', sensitivity: 'low' };
      }
      if (apiLower.includes('innerwidth') || apiLower.includes('innerheight') || apiLower.includes('outerwidth') || apiLower.includes('outerheight') || apiLower.includes('devicepixelratio')) {
        return { id: 'loc_viewport', group: 'device', dataName: 'Browser Window Size & Pixel Ratio', sensitivity: 'low' };
      }
      if (apiLower.includes('language')) {
        return { id: 'loc_language', group: 'device', dataName: 'Preferred Browser Language(s)', sensitivity: 'low' };
      }
      return { id: 'loc_timezone', group: 'device', dataName: 'Exact Timezone, Locale & UTC Offset', sensitivity: 'low' };
    }
    if (cat === 'browsing_context') {
      if (apiLower.includes('referrer')) {
        return { id: 'ctx_referrer', group: 'context', dataName: 'Previous Page Visited (Referrer)', sensitivity: 'low' };
      }
      if (apiLower.includes('history.length')) {
        return { id: 'ctx_history', group: 'context', dataName: 'Tab Browsing History Count', sensitivity: 'low' };
      }
      if (apiLower.includes('window.name')) {
        return { id: 'ctx_windowname', group: 'context', dataName: 'Cross-Page Window Name', sensitivity: 'low' };
      }
      return { id: 'ctx_preferences', group: 'context', dataName: 'OS Theme & Accessibility Preferences', sensitivity: 'low' };
    }
    if (cat === 'permission_probe') {
      return { id: 'ctx_perm_probe', group: 'context', dataName: 'Permission Status Checks', sensitivity: 'low' };
    }
    if (cat === 'network_beacon') {
      const targetHost = ev.targetHost || extractHostname(ev.value || '') || 'server';
      const tier = pageUrl ? getHostTier(pageUrl, ev.value || targetHost) : 'first_party';
      const hasBody = Boolean(ev.hasFormData) || Boolean(ev.detail && (ev.detail.includes('Body:') || ev.detail.includes('Payload:')));
      if (!hasBody && tier !== 'external_third_party') {
        return null;
      }
      return {
        id: `net::${targetHost}`,
        group: 'outbound',
        dataName: tier === 'external_third_party'
          ? `Data / Beacon Sent to External 3rd-Party (${targetHost})`
          : `Payload Sent to ${targetHost}`,
        sensitivity: ev.hasFormData && tier === 'external_third_party' ? 'critical' : tier === 'external_third_party' ? 'medium' : 'low'
      };
    }

    return {
      id: `other::${cat}::${api}`,
      group: 'context',
      dataName: api || getCategoryMeta(cat).label,
      sensitivity: 'low'
    };
  }

  function formatInventoryValueEntry(ev) {
    const val = ev.value !== undefined && ev.value !== null ? String(ev.value) : '';
    const shortApi = String(ev.api || '').split('(')[0].trim();
    if (ev.category === 'network_beacon') {
      return ev.detail ? `${val} — ${ev.detail}` : val;
    }
    if (ev.category === 'storage_cookies') {
      const action = String(ev.api || '');
      return val ? `${action}: ${val}` : action;
    }
    if (ev.category === 'screen_locale' || ev.category === 'device_hardware' || ev.category === 'webgl_gpu' || ev.category === 'browsing_context') {
      return val ? `${shortApi} = ${val}` : shortApi;
    }
    return ev.detail ? (val ? `${val} (${ev.detail})` : ev.detail) : (val || shortApi);
  }

  function buildDataTakenInventory(report) {
    const rec = (report && report.record) ? report.record : (report || {});
    const pageUrl = rec.url || rec.hostname || '';
    const liveCookies = Array.isArray(report && report.liveCookies) ? report.liveCookies : [];
    const storageSnapshot = (report && report.storageSnapshot) || null;

    const itemMap = new Map();

    function upsertItem(spec, patch) {
      if (!spec || !spec.id) return;
      const groupMeta = DATA_TAKEN_GROUPS[spec.group] || DATA_TAKEN_GROUPS.context;
      let entry = itemMap.get(spec.id);
      if (!entry) {
        entry = {
          id: spec.id,
          group: spec.group,
          groupLabel: groupMeta.label,
          groupOrder: groupMeta.order,
          dataName: spec.dataName,
          sensitivity: spec.sensitivity || 'low',
          accessClass: patch.accessClass || 'Standard Browser API',
          values: [],
          howTaken: [],
          takenBy: [],
          sentTo: [],
          count: 0,
          firstSeen: patch.firstSeen || 0,
          firstOffsetMs: typeof patch.firstOffsetMs === 'number' ? patch.firstOffsetMs : 0
        };
        itemMap.set(spec.id, entry);
      }

      const sevRank = { critical: 0, high: 1, medium: 2, low: 3 };
      if ((sevRank[spec.sensitivity] ?? 3) < (sevRank[entry.sensitivity] ?? 3)) {
        entry.sensitivity = spec.sensitivity;
      }
      if (patch.accessClass === 'Sensitive Access / Permissioned') {
        entry.accessClass = 'Sensitive Access / Permissioned';
      } else if (patch.accessClass === '3rd-Party Tracking / Storage' && entry.accessClass !== 'Sensitive Access / Permissioned') {
        entry.accessClass = '3rd-Party Tracking / Storage';
      }

      entry.count += patch.count || 1;
      if (patch.firstSeen && (!entry.firstSeen || patch.firstSeen < entry.firstSeen)) {
        entry.firstSeen = patch.firstSeen;
        entry.firstOffsetMs = typeof patch.firstOffsetMs === 'number' ? patch.firstOffsetMs : entry.firstOffsetMs;
      }

      if (patch.value) {
        const cleanVal = String(patch.value).trim();
        if (cleanVal && !entry.values.includes(cleanVal) && entry.values.length < 12) {
          entry.values.push(cleanVal);
        }
      }
      if (patch.how && !entry.howTaken.includes(patch.how) && entry.howTaken.length < 10) {
        entry.howTaken.push(patch.how);
      }
      if (Array.isArray(patch.actors)) {
        for (const actor of patch.actors) {
          if (!actor) continue;
          const dup = entry.takenBy.some((a) => a.host === actor.host && a.tier === actor.tier);
          if (!dup && entry.takenBy.length < 8) entry.takenBy.push(actor);
        }
      }
      if (Array.isArray(patch.sentTo)) {
        for (const h of patch.sentTo) {
          if (h && !entry.sentTo.includes(h) && entry.sentTo.length < 10) {
            entry.sentTo.push(h);
          }
        }
      }
    }

    // 1. JavaScript APIs & DOM/User events observed on the page
    const events = Object.values(rec.events || {}).slice().sort((a, b) => (a.firstSeen || 0) - (b.firstSeen || 0));
    for (const ev of events) {
      if (!ev) continue;
      const spec = describeEventForInventory(ev, pageUrl);
      if (!spec) continue;
      const accessClass = getEventAccessClassification(ev, pageUrl);
      const actors = (ev.sources || []).map((s) => {
        const host = s.scriptHost || (s.scriptUrl ? extractHostname(s.scriptUrl) : '') || extractHostname(pageUrl) || 'page';
        const tier = s.hostTier || (pageUrl ? getHostTier(pageUrl, s.scriptUrl || host) : 'first_party');
        return { host, tier };
      });
      const hasExternal = actors.some((a) => a.tier === 'external_third_party');
      if (hasExternal && spec.sensitivity === 'low') {
        spec.sensitivity = 'medium';
      }
      const sentTo = ev.targetHost ? [ev.targetHost] : [];

      upsertItem(spec, {
        value: formatInventoryValueEntry(ev),
        how: ev.api,
        actors,
        sentTo,
        accessClass,
        count: ev.count || 1,
        firstSeen: ev.firstSeen || 0,
        firstOffsetMs: ev.firstOffsetMs || 0
      });
    }

    // 2. Automatic HTTP headers sent by browser
    for (const h of Object.values(rec.autoHeaders || {})) {
      if (!h || !h.name) continue;
      const lname = String(h.name).toLowerCase();
      let spec;
      if (lname === 'cookie') {
        spec = { id: 'hdr_cookie', group: 'identity', dataName: 'Cookies Sent Automatically in HTTP Headers', sensitivity: 'medium' };
      } else if (lname === 'user-agent') {
        spec = { id: 'hdr_ua', group: 'context', dataName: 'Browser & OS Sent Automatically (HTTP User-Agent)', sensitivity: 'low' };
      } else if (lname === 'accept-language') {
        spec = { id: 'hdr_lang', group: 'context', dataName: 'Language Preference Sent Automatically (Accept-Language)', sensitivity: 'low' };
      } else if (lname === 'referer') {
        spec = { id: 'hdr_referer', group: 'context', dataName: 'Previous Page URL Sent Automatically (HTTP Referer)', sensitivity: 'low' };
      } else if (lname.startsWith('sec-ch-ua')) {
        spec = { id: 'hdr_chua', group: 'context', dataName: 'Device & OS Client Hints Sent Automatically (Sec-CH-UA)', sensitivity: 'low' };
      } else {
        spec = { id: `hdr::${lname}`, group: 'context', dataName: `HTTP Header Metadata Sent (${h.name})`, sensitivity: 'low' };
      }
      const sentTo = Array.isArray(h.sentToHosts) ? h.sentToHosts : [];
      const hasExternalRecipient = sentTo.some((host) => pageUrl && getHostTier(pageUrl, host) === 'external_third_party');
      upsertItem(spec, {
        value: `${h.name}: ${h.value}`,
        how: `HTTP Header (${h.name})`,
        actors: [{ host: extractHostname(pageUrl) || 'Browser', tier: 'first_party' }],
        sentTo,
        accessClass: hasExternalRecipient ? '3rd-Party Tracking / Storage' : 'Automatic HTTP Header',
        count: h.count || 1,
        firstSeen: h.firstSeen || 0,
        firstOffsetMs: h.offsetMs || 0
      });
    }

    // 3. Stored Cookies snapshot (including HttpOnly)
    if (liveCookies.length > 0) {
      const httpOnlyCount = liveCookies.filter((c) => c.httpOnly).length;
      const previews = liveCookies.slice(0, 8).map((c) => `${c.name}=${c.valuePreview || ''}`).join(' | ');
      const suffix = liveCookies.length > 8 ? ` (+${liveCookies.length - 8} more)` : '';
      upsertItem(
        {
          id: 'stored_cookies_live',
          group: 'identity',
          dataName: `Stored Cookies Held for This Site (${liveCookies.length} total, ${httpOnlyCount} HttpOnly)`,
          sensitivity: liveCookies.length > 0 ? 'medium' : 'low'
        },
        {
          value: previews + suffix,
          how: 'Browser Cookie Store',
          actors: [{ host: extractHostname(pageUrl) || 'site', tier: 'first_party' }],
          sentTo: Array.from(new Set(liveCookies.map((c) => c.domain).filter(Boolean))),
          accessClass: 'First-Party / Functional Storage',
          count: liveCookies.length
        }
      );
    }

    // 4. Cookies set via Set-Cookie response headers
    const cookiesSet = Object.values(rec.cookiesSet || {});
    if (cookiesSet.length > 0) {
      const thirdPartySet = cookiesSet.filter((c) => c.thirdParty);
      const preview = cookiesSet.slice(0, 8).map((c) => `${c.name} (${c.host})`).join(', ');
      const suffix = cookiesSet.length > 8 ? ` (+${cookiesSet.length - 8} more)` : '';
      upsertItem(
        {
          id: 'hdr_set_cookie',
          group: 'identity',
          dataName: `Cookies Written by Server Responses (${cookiesSet.length})`,
          sensitivity: thirdPartySet.length > 0 ? 'high' : 'medium'
        },
        {
          value: preview + suffix,
          how: 'HTTP Set-Cookie Header',
          actors: cookiesSet.slice(0, 5).map((c) => ({
            host: c.host,
            tier: c.thirdParty ? 'external_third_party' : 'first_party'
          })),
          accessClass: thirdPartySet.length > 0 ? '3rd-Party Tracking / Storage' : 'First-Party / Functional Storage',
          count: cookiesSet.length
        }
      );
    }

    // 5. Persisted localStorage & sessionStorage snapshot
    if (storageSnapshot && Array.isArray(storageSnapshot.localStorage) && storageSnapshot.localStorage.length > 0) {
      const items = storageSnapshot.localStorage;
      const preview = items.slice(0, 8).map((i) => `${i.key}=${i.valuePreview}`).join(' | ');
      const suffix = items.length > 8 ? ` (+${items.length - 8} more)` : '';
      upsertItem(
        {
          id: 'stored_local_snapshot',
          group: 'identity',
          dataName: `Persisted localStorage Keys (${items.length})`,
          sensitivity: 'low'
        },
        {
          value: preview + suffix,
          how: 'window.localStorage',
          actors: [{ host: extractHostname(pageUrl) || 'site', tier: 'first_party' }],
          accessClass: 'First-Party / Functional Storage',
          count: items.length
        }
      );
    }

    if (storageSnapshot && Array.isArray(storageSnapshot.sessionStorage) && storageSnapshot.sessionStorage.length > 0) {
      const items = storageSnapshot.sessionStorage;
      const preview = items.slice(0, 8).map((i) => `${i.key}=${i.valuePreview}`).join(' | ');
      const suffix = items.length > 8 ? ` (+${items.length - 8} more)` : '';
      upsertItem(
        {
          id: 'stored_session_snapshot',
          group: 'identity',
          dataName: `Session Storage Keys (${items.length})`,
          sensitivity: 'low'
        },
        {
          value: preview + suffix,
          how: 'window.sessionStorage',
          actors: [{ host: extractHostname(pageUrl) || 'site', tier: 'first_party' }],
          accessClass: 'First-Party / Functional Storage',
          count: items.length
        }
      );
    }

    const sevRank = { critical: 0, high: 1, medium: 2, low: 3 };
    const items = Array.from(itemMap.values()).map((it) => ({
      ...it,
      valueSummary: it.values.join(' | ')
    }));

    items.sort((a, b) => {
      if (a.groupOrder !== b.groupOrder) return a.groupOrder - b.groupOrder;
      const sa = sevRank[a.sensitivity] ?? 3;
      const sb = sevRank[b.sensitivity] ?? 3;
      if (sa !== sb) return sa - sb;
      return (a.firstSeen || 0) - (b.firstSeen || 0);
    });

    return {
      totalItems: items.length,
      sensitiveCount: items.filter((i) => i.sensitivity === 'critical' || i.sensitivity === 'high').length,
      thirdPartyCount: items.filter((i) => i.accessClass === '3rd-Party Tracking / Storage').length,
      items
    };
  }

  const IP_LOOKUP_RE = /(ipify\.org|ipinfo\.io|ip-api\.com|ipapi\.co|ipgeolocation\.io|ipstack\.com|ipdata\.co|icanhazip\.com|ifconfig\.me|whatismyip|checkip|whatsmyip|myip|client-ip)/i;
  const GEO_LOOKUP_RE = /(geoip|maxmind|db-ip|bigdatacloud|freegeoip|geolocation-db|ipinfo\.io|ip-api\.com|ipapi\.co|ipgeolocation\.io|ipstack\.com)/i;
  const PERSONAL_DETAIL_RE = /(email|e-mail|name|first.?name|last.?name|full.?name|phone|mobile|tel\(|tel=|address|street|city|postal|zip|birth|dob|gender|age|country)/i;
  const CREDENTIAL_PAYMENT_RE = /(pass|pwd|secret|token|card|cc-|cvv|cvc|ssn|pin|otp|credit|billing)/i;

  function buildPrivacyChecklist(report) {
    const rec = (report && report.record) ? report.record : (report || {});
    const pageUrl = rec.url || rec.hostname || '';
    const hostname = rec.hostname || extractHostname(pageUrl);
    const events = Object.values(rec.events || {});
    const thirdParties = Object.values(rec.thirdParties || {});
    const autoHeaders = Object.values(rec.autoHeaders || {});
    const cookiesSet = Object.values(rec.cookiesSet || {});
    const liveCookies = Array.isArray(report && report.liveCookies) ? report.liveCookies : [];
    const storageSnap = (report && report.storageSnapshot) || null;

    const extHosts = thirdParties.filter((h) => {
      const sampleUrl = (h.sampleUrls && h.sampleUrls[0]) || h.domain;
      return h.adTracking || (pageUrl ? getHostTier(pageUrl, sampleUrl) === 'external_third_party' : true);
    });

    const ipLookupHosts = thirdParties.filter((h) =>
      IP_LOOKUP_RE.test(h.domain || '') || (h.sampleUrls || []).some((u) => IP_LOOKUP_RE.test(u))
    );
    const ipLookupEvents = events.filter((ev) =>
      ev.category === 'network_beacon' && (IP_LOOKUP_RE.test(ev.targetHost || '') || IP_LOOKUP_RE.test(ev.value || ''))
    );
    const webrtcEvents = events.filter((ev) => ev.category === 'webrtc_probe');

    // 1. IP Address
    let ipItem;
    if (webrtcEvents.length > 0 || ipLookupHosts.length > 0 || ipLookupEvents.length > 0) {
      const evidence = [];
      for (const w of webrtcEvents) evidence.push(`${w.api}: ${w.value || 'ICE probe'}`);
      for (const h of ipLookupHosts) evidence.push(`IP lookup host contacted: ${h.domain}`);
      for (const e of ipLookupEvents) evidence.push(`${e.api}: ${e.value}`);
      ipItem = {
        id: 'ip_address',
        tag: 'IP',
        title: 'IP Address',
        status: 'taken',
        statusLabel: 'Actively Probed',
        summary: `Active IP/WebRTC probing detected (${evidence.length} signal). Remote servers also receive your network IP on connection.`,
        evidence: evidence.slice(0, 5),
        recipients: [hostname, ...extHosts.map((h) => h.domain)].filter(Boolean).slice(0, 6)
      };
    } else if (hostname || thirdParties.length > 0) {
      const connectedCount = (hostname ? 1 : 0) + thirdParties.length;
      ipItem = {
        id: 'ip_address',
        tag: 'IP',
        title: 'IP Address',
        status: 'connection',
        statusLabel: 'Connection-Level',
        summary: `No WebRTC or IP-lookup script detected. However, ${hostname || 'this site'}${extHosts.length ? ` and ${extHosts.length} external 3rd-party host(s)` : ''} inherently see your network IP at the transport layer.`,
        evidence: [`${connectedCount} server host(s) opened a network connection`],
        recipients: [hostname, ...extHosts.map((h) => h.domain)].filter(Boolean).slice(0, 6)
      };
    } else {
      ipItem = {
        id: 'ip_address',
        tag: 'IP',
        title: 'IP Address',
        status: 'not_detected',
        statusLabel: 'Not Detected',
        summary: 'No active website connection or IP probing observed yet.',
        evidence: [],
        recipients: []
      };
    }

    // 2. Physical Location & Timezone
    const geoEvents = events.filter((ev) =>
      ev.category === 'permissioned_api' && String(ev.api || '').toLowerCase().includes('geolocation')
    );
    const geoLookupHosts = thirdParties.filter((h) =>
      GEO_LOOKUP_RE.test(h.domain || '') || (h.sampleUrls || []).some((u) => GEO_LOOKUP_RE.test(u))
    );
    const tzEvents = events.filter((ev) =>
      ev.category === 'screen_locale' && (
        String(ev.api || '').toLowerCase().includes('datetimeformat') ||
        String(ev.api || '').toLowerCase().includes('timezone') ||
        String(ev.api || '').toLowerCase().includes('language')
      )
    );
    let locationItem;
    if (geoEvents.length > 0) {
      locationItem = {
        id: 'location',
        tag: 'LOC',
        title: 'Location',
        status: 'taken',
        statusLabel: 'Precise GPS Requested',
        summary: 'Site called the browser Geolocation API to request your exact physical coordinates.',
        evidence: geoEvents.map((e) => `${e.api}: ${e.value}`).slice(0, 4),
        recipients: [hostname].filter(Boolean)
      };
    } else if (geoLookupHosts.length > 0) {
      locationItem = {
        id: 'location',
        tag: 'LOC',
        title: 'Location',
        status: 'taken',
        statusLabel: 'IP-Location Probed',
        summary: 'Site contacted an IP geolocation service to estimate your city/region from your IP.',
        evidence: geoLookupHosts.map((h) => `Geo-IP domain: ${h.domain}`).slice(0, 4),
        recipients: geoLookupHosts.map((h) => h.domain).slice(0, 5)
      };
    } else if (tzEvents.length > 0) {
      locationItem = {
        id: 'location',
        tag: 'LOC',
        title: 'Location',
        status: 'inferred',
        statusLabel: 'Timezone / Region Only',
        summary: 'Exact GPS was NOT requested. Site read your timezone/language, which narrows down your general region.',
        evidence: tzEvents.map((e) => `${e.api}: ${e.value}`).slice(0, 4),
        recipients: [hostname].filter(Boolean)
      };
    } else {
      locationItem = {
        id: 'location',
        tag: 'LOC',
        title: 'Location',
        status: 'not_detected',
        statusLabel: 'Not Detected',
        summary: 'No GPS geolocation, Geo-IP lookup, or timezone read observed.',
        evidence: [],
        recipients: []
      };
    }

    // 3. Photos & File Uploads
    const photoFileEvents = events.filter((ev) => {
      const apiLower = String(ev.api || '').toLowerCase();
      if (ev.category === 'user_data' && (apiLower.includes('photo') || apiLower.includes('image') || apiLower.includes('file'))) {
        return true;
      }
      if (ev.category === 'permissioned_api' && (apiLower.includes('imagecapture') || apiLower.includes('showopenfilepicker') || apiLower.includes('getdisplaymedia'))) {
        return true;
      }
      if (ev.category === 'permissioned_api' && apiLower.includes('getusermedia') && String(ev.value || '').toLowerCase().includes('video')) {
        return true;
      }
      return false;
    });
    const photosItem = photoFileEvents.length > 0
      ? {
          id: 'photos_files',
          tag: 'PHOTO',
          title: 'Photos & Files',
          status: 'taken',
          statusLabel: 'Accessed / Uploaded',
          summary: 'Site accessed selected photo/file input, camera snapshot, or file picker.',
          evidence: photoFileEvents.map((e) => `${e.api}: ${e.value}`).slice(0, 4),
          recipients: [hostname].filter(Boolean)
        }
      : {
          id: 'photos_files',
          tag: 'PHOTO',
          title: 'Photos & Files',
          status: 'not_detected',
          statusLabel: 'Not Detected',
          summary: 'No photo upload, file picker, or camera image capture observed.',
          evidence: [],
          recipients: []
        };

    // 4. Personal Details (Name, Email, Phone, Address, Forms)
    const personalEvents = events.filter((ev) => {
      const apiLower = String(ev.api || '').toLowerCase();
      const combined = `${ev.api || ''} ${ev.value || ''} ${ev.detail || ''}`;
      if (ev.category === 'user_data' && (apiLower.includes('form submit') || apiLower.includes('selection'))) {
        return true;
      }
      if (ev.category === 'sensitive_input' && (apiLower.includes('email') || apiLower.includes('personal'))) {
        return true;
      }
      if (ev.category === 'network_beacon' && (ev.hasFormData || PERSONAL_DETAIL_RE.test(combined))) {
        return true;
      }
      return false;
    });
    const personalItem = personalEvents.length > 0
      ? {
          id: 'personal_details',
          tag: 'INFO',
          title: 'Personal Details',
          status: 'taken',
          statusLabel: 'Submitted / Read',
          summary: 'Personal form fields, email/phone/address inputs, or highlighted text were read or submitted.',
          evidence: personalEvents.map((e) => `${e.api}: ${e.detail || e.value}`).slice(0, 4),
          recipients: Array.from(new Set(personalEvents.map((e) => e.targetHost).filter(Boolean))).slice(0, 5)
        }
      : {
          id: 'personal_details',
          tag: 'INFO',
          title: 'Personal Details',
          status: 'not_detected',
          statusLabel: 'Not Detected',
          summary: 'No personal info form submission or hidden personal field reads observed.',
          evidence: [],
          recipients: []
        };

    // 5. Passwords, Credentials & Payment Info
    const credEvents = events.filter((ev) => {
      const apiLower = String(ev.api || '').toLowerCase();
      const combined = `${ev.api || ''} ${ev.value || ''} ${ev.detail || ''}`;
      if (ev.category === 'sensitive_input' && CREDENTIAL_PAYMENT_RE.test(combined)) return true;
      if (ev.category === 'permissioned_api' && (apiLower.includes('credentials') || apiLower.includes('paymentrequest'))) return true;
      if (ev.category === 'user_data' && apiLower.includes('form submit') && CREDENTIAL_PAYMENT_RE.test(combined)) return true;
      return false;
    });
    const credItem = credEvents.length > 0
      ? {
          id: 'credentials',
          tag: 'CRED',
          title: 'Passwords & Payments',
          status: 'taken',
          statusLabel: 'Accessed / Submitted',
          summary: 'Password/credential input, passkey API, or payment request was accessed (secrets remain redacted).',
          evidence: credEvents.map((e) => `${e.api}: ${e.detail || e.value}`).slice(0, 4),
          recipients: Array.from(new Set(credEvents.map((e) => e.targetHost).filter(Boolean))).slice(0, 5)
        }
      : {
          id: 'credentials',
          tag: 'CRED',
          title: 'Passwords & Payments',
          status: 'not_detected',
          statusLabel: 'Not Detected',
          summary: 'No password field read, credential API, or payment request observed.',
          evidence: [],
          recipients: []
        };

    // 6. Camera, Microphone & Audio Recording
    const mediaStreamEvents = events.filter((ev) => {
      const apiLower = String(ev.api || '').toLowerCase();
      return ev.category === 'permissioned_api' && (
        apiLower.includes('getusermedia') ||
        apiLower.includes('getdisplaymedia') ||
        apiLower.includes('mediarecorder') ||
        apiLower.includes('speechrecognition')
      );
    });
    const enumEvents = events.filter((ev) =>
      ev.category === 'fonts_media' && String(ev.api || '').toLowerCase().includes('enumeratedevices')
    );
    let camMicItem;
    if (mediaStreamEvents.length > 0) {
      camMicItem = {
        id: 'camera_mic',
        tag: 'MIC/CAM',
        title: 'Camera & Microphone',
        status: 'taken',
        statusLabel: 'Stream Requested',
        summary: 'Site requested live camera, microphone, screen recording, or speech input.',
        evidence: mediaStreamEvents.map((e) => `${e.api}: ${e.value}`).slice(0, 4),
        recipients: [hostname].filter(Boolean)
      };
    } else if (enumEvents.length > 0) {
      camMicItem = {
        id: 'camera_mic',
        tag: 'MIC/CAM',
        title: 'Camera & Microphone',
        status: 'inferred',
        statusLabel: 'Device List Only',
        summary: 'No camera/mic stream opened, but site listed your connected audio/video devices.',
        evidence: enumEvents.map((e) => `${e.api}: ${e.value}`).slice(0, 3),
        recipients: [hostname].filter(Boolean)
      };
    } else {
      camMicItem = {
        id: 'camera_mic',
        tag: 'MIC/CAM',
        title: 'Camera & Microphone',
        status: 'not_detected',
        statusLabel: 'Not Detected',
        summary: 'No camera, microphone, or media device list access observed.',
        evidence: [],
        recipients: []
      };
    }

    // 7. Clipboard & Pasted Text
    const clipReadEvents = events.filter((ev) => {
      const apiLower = String(ev.api || '').toLowerCase();
      return (ev.category === 'permissioned_api' && apiLower.includes('clipboard.read')) ||
        (ev.category === 'user_data' && apiLower.includes('datatransfer'));
    });
    const clipWriteEvents = events.filter((ev) =>
      ev.category === 'permissioned_api' && String(ev.api || '').toLowerCase().includes('clipboard.write')
    );
    let clipItem;
    if (clipReadEvents.length > 0) {
      clipItem = {
        id: 'clipboard',
        tag: 'CLIP',
        title: 'Clipboard & Pasted Text',
        status: 'taken',
        statusLabel: 'Read / Pasted',
        summary: 'Site read your clipboard contents or intercepted pasted text.',
        evidence: clipReadEvents.map((e) => `${e.api}: ${e.value}`).slice(0, 4),
        recipients: [hostname].filter(Boolean)
      };
    } else if (clipWriteEvents.length > 0) {
      clipItem = {
        id: 'clipboard',
        tag: 'CLIP',
        title: 'Clipboard & Pasted Text',
        status: 'inferred',
        statusLabel: 'Write Only',
        summary: 'Site wrote text to your clipboard (did not read clipboard).',
        evidence: clipWriteEvents.map((e) => `${e.api}: ${e.value}`).slice(0, 3),
        recipients: []
      };
    } else {
      clipItem = {
        id: 'clipboard',
        tag: 'CLIP',
        title: 'Clipboard & Pasted Text',
        status: 'not_detected',
        statusLabel: 'Not Detected',
        summary: 'No clipboard read or paste interception observed.',
        evidence: [],
        recipients: []
      };
    }

    // 8. Contacts List
    const contactsEvents = events.filter((ev) =>
      ev.category === 'permissioned_api' && String(ev.api || '').toLowerCase().includes('contacts')
    );
    const contactsItem = contactsEvents.length > 0
      ? {
          id: 'contacts',
          tag: 'ADDR',
          title: 'Contacts List',
          status: 'taken',
          statusLabel: 'Requested',
          summary: 'Site called the browser Contacts Picker API.',
          evidence: contactsEvents.map((e) => `${e.api}: ${e.value}`).slice(0, 3),
          recipients: [hostname].filter(Boolean)
        }
      : {
          id: 'contacts',
          tag: 'ADDR',
          title: 'Contacts List',
          status: 'not_detected',
          statusLabel: 'Not Detected',
          summary: 'No access to your device contacts observed.',
          evidence: [],
          recipients: []
        };

    // 9. Cookies & Tracking Storage
    const storageEvents = events.filter((ev) => ev.category === 'storage_cookies');
    const extStorageEvents = storageEvents.filter((ev) => isExternalSourceList(ev.sources, pageUrl));
    const thirdPartyCookiesSet = cookiesSet.filter((c) => c.thirdParty);
    const hasCookieHeader = autoHeaders.some((h) => String(h.name || '').toLowerCase() === 'cookie');
    const localSnapCount = storageSnap && Array.isArray(storageSnap.localStorage) ? storageSnap.localStorage.length : 0;
    const sessSnapCount = storageSnap && Array.isArray(storageSnap.sessionStorage) ? storageSnap.sessionStorage.length : 0;
    let cookieItem;
    if (extStorageEvents.length > 0 || thirdPartyCookiesSet.length > 0) {
      cookieItem = {
        id: 'tracking_cookies',
        tag: 'COOK',
        title: 'Cookies & Tracking IDs',
        status: 'taken',
        statusLabel: '3rd-Party + Local',
        summary: `External 3rd-party cookie/storage tracking detected (${liveCookies.length} stored cookies, ${thirdPartyCookiesSet.length} 3rd-party Set-Cookie).`,
        evidence: [
          ...extStorageEvents.map((e) => `${e.api}: ${e.value}`),
          ...thirdPartyCookiesSet.map((c) => `3rd-party Set-Cookie: ${c.name} (${c.host})`)
        ].slice(0, 4),
        recipients: Array.from(new Set(thirdPartyCookiesSet.map((c) => c.host))).slice(0, 5)
      };
    } else if (liveCookies.length > 0 || storageEvents.length > 0 || hasCookieHeader || localSnapCount > 0 || sessSnapCount > 0) {
      cookieItem = {
        id: 'tracking_cookies',
        tag: 'COOK',
        title: 'Cookies & Tracking IDs',
        status: 'inferred',
        statusLabel: 'First-Party / Local',
        summary: `${liveCookies.length} stored cookie(s), ${localSnapCount} localStorage & ${sessSnapCount} sessionStorage key(s) held by site.`,
        evidence: [
          liveCookies.length ? `Cookies: ${liveCookies.slice(0, 5).map((c) => c.name).join(', ')}` : '',
          storageEvents.length ? `${storageEvents.length} storage/cookie API operation(s)` : ''
        ].filter(Boolean),
        recipients: [hostname].filter(Boolean)
      };
    } else {
      cookieItem = {
        id: 'tracking_cookies',
        tag: 'COOK',
        title: 'Cookies & Tracking IDs',
        status: 'not_detected',
        statusLabel: 'Not Detected',
        summary: 'No cookies or browser storage reads/writes observed.',
        evidence: [],
        recipients: []
      };
    }

    // 10. Device & Browser Fingerprint
    const fpActiveEvents = events.filter((ev) => ev.category === 'canvas_fingerprint' || ev.category === 'audio_fingerprint');
    const devReadEvents = events.filter((ev) => ev.category === 'device_hardware' || ev.category === 'webgl_gpu' || ev.category === 'fonts_media');
    let fpItem;
    if (fpActiveEvents.length > 0) {
      fpItem = {
        id: 'fingerprint',
        tag: 'FP',
        title: 'Device & Browser Fingerprint',
        status: 'taken',
        statusLabel: 'Canvas / Audio FP',
        summary: 'Active canvas or audio fingerprinting signals extracted alongside device characteristics.',
        evidence: fpActiveEvents.map((e) => `${e.api}: ${e.value}`).slice(0, 4),
        recipients: extHosts.map((h) => h.domain).slice(0, 5)
      };
    } else if (devReadEvents.length > 0) {
      fpItem = {
        id: 'fingerprint',
        tag: 'FP',
        title: 'Device & Browser Fingerprint',
        status: 'inferred',
        statusLabel: 'Device Info Read',
        summary: `Site read ${devReadEvents.length} device/hardware/GPU property(ies) (routine compatibility or telemetry).`,
        evidence: devReadEvents.map((e) => `${e.api}: ${e.value}`).slice(0, 4),
        recipients: [hostname].filter(Boolean)
      };
    } else {
      fpItem = {
        id: 'fingerprint',
        tag: 'FP',
        title: 'Device & Browser Fingerprint',
        status: 'not_detected',
        statusLabel: 'Not Detected',
        summary: 'No fingerprinting or hardware property reads observed.',
        evidence: [],
        recipients: []
      };
    }

    const items = [
      ipItem,
      locationItem,
      photosItem,
      personalItem,
      credItem,
      camMicItem,
      clipItem,
      contactsItem,
      cookieItem,
      fpItem
    ];

    return {
      summary: {
        takenCount: items.filter((i) => i.status === 'taken').length,
        exposedOrInferredCount: items.filter((i) => i.status === 'connection' || i.status === 'inferred').length,
        clearCount: items.filter((i) => i.status === 'not_detected').length
      },
      items
    };
  }

  globalScope.DataWatchCatalog = {
    HOST_TIERS,
    RISK_THRESHOLDS,
    CATEGORIES,
    DATA_TAKEN_GROUPS,
    getCategoryMeta,
    extractHostname,
    getBaseDomain,
    isKnownAdTracker,
    getHostTier,
    classifyHost,
    isThirdPartyUrl,
    getEventAccessClassification,
    isValuableSignal,
    computeExposureSummary,
    buildWebsiteDetails,
    buildDataTakenInventory,
    buildPrivacyChecklist
  };
})(typeof globalThis !== 'undefined' ? globalThis : self);
