// DataWatch Page-World Monitor (runs at document_start in MAIN world)
// Accurately captures silent data collection with entry-relative timestamps and script/frame attribution.

(function initDataWatchPageMonitor() {
  'use strict';

  if (window.__datawatchMonitorInstalled) return;
  try {
    Object.defineProperty(window, '__datawatchMonitorInstalled', {
      value: true,
      configurable: false,
      enumerable: false,
      writable: false
    });
  } catch (_) {
    window.__datawatchMonitorInstalled = true;
  }

  const MAX_VALUE_LEN = 260;
  const MAX_QUEUE_SIZE = 100;
  const FLUSH_INTERVAL_MS = 160;

  const entryTimeMs =
    typeof performance !== 'undefined' && typeof performance.timeOrigin === 'number' && performance.timeOrigin > 0
      ? Math.round(performance.timeOrigin)
      : Date.now();

  let isInspecting = false;
  const pendingBatch = new Map();
  let flushTimer = null;

  const nativeSetTimeout = window.setTimeout.bind(window);
  const nativePostMessage = window.postMessage.bind(window);
  const nativeGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
  const nativeDefineProperty = Object.defineProperty;
  const nativePerfNow =
    typeof performance !== 'undefined' && typeof performance.now === 'function'
      ? performance.now.bind(performance)
      : null;

  function getTiming() {
    const offsetMs = nativePerfNow ? Math.max(0, Math.round(nativePerfNow())) : Math.max(0, Date.now() - entryTimeMs);
    return {
      offsetMs,
      timestamp: entryTimeMs + offsetMs
    };
  }

  function truncateValue(val) {
    if (val === undefined) return 'undefined';
    if (val === null) return 'null';
    if (typeof val === 'string') {
      return val.length > MAX_VALUE_LEN ? val.slice(0, MAX_VALUE_LEN) + '…' : val;
    }
    if (typeof val === 'number' || typeof val === 'boolean') {
      return String(val);
    }
    try {
      const str = JSON.stringify(val);
      if (!str) return String(val);
      return str.length > MAX_VALUE_LEN ? str.slice(0, MAX_VALUE_LEN) + '…' : str;
    } catch (_) {
      try {
        const s = String(val);
        return s.length > MAX_VALUE_LEN ? s.slice(0, MAX_VALUE_LEN) + '…' : s;
      } catch (__) {
        return '[Unserializable]';
      }
    }
  }

  function fnv1aHash(str) {
    let hash = 0x811c9dc5;
    const len = Math.min(str.length, 4096);
    for (let i = 0; i < len; i++) {
      hash ^= str.charCodeAt(i);
      hash = Math.imul(hash, 0x01000193);
    }
    return (hash >>> 0).toString(16).padStart(8, '0');
  }

  function formatBodyPreview(body) {
    if (body == null) return '(empty)';
    if (typeof body === 'string') return truncateValue(body);
    if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
      return truncateValue(body.toString());
    }
    if (typeof FormData !== 'undefined' && body instanceof FormData) {
      const keys = [];
      try {
        for (const [k, v] of body.entries()) {
          keys.push(`${k}=${typeof v === 'string' ? v.slice(0, 40) : '[Blob/File]'}`);
          if (keys.length >= 10) break;
        }
      } catch (_) {}
      return `FormData(${keys.join(', ')})`;
    }
    if (typeof Blob !== 'undefined' && body instanceof Blob) {
      return `Blob(${body.size} bytes, type=${body.type || 'unknown'})`;
    }
    if (typeof ArrayBuffer !== 'undefined' && (body instanceof ArrayBuffer || ArrayBuffer.isView(body))) {
      return `Binary(${body.byteLength} bytes)`;
    }
    return truncateValue(body);
  }

  const INTERNAL_FRAME_MARKERS = [
    'page-monitor.js',
    'extractCallerInfo',
    'recordEvent',
    'wrappedGetter',
    'wrappedMethod',
    'wrappedCookieGet',
    'wrappedCookieSet',
    'wrappedInputValueGet',
    'wrappedFetch'
  ];

  function extractCallerInfo() {
    const pageHost = window.location ? window.location.hostname.toLowerCase() : '';
    const pageHref = window.location ? window.location.href : '';
    const frameType = window.top === window ? 'Main Page' : 'Iframe';

    let scriptUrl = '';
    let lineCol = '';
    try {
      const stack = new Error().stack || '';
      const lines = stack.split('\n');
      for (let i = 1; i < lines.length; i++) {
        const line = lines[i].trim();
        if (!line) continue;
        if (INTERNAL_FRAME_MARKERS.some((m) => line.includes(m))) continue;

        // Match Chrome/Edge/Brave: "at fn (https://.../x.js:12:34)" or "at https://.../x.js:12:34"
        // Match Firefox: "fn@https://.../x.js:12:34" or "@https://.../x.js:12:34"
        const urlMatch = line.match(/(https?:\/\/[^\s)]+|blob:[^\s)]+|data:[^\s)]+):(\d+):(\d+)/);
        if (urlMatch) {
          scriptUrl = urlMatch[1];
          lineCol = `${urlMatch[2]}:${urlMatch[3]}`;
          break;
        }
        const evalMatch = line.match(/eval|<anonymous>/);
        if (evalMatch) {
          scriptUrl = 'inline / eval script';
          break;
        }
      }
    } catch (_) {}

    let scriptHost = pageHost;
    if (scriptUrl && (scriptUrl.startsWith('http://') || scriptUrl.startsWith('https://'))) {
      try {
        scriptHost = new URL(scriptUrl).hostname.toLowerCase();
      } catch (_) {}
    } else if (!scriptUrl) {
      scriptUrl = pageHref || 'inline <script>';
    }

    return {
      scriptUrl: scriptUrl.length > 180 ? scriptUrl.slice(0, 180) + '…' : scriptUrl,
      scriptHost,
      lineCol,
      frameType,
      frameUrl: pageHref.length > 180 ? pageHref.slice(0, 180) + '…' : pageHref
    };
  }

  function postToBridge(payload) {
    try {
      nativePostMessage(payload, '*');
    } catch (_) {}
  }

  function sendEntryHandshake() {
    if (window.top !== window) return;
    postToBridge({
      __datawatch: true,
      type: 'DATAWATCH_ENTRY',
      enteredAt: entryTimeMs,
      pageUrl: window.location ? window.location.href : '',
      title: typeof document !== 'undefined' ? document.title || '' : ''
    });
  }

  function flushBatch() {
    flushTimer = null;
    if (pendingBatch.size === 0) return;
    const events = Array.from(pendingBatch.values());
    pendingBatch.clear();
    postToBridge({
      __datawatch: true,
      type: 'DATAWATCH_EVENTS',
      enteredAt: entryTimeMs,
      frameUrl: window.location ? window.location.href : '',
      isTopFrame: window.top === window,
      events
    });
  }

  function scheduleFlush() {
    if (flushTimer !== null) return;
    if (pendingBatch.size >= MAX_QUEUE_SIZE) {
      flushBatch();
      return;
    }
    flushTimer = nativeSetTimeout(flushBatch, FLUSH_INTERVAL_MS);
  }

  function recordEvent(category, apiName, valuePreview, extra, extraMeta) {
    const timing = getTiming();
    const caller = extractCallerInfo();
    const key = `${category}::${apiName}::${caller.scriptHost || 'page'}::${caller.frameType}`;
    const preview = truncateValue(valuePreview);
    const existing = pendingBatch.get(key);

    if (existing) {
      existing.count += 1;
      existing.lastSeen = timing.timestamp;
      existing.lastOffsetMs = timing.offsetMs;
      if (preview && preview !== 'undefined') {
        existing.value = preview;
      }
      if (extra) {
        existing.detail = truncateValue(extra);
      }
      if (extraMeta) {
        if (extraMeta.targetHost) existing.targetHost = extraMeta.targetHost;
        if (extraMeta.hasFormData) existing.hasFormData = true;
      }
    } else {
      pendingBatch.set(key, {
        key,
        category,
        api: apiName,
        value: preview,
        detail: extra ? truncateValue(extra) : '',
        targetHost: (extraMeta && extraMeta.targetHost) || '',
        hasFormData: Boolean(extraMeta && extraMeta.hasFormData),
        count: 1,
        firstSeen: timing.timestamp,
        lastSeen: timing.timestamp,
        firstOffsetMs: timing.offsetMs,
        lastOffsetMs: timing.offsetMs,
        source: caller
      });
    }
    scheduleFlush();
  }

  function hookGetter(proto, prop, category, apiName, formatter) {
    if (!proto) return;
    try {
      const desc = nativeGetOwnPropertyDescriptor(proto, prop);
      if (!desc || typeof desc.get !== 'function' || !desc.configurable) return;
      const origGet = desc.get;
      nativeDefineProperty(proto, prop, {
        configurable: true,
        enumerable: desc.enumerable,
        get: function wrappedGetter() {
          const result = origGet.apply(this, arguments);
          if (!isInspecting) {
            isInspecting = true;
            try {
              const formatted = formatter ? formatter(result, this) : result;
              recordEvent(category, apiName, formatted);
            } catch (_) {
            } finally {
              isInspecting = false;
            }
          }
          return result;
        },
        set: desc.set
      });
    } catch (_) {}
  }

  function hookMethod(proto, methodName, handler) {
    if (!proto) return;
    try {
      const orig = proto[methodName];
      if (typeof orig !== 'function') return;
      const wrapped = function wrappedMethod() {
        const result = orig.apply(this, arguments);
        if (!isInspecting) {
          isInspecting = true;
          try {
            handler(this, arguments, result);
          } catch (_) {
          } finally {
            isInspecting = false;
          }
        }
        return result;
      };
      nativeDefineProperty(proto, methodName, {
        configurable: true,
        writable: true,
        enumerable: false,
        value: wrapped
      });
    } catch (_) {}
  }

  // Send immediate entry timestamp from top frame
  sendEntryHandshake();

  // 1. Device & Hardware Identity (Silent)
  const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : null;
  hookGetter(navProto, 'userAgent', 'device_hardware', 'navigator.userAgent');
  hookGetter(navProto, 'platform', 'device_hardware', 'navigator.platform');
  hookGetter(navProto, 'vendor', 'device_hardware', 'navigator.vendor');
  hookGetter(navProto, 'oscpu', 'device_hardware', 'navigator.oscpu');
  hookGetter(navProto, 'hardwareConcurrency', 'device_hardware', 'navigator.hardwareConcurrency (CPU cores)');
  hookGetter(navProto, 'deviceMemory', 'device_hardware', 'navigator.deviceMemory (RAM GB)');
  hookGetter(navProto, 'maxTouchPoints', 'device_hardware', 'navigator.maxTouchPoints');
  hookGetter(navProto, 'webdriver', 'device_hardware', 'navigator.webdriver (Bot check)');
  hookGetter(navProto, 'doNotTrack', 'device_hardware', 'navigator.doNotTrack');
  hookGetter(navProto, 'cookieEnabled', 'device_hardware', 'navigator.cookieEnabled');
  hookGetter(navProto, 'pdfViewerEnabled', 'device_hardware', 'navigator.pdfViewerEnabled');
  hookGetter(navProto, 'plugins', 'device_hardware', 'navigator.plugins', (v) => v ? `${v.length} plugin(s)` : '0');
  hookGetter(navProto, 'mimeTypes', 'device_hardware', 'navigator.mimeTypes', (v) => v ? `${v.length} mimeType(s)` : '0');

  if (typeof NavigatorUAData !== 'undefined') {
    hookGetter(NavigatorUAData.prototype, 'brands', 'device_hardware', 'navigator.userAgentData.brands');
    hookGetter(NavigatorUAData.prototype, 'platform', 'device_hardware', 'navigator.userAgentData.platform');
    hookGetter(NavigatorUAData.prototype, 'mobile', 'device_hardware', 'navigator.userAgentData.mobile');
    hookMethod(NavigatorUAData.prototype, 'getHighEntropyValues', (_self, args, res) => {
      const hints = Array.isArray(args[0]) ? args[0].join(', ') : '';
      if (res && typeof res.then === 'function') {
        res.then((vals) => {
          recordEvent('device_hardware', 'navigator.userAgentData.getHighEntropyValues()', vals, `Requested hints: ${hints}`);
        }).catch(() => {});
      } else {
        recordEvent('device_hardware', 'navigator.userAgentData.getHighEntropyValues()', hints);
      }
    });
  }

  if (typeof NetworkInformation !== 'undefined') {
    hookGetter(NetworkInformation.prototype, 'effectiveType', 'device_hardware', 'navigator.connection.effectiveType');
    hookGetter(NetworkInformation.prototype, 'downlink', 'device_hardware', 'navigator.connection.downlink');
    hookGetter(NetworkInformation.prototype, 'rtt', 'device_hardware', 'navigator.connection.rtt');
    hookGetter(NetworkInformation.prototype, 'saveData', 'device_hardware', 'navigator.connection.saveData');
  }

  hookMethod(navProto, 'getBattery', (_self, _args, res) => {
    if (res && typeof res.then === 'function') {
      res.then((batt) => {
        if (!batt) return;
        recordEvent('device_hardware', 'navigator.getBattery()', {
          level: `${Math.round(batt.level * 100)}%`,
          charging: batt.charging
        });
      }).catch(() => {});
    }
  });

  hookMethod(navProto, 'getGamepads', (_self, _args, res) => {
    const pads = res ? Array.from(res).filter(Boolean).map((p) => p.id) : [];
    recordEvent('device_hardware', 'navigator.getGamepads()', pads.length ? pads.join(', ') : '0 gamepads');
  });

  if (typeof StorageManager !== 'undefined') {
    hookMethod(StorageManager.prototype, 'estimate', (_self, _args, res) => {
      if (res && typeof res.then === 'function') {
        res.then((est) => {
          if (!est) return;
          recordEvent('device_hardware', 'navigator.storage.estimate()', {
            quotaMB: est.quota ? Math.round(est.quota / (1024 * 1024)) : null,
            usageBytes: est.usage || 0
          });
        }).catch(() => {});
      }
    });
  }

  // 2. Screen, Display, Language & Timezone (Silent)
  hookGetter(navProto, 'language', 'screen_locale', 'navigator.language');
  hookGetter(navProto, 'languages', 'screen_locale', 'navigator.languages', (v) => Array.isArray(v) ? v.join(', ') : v);

  const screenProto = typeof Screen !== 'undefined' ? Screen.prototype : null;
  hookGetter(screenProto, 'width', 'screen_locale', 'screen.width');
  hookGetter(screenProto, 'height', 'screen_locale', 'screen.height');
  hookGetter(screenProto, 'availWidth', 'screen_locale', 'screen.availWidth');
  hookGetter(screenProto, 'availHeight', 'screen_locale', 'screen.availHeight');
  hookGetter(screenProto, 'colorDepth', 'screen_locale', 'screen.colorDepth');
  hookGetter(screenProto, 'pixelDepth', 'screen_locale', 'screen.pixelDepth');
  hookGetter(window, 'devicePixelRatio', 'screen_locale', 'window.devicePixelRatio');
  hookGetter(window, 'innerWidth', 'screen_locale', 'window.innerWidth');
  hookGetter(window, 'innerHeight', 'screen_locale', 'window.innerHeight');
  hookGetter(window, 'outerWidth', 'screen_locale', 'window.outerWidth');
  hookGetter(window, 'outerHeight', 'screen_locale', 'window.outerHeight');

  if (typeof Intl !== 'undefined' && Intl.DateTimeFormat) {
    hookMethod(Intl.DateTimeFormat.prototype, 'resolvedOptions', (_self, _args, res) => {
      if (res) {
        recordEvent('screen_locale', 'Intl.DateTimeFormat.resolvedOptions()', {
          timeZone: res.timeZone,
          locale: res.locale,
          calendar: res.calendar
        });
      }
    });
  }

  hookMethod(Date.prototype, 'getTimezoneOffset', (_self, _args, res) => {
    recordEvent('screen_locale', 'Date.getTimezoneOffset()', `${res} min from UTC`);
  });

  // 3. Browsing Context, Referrer, History & Media Preferences (Silent)
  hookGetter(Document.prototype, 'referrer', 'browsing_context', 'document.referrer', (v) => v || '(empty / direct)');
  hookGetter(window, 'name', 'browsing_context', 'window.name', (v) => v || '(empty)');
  if (typeof History !== 'undefined') {
    hookGetter(History.prototype, 'length', 'browsing_context', 'history.length (pages in tab)');
  }
  if (typeof window.matchMedia === 'function') {
    const PRIVACY_MEDIA_QUERIES = /(prefers-color-scheme|prefers-reduced-motion|prefers-contrast|forced-colors|pointer|hover|color-gamut|dynamic-range)/i;
    hookMethod(window, 'matchMedia', (_self, args, res) => {
      const q = String(args[0] || '');
      if (PRIVACY_MEDIA_QUERIES.test(q) && res) {
        recordEvent('browsing_context', `window.matchMedia("${q}")`, `matches=${Boolean(res.matches)}`);
      }
    });
  }

  // 4. Canvas Fingerprinting (Silent)
  const canvasDrawnText = new WeakMap();
  if (typeof CanvasRenderingContext2D !== 'undefined') {
    hookMethod(CanvasRenderingContext2D.prototype, 'fillText', (self, args) => {
      if (!self || !self.canvas) return;
      const list = canvasDrawnText.get(self.canvas) || [];
      if (list.length < 4 && typeof args[0] === 'string') {
        list.push(args[0].slice(0, 60));
        canvasDrawnText.set(self.canvas, list);
      }
    });

    hookMethod(CanvasRenderingContext2D.prototype, 'getImageData', (self, args, res) => {
      const sample = res && res.data ? Array.from(res.data.slice(0, 12)).join(',') : '';
      const texts = self && self.canvas ? canvasDrawnText.get(self.canvas) : null;
      recordEvent(
        'canvas_fingerprint',
        'ctx.getImageData()',
        `Region ${args[2]}x${args[3]} pixels=[${sample}…]`,
        texts && texts.length ? `Drawn text: "${texts.join(' | ')}"` : ''
      );
    });

    let measureTextCalls = 0;
    const sampledFonts = new Set();
    hookMethod(CanvasRenderingContext2D.prototype, 'measureText', (self) => {
      measureTextCalls += 1;
      if (self && self.font && sampledFonts.size < 10) {
        sampledFonts.add(self.font);
      }
      if (measureTextCalls >= 10 && sampledFonts.size >= 3) {
        recordEvent(
          'fonts_media',
          'ctx.measureText() font probing',
          `${measureTextCalls} probes across ${sampledFonts.size}+ fonts`,
          `Fonts: ${Array.from(sampledFonts).join(' | ')}`
        );
      }
    });
  }

  if (typeof HTMLCanvasElement !== 'undefined') {
    hookMethod(HTMLCanvasElement.prototype, 'toDataURL', (self, args, res) => {
      const str = typeof res === 'string' ? res : '';
      const hash = fnv1aHash(str);
      const texts = canvasDrawnText.get(self);
      recordEvent(
        'canvas_fingerprint',
        'canvas.toDataURL()',
        `${self.width}x${self.height} hash:${hash}`,
        `${args[0] || 'image/png'} (${str.length} chars)${texts && texts.length ? ` | Drawn text: "${texts.join(' | ')}"` : ''}`
      );
    });

    hookMethod(HTMLCanvasElement.prototype, 'toBlob', (self, args) => {
      const texts = canvasDrawnText.get(self);
      recordEvent(
        'canvas_fingerprint',
        'canvas.toBlob()',
        `${self.width}x${self.height} (${args[1] || 'image/png'})`,
        texts && texts.length ? `Drawn text: "${texts.join(' | ')}"` : ''
      );
    });
  }

  // 5. WebGL / GPU Fingerprinting (Silent)
  const WEBGL_PARAM_NAMES = {
    37445: 'UNMASKED_VENDOR_WEBGL',
    37446: 'UNMASKED_RENDERER_WEBGL',
    7936: 'VENDOR',
    7937: 'RENDERER',
    7938: 'VERSION',
    35724: 'SHADING_LANGUAGE_VERSION',
    3379: 'MAX_TEXTURE_SIZE',
    34930: 'MAX_TEXTURE_IMAGE_UNITS'
  };

  function installWebGLHooks(glProto, label) {
    if (!glProto) return;
    hookMethod(glProto, 'getParameter', (_self, args, res) => {
      const pname = args[0];
      const name = WEBGL_PARAM_NAMES[pname];
      if (name || pname === 37445 || pname === 37446) {
        recordEvent('webgl_gpu', `${label}.getParameter(${name || pname})`, res);
      }
    });
    hookMethod(glProto, 'getExtension', (_self, args, res) => {
      const extName = String(args[0] || '');
      if (extName.includes('debug_renderer_info') || extName.includes('WEBGL_')) {
        recordEvent('webgl_gpu', `${label}.getExtension("${extName}")`, res ? 'enabled' : 'null');
      }
    });
    hookMethod(glProto, 'getSupportedExtensions', (_self, _args, res) => {
      const count = Array.isArray(res) ? res.length : 0;
      recordEvent('webgl_gpu', `${label}.getSupportedExtensions()`, `${count} extensions`);
    });
    hookMethod(glProto, 'readPixels', (_self, args) => {
      recordEvent('webgl_gpu', `${label}.readPixels()`, `${args[2]}x${args[3]} pixels`);
    });
  }

  if (typeof WebGLRenderingContext !== 'undefined') {
    installWebGLHooks(WebGLRenderingContext.prototype, 'WebGL');
  }
  if (typeof WebGL2RenderingContext !== 'undefined') {
    installWebGLHooks(WebGL2RenderingContext.prototype, 'WebGL2');
  }

  // 6. Audio Stack Fingerprinting (Silent)
  if (typeof OfflineAudioContext !== 'undefined') {
    hookMethod(OfflineAudioContext.prototype, 'startRendering', (self, _args, res) => {
      recordEvent(
        'audio_fingerprint',
        'OfflineAudioContext.startRendering()',
        `${self.length} samples @ ${self.sampleRate}Hz`
      );
      if (res && typeof res.then === 'function') {
        res.then((audioBuf) => {
          try {
            const ch = audioBuf.getChannelData(0);
            const sample = Array.from(ch.slice(0, 6)).map((n) => n.toFixed(5)).join(',');
            recordEvent('audio_fingerprint', 'OfflineAudioContext rendered buffer', `samples=[${sample}…]`);
          } catch (_) {}
        }).catch(() => {});
      }
    });
  }
  if (typeof AudioBuffer !== 'undefined') {
    hookMethod(AudioBuffer.prototype, 'getChannelData', (_self, args, res) => {
      const sample = res ? Array.from(res.slice(0, 5)).map((n) => n.toFixed(5)).join(',') : '';
      recordEvent('audio_fingerprint', `AudioBuffer.getChannelData(${args[0]})`, `samples=[${sample}…]`);
    });
  }
  if (typeof AnalyserNode !== 'undefined') {
    hookMethod(AnalyserNode.prototype, 'getFloatFrequencyData', (_self, args) => {
      const len = args[0] ? args[0].length : 0;
      recordEvent('audio_fingerprint', 'AnalyserNode.getFloatFrequencyData()', `${len} bins`);
    });
  }

  // 7. Fonts & Silent Media Device Enumeration
  if (typeof FontFaceSet !== 'undefined') {
    hookMethod(FontFaceSet.prototype, 'check', (_self, args, res) => {
      recordEvent('fonts_media', 'document.fonts.check()', `${args[0]} => ${res}`);
    });
  }

  const mediaDevicesProto = typeof MediaDevices !== 'undefined' ? MediaDevices.prototype : null;
  if (mediaDevicesProto) {
    hookMethod(mediaDevicesProto, 'enumerateDevices', (_self, _args, res) => {
      if (res && typeof res.then === 'function') {
        res.then((devices) => {
          if (!Array.isArray(devices)) return;
          const summary = devices.map((d) => `${d.kind}${d.label ? ':' + d.label : ''}`).join(', ');
          recordEvent('fonts_media', 'navigator.mediaDevices.enumerateDevices()', `${devices.length} device(s): ${summary}`);
        }).catch(() => {});
      }
    });

    hookMethod(mediaDevicesProto, 'getUserMedia', (_self, args) => {
      recordEvent('permissioned_api', 'navigator.mediaDevices.getUserMedia()', args[0] || {});
    });
    hookMethod(mediaDevicesProto, 'getDisplayMedia', (_self, args) => {
      recordEvent('permissioned_api', 'navigator.mediaDevices.getDisplayMedia()', args[0] || {});
    });
  }

  // 8. WebRTC IP / ICE Probing (Silent)
  const RTCCtor = window.RTCPeerConnection || window.webkitRTCPeerConnection;
  if (typeof RTCCtor === 'function') {
    const rtcProto = RTCCtor.prototype;
    hookMethod(rtcProto, 'createDataChannel', (_self, args) => {
      recordEvent('webrtc_probe', 'RTCPeerConnection.createDataChannel()', args[0] || 'channel');
    });
    hookMethod(rtcProto, 'createOffer', () => {
      recordEvent('webrtc_probe', 'RTCPeerConnection.createOffer()', 'SDP offer generated');
    });
    hookMethod(rtcProto, 'setLocalDescription', (_self, args) => {
      const sdp = args[0] && args[0].sdp ? args[0].sdp : '';
      const candidates = sdp.match(/a=candidate:[^\r\n]+/g) || [];
      recordEvent(
        'webrtc_probe',
        'RTCPeerConnection.setLocalDescription()',
        candidates.length ? `${candidates.length} ICE candidate(s) in SDP` : 'Local SDP set',
        candidates.slice(0, 2).join(' | ')
      );
    });
  }

  // 9. Cookies & Browser Storage (Silent)
  try {
    const docCookieDesc = nativeGetOwnPropertyDescriptor(Document.prototype, 'cookie');
    if (docCookieDesc && docCookieDesc.configurable) {
      nativeDefineProperty(Document.prototype, 'cookie', {
        configurable: true,
        enumerable: docCookieDesc.enumerable,
        get: function wrappedCookieGet() {
          const val = docCookieDesc.get.apply(this, arguments);
          if (!isInspecting) {
            isInspecting = true;
            try {
              const names = val
                ? val.split(';').map((c) => c.trim().split('=')[0]).filter(Boolean)
                : [];
              recordEvent(
                'storage_cookies',
                'document.cookie (read)',
                names.length ? `${names.length} cookie(s): ${names.join(', ')}` : '(empty)',
                val
              );
            } catch (_) {
            } finally {
              isInspecting = false;
            }
          }
          return val;
        },
        set: function wrappedCookieSet(cookieStr) {
          if (!isInspecting) {
            isInspecting = true;
            try {
              const kv = String(cookieStr).split(';')[0];
              recordEvent('storage_cookies', 'document.cookie (write)', kv, cookieStr);
            } catch (_) {
            } finally {
              isInspecting = false;
            }
          }
          return docCookieDesc.set.apply(this, arguments);
        }
      });
    }
  } catch (_) {}

  if (typeof Storage !== 'undefined') {
    function getStorageKind(storeObj) {
      try {
        if (storeObj === window.localStorage) return 'localStorage';
        if (storeObj === window.sessionStorage) return 'sessionStorage';
      } catch (_) {}
      return 'Storage';
    }
    hookMethod(Storage.prototype, 'getItem', (self, args, res) => {
      const kind = getStorageKind(self);
      recordEvent('storage_cookies', `${kind}.getItem("${args[0]}")`, res === null ? '(not set)' : res);
    });
    hookMethod(Storage.prototype, 'setItem', (self, args) => {
      const kind = getStorageKind(self);
      recordEvent('storage_cookies', `${kind}.setItem("${args[0]}")`, args[1]);
    });
  }

  if (typeof IDBFactory !== 'undefined') {
    hookMethod(IDBFactory.prototype, 'open', (_self, args) => {
      recordEvent('storage_cookies', 'indexedDB.open()', `db="${args[0]}" v=${args[1] ?? 'default'}`);
    });
  }

  // 10. Outbound JS Network Calls (sendBeacon, fetch, XHR) & Sensitive Input Protection
  function resolveTargetHost(urlStr) {
    try {
      const base = (window.location && window.location.href) || undefined;
      return new URL(String(urlStr || ''), base).hostname.toLowerCase();
    } catch (_) {
      return '';
    }
  }

  function detectFormPayload(body) {
    if (body == null) return false;
    if (typeof FormData !== 'undefined' && body instanceof FormData) return true;
    if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) return true;
    if (typeof body === 'string') {
      return /(password|passwd|pwd|email|e-mail|username|credit|card|ssn|phone|token)\s*[:=]/i.test(body);
    }
    return false;
  }

  if (typeof HTMLInputElement !== 'undefined') {
    try {
      const inputValDesc = nativeGetOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
      if (inputValDesc && typeof inputValDesc.get === 'function' && inputValDesc.configurable) {
        const origInputValGet = inputValDesc.get;
        nativeDefineProperty(HTMLInputElement.prototype, 'value', {
          configurable: true,
          enumerable: inputValDesc.enumerable,
          get: function wrappedInputValueGet() {
            const result = origInputValGet.apply(this, arguments);
            if (!isInspecting && result && typeof result === 'string' && result.length > 0) {
              isInspecting = true;
              try {
                const inputType = String(this.type || '').toLowerCase();
                const fieldHints = `${this.name || ''} ${this.id || ''} ${this.autocomplete || ''}`;
                const isPersonalField = inputType === 'password' || inputType === 'email' || inputType === 'tel' ||
                  /(pass|pwd|email|e-mail|phone|mobile|tel|address|street|postal|zip|birth|dob|ssn|card|cc-|cvv)/i.test(fieldHints);
                if (isPersonalField) {
                  let isHidden = Boolean(this.hidden);
                  if (!isHidden && typeof window.getComputedStyle === 'function' && this.isConnected !== false) {
                    const cs = window.getComputedStyle(this);
                    if (cs && (cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0')) {
                      isHidden = true;
                    }
                  }
                  const caller = extractCallerInfo();
                  const pageHost = window.location ? window.location.hostname.toLowerCase() : '';
                  const isExternalCaller = Boolean(caller.scriptHost && pageHost && caller.scriptHost !== pageHost);
                  const isFocused = typeof document !== 'undefined' && document.activeElement === this;
                  if (isHidden || (isExternalCaller && !isFocused)) {
                    const fieldName = this.name || this.id || inputType;
                    const labelKind = (inputType === 'password' || inputType === 'email') ? inputType : 'personal';
                    recordEvent(
                      'sensitive_input',
                      `Hidden ${labelKind} input read (${fieldName})`,
                      `[REDACTED ${labelKind} value, length=${result.length}]`,
                      isHidden ? 'Input element is hidden in DOM' : 'Read by external script while unfocused'
                    );
                  }
                }
              } catch (_) {
              } finally {
                isInspecting = false;
              }
            }
            return result;
          },
          set: inputValDesc.set
        });
      }
    } catch (_) {}
  }

  hookMethod(navProto, 'sendBeacon', (_self, args, res) => {
    const targetHost = resolveTargetHost(args[0]);
    const hasFormData = detectFormPayload(args[1]);
    recordEvent(
      'network_beacon',
      'navigator.sendBeacon()',
      `${args[0]}`,
      `Payload: ${formatBodyPreview(args[1])} (queued=${res})`,
      { targetHost, hasFormData }
    );
  });

  if (typeof window.fetch === 'function') {
    const origFetch = window.fetch;
    try {
      nativeDefineProperty(window, 'fetch', {
        configurable: true,
        writable: true,
        enumerable: true,
        value: function wrappedFetch(input, init) {
          if (!isInspecting) {
            isInspecting = true;
            try {
              const url = typeof input === 'string' ? input : (input && input.url ? input.url : String(input));
              const method = (init && init.method) || (input && input.method) || 'GET';
              const body = init && init.body ? formatBodyPreview(init.body) : '';
              const targetHost = resolveTargetHost(url);
              const hasFormData = init && init.body ? detectFormPayload(init.body) : false;
              recordEvent(
                'network_beacon',
                `fetch(${String(method).toUpperCase()})`,
                url,
                body ? `Body: ${body}` : '',
                { targetHost, hasFormData }
              );
            } catch (_) {
            } finally {
              isInspecting = false;
            }
          }
          return origFetch.apply(this, arguments);
        }
      });
    } catch (_) {}
  }

  if (typeof XMLHttpRequest !== 'undefined') {
    const xhrMeta = new WeakMap();
    hookMethod(XMLHttpRequest.prototype, 'open', (self, args) => {
      xhrMeta.set(self, {
        method: String(args[0] || 'GET').toUpperCase(),
        url: String(args[1] || '')
      });
    });
    hookMethod(XMLHttpRequest.prototype, 'send', (self, args) => {
      const info = xhrMeta.get(self) || { method: 'GET', url: '(unknown)' };
      const body = args[0] ? formatBodyPreview(args[0]) : '';
      const targetHost = resolveTargetHost(info.url);
      const hasFormData = args[0] ? detectFormPayload(args[0]) : false;
      recordEvent(
        'network_beacon',
        `XHR(${info.method})`,
        info.url,
        body ? `Body: ${body}` : '',
        { targetHost, hasFormData }
      );
    });
  }

  // 11. Silent Permission Probing & Permission-Gated APIs
  if (typeof Permissions !== 'undefined') {
    hookMethod(Permissions.prototype, 'query', (_self, args, res) => {
      const permName = args[0] && args[0].name ? args[0].name : String(args[0]);
      if (res && typeof res.then === 'function') {
        res.then((status) => {
          recordEvent('permission_probe', `permissions.query("${permName}")`, `state="${status && status.state}"`);
        }).catch(() => {});
      } else {
        recordEvent('permission_probe', `permissions.query("${permName}")`, 'queried');
      }
    });
  }

  if (typeof Geolocation !== 'undefined') {
    hookMethod(Geolocation.prototype, 'getCurrentPosition', () => {
      recordEvent('permissioned_api', 'navigator.geolocation.getCurrentPosition()', 'Requested precise location');
    });
    hookMethod(Geolocation.prototype, 'watchPosition', () => {
      recordEvent('permissioned_api', 'navigator.geolocation.watchPosition()', 'Subscribed to location updates');
    });
  }

  if (typeof Clipboard !== 'undefined') {
    hookMethod(Clipboard.prototype, 'readText', () => {
      recordEvent('permissioned_api', 'navigator.clipboard.readText()', 'Requested clipboard text');
    });
    hookMethod(Clipboard.prototype, 'read', () => {
      recordEvent('permissioned_api', 'navigator.clipboard.read()', 'Requested clipboard contents');
    });
    hookMethod(Clipboard.prototype, 'writeText', (_self, args) => {
      recordEvent('permissioned_api', 'navigator.clipboard.writeText()', truncateValue(args[0]));
    });
  }

  if (typeof Notification !== 'undefined') {
    hookMethod(Notification, 'requestPermission', (_self, _args, res) => {
      if (res && typeof res.then === 'function') {
        res.then((perm) => {
          recordEvent('permissioned_api', 'Notification.requestPermission()', `result="${perm}"`);
        }).catch(() => {});
      } else {
        recordEvent('permissioned_api', 'Notification.requestPermission()', 'requested');
      }
    });
  }

  if (typeof EventTarget !== 'undefined') {
    const SENSOR_EVENTS = new Set(['deviceorientation', 'devicemotion', 'devicelight']);
    hookMethod(EventTarget.prototype, 'addEventListener', (_self, args) => {
      if (typeof args[0] === 'string' && SENSOR_EVENTS.has(args[0])) {
        recordEvent('device_hardware', `Sensor listener: ${args[0]}`, 'Subscribed to motion/orientation sensor');
      }
    });
  }

  // 12. User-Entered Form Submissions, Pasted Text, and Highlighted Text Reads
  const SENSITIVE_FIELD_RE = /(pass|pwd|secret|token|card|cc-|cvv|cvc|ssn|pin|otp|auth)/i;
  function summarizeFormSubmission(form) {
    if (!form) return null;
    try {
      const actionAttr = typeof form.getAttribute === 'function' ? form.getAttribute('action') : form.action;
      const base = (window.location && window.location.href) || '';
      let actionUrl = base;
      try {
        actionUrl = actionAttr ? new URL(String(actionAttr), base).href : base;
      } catch (_) {
        actionUrl = String(actionAttr || base || '(current page)');
      }
      const method = String(form.method || 'GET').toUpperCase();
      const targetHost = resolveTargetHost(actionUrl);
      const elements = form.elements ? Array.from(form.elements) : [];
      const fieldSummaries = [];
      for (const el of elements) {
        if (!el || el.disabled) continue;
        const tag = String(el.tagName || '').toLowerCase();
        const type = String(el.type || (tag === 'textarea' ? 'textarea' : tag === 'select' ? 'select' : 'text')).toLowerCase();
        if (type === 'submit' || type === 'button' || type === 'reset' || type === 'image' || tag === 'fieldset' || tag === 'button') {
          continue;
        }
        if ((type === 'checkbox' || type === 'radio') && !el.checked) continue;
        const val = typeof el.value === 'string' ? el.value : '';
        if (!val && type !== 'file') continue;
        const name = el.name || el.id || el.autocomplete || type;
        const isSecret = type === 'password' || SENSITIVE_FIELD_RE.test(`${name} ${el.autocomplete || ''}`);
        const preview = isSecret
          ? `[REDACTED ${type}, len=${val.length}]`
          : (val.length > 36 ? val.slice(0, 36) + '…' : val);
        fieldSummaries.push(`${name}(${type})=${preview}`);
        if (fieldSummaries.length >= 10) break;
      }
      return { method, actionUrl, targetHost, fieldSummaries };
    } catch (_) {
      return null;
    }
  }

  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('submit', (ev) => {
      if (isInspecting) return;
      isInspecting = true;
      try {
        const info = summarizeFormSubmission(ev && ev.target);
        if (info && info.fieldSummaries.length > 0) {
          recordEvent(
            'user_data',
            `Form submit (${info.method})`,
            info.actionUrl,
            `Fields: ${info.fieldSummaries.join(', ')}`,
            { targetHost: info.targetHost, hasFormData: true }
          );
        }
      } catch (_) {
      } finally {
        isInspecting = false;
      }
    }, true);
  }

  if (typeof HTMLFormElement !== 'undefined') {
    hookMethod(HTMLFormElement.prototype, 'submit', (self) => {
      const info = summarizeFormSubmission(self);
      if (info && info.fieldSummaries.length > 0) {
        recordEvent(
          'user_data',
          `Form submit (${info.method})`,
          info.actionUrl,
          `Fields: ${info.fieldSummaries.join(', ')}`,
          { targetHost: info.targetHost, hasFormData: true }
        );
      }
    });
  }

  if (typeof DataTransfer !== 'undefined') {
    hookMethod(DataTransfer.prototype, 'getData', (_self, args, res) => {
      if (typeof res === 'string' && res.trim().length > 0) {
        recordEvent(
          'user_data',
          `DataTransfer.getData("${args[0] || 'text'}")`,
          truncateValue(res),
          `Read ${res.length} char(s) from paste/drop`
        );
      }
    });
  }

  if (typeof Selection !== 'undefined') {
    hookMethod(Selection.prototype, 'toString', (_self, _args, res) => {
      if (typeof res === 'string' && res.trim().length > 0) {
        recordEvent(
          'user_data',
          'Selection.toString() (highlighted text)',
          truncateValue(res),
          `Read ${res.length} highlighted char(s)`
        );
      }
    });
  }

  // 13. Photos, Files, Credentials, Payments, Contacts, and Audio/Speech Capture
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('change', (ev) => {
      if (isInspecting) return;
      isInspecting = true;
      try {
        const target = ev && ev.target;
        if (target && String(target.type || '').toLowerCase() === 'file' && target.files && target.files.length > 0) {
          const files = Array.from(target.files);
          const hasPhoto = files.some((f) => /^image\//i.test(f.type || '') || /\.(png|jpe?g|webp|gif|heic|bmp|svg)$/i.test(f.name || ''));
          const summary = files.slice(0, 5).map((f) => `${f.name || 'file'} (${f.type || 'unknown'}, ${Math.round((f.size || 0) / 1024)}KB)`).join(', ');
          recordEvent(
            'user_data',
            hasPhoto ? 'Photo / Image selected (<input type="file">)' : 'File selected (<input type="file">)',
            summary,
            `${files.length} file(s) selected in field "${target.name || target.id || 'file'}"`,
            { hasFormData: true }
          );
        }
      } catch (_) {
      } finally {
        isInspecting = false;
      }
    }, true);
  }

  if (typeof FormData !== 'undefined') {
    function inspectFormDataFile(methodName, args) {
      const val = args[1];
      const isFile = (typeof File !== 'undefined' && val instanceof File) || (typeof Blob !== 'undefined' && val instanceof Blob);
      if (!isFile) return;
      const fname = (val && val.name) || 'blob';
      const ftype = (val && val.type) || 'application/octet-stream';
      const hasPhoto = /^image\//i.test(ftype) || /\.(png|jpe?g|webp|gif|heic|bmp)$/i.test(fname);
      recordEvent(
        'user_data',
        hasPhoto ? `FormData.${methodName}() photo/image attached` : `FormData.${methodName}() file attached`,
        `${args[0] || 'file'}: ${fname} (${ftype}, ${Math.round((val.size || 0) / 1024)}KB)`,
        'Attached binary/file payload to FormData',
        { hasFormData: true }
      );
    }
    hookMethod(FormData.prototype, 'append', (_self, args) => inspectFormDataFile('append', args));
    hookMethod(FormData.prototype, 'set', (_self, args) => inspectFormDataFile('set', args));
  }

  if (typeof window.showOpenFilePicker === 'function') {
    hookMethod(window, 'showOpenFilePicker', (_self, args) => {
      recordEvent('permissioned_api', 'window.showOpenFilePicker()', args[0] || 'Requested local file/photo picker');
    });
  }

  if (typeof ImageCapture !== 'undefined') {
    hookMethod(ImageCapture.prototype, 'takePhoto', () => {
      recordEvent('permissioned_api', 'ImageCapture.takePhoto()', 'Captured camera photo frame');
    });
    hookMethod(ImageCapture.prototype, 'grabFrame', () => {
      recordEvent('permissioned_api', 'ImageCapture.grabFrame()', 'Captured camera video frame');
    });
  }

  if (typeof CredentialsContainer !== 'undefined') {
    hookMethod(CredentialsContainer.prototype, 'get', (_self, args) => {
      recordEvent('permissioned_api', 'navigator.credentials.get()', args[0] || 'Requested stored credential / passkey');
    });
    hookMethod(CredentialsContainer.prototype, 'create', (_self, args) => {
      recordEvent('permissioned_api', 'navigator.credentials.create()', args[0] || 'Created stored credential / passkey');
    });
  }

  if (typeof window.PaymentRequest === 'function') {
    const OrigPaymentRequest = window.PaymentRequest;
    try {
      const WrappedPaymentRequest = function PaymentRequest(methodData, details, options) {
        if (!isInspecting) {
          isInspecting = true;
          try {
            recordEvent('permissioned_api', 'PaymentRequest()', {
              total: details && details.total ? details.total : undefined,
              options: options || undefined
            }, 'Requested browser payment / billing / shipping details');
          } catch (_) {
          } finally {
            isInspecting = false;
          }
        }
        return new OrigPaymentRequest(methodData, details, options);
      };
      WrappedPaymentRequest.prototype = OrigPaymentRequest.prototype;
      nativeDefineProperty(window, 'PaymentRequest', {
        configurable: true,
        writable: true,
        enumerable: true,
        value: WrappedPaymentRequest
      });
    } catch (_) {}
  }

  if (typeof ContactsManager !== 'undefined') {
    hookMethod(ContactsManager.prototype, 'select', (_self, args) => {
      recordEvent('permissioned_api', 'navigator.contacts.select()', Array.isArray(args[0]) ? args[0].join(', ') : 'Requested contacts');
    });
  }

  if (typeof MediaRecorder !== 'undefined') {
    hookMethod(MediaRecorder.prototype, 'start', (self) => {
      recordEvent('permissioned_api', 'MediaRecorder.start()', `mimeType=${(self && self.mimeType) || 'default'}`);
    });
  }

  const SpeechCtor = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (typeof SpeechCtor === 'function') {
    hookMethod(SpeechCtor.prototype, 'start', () => {
      recordEvent('permissioned_api', 'SpeechRecognition.start()', 'Started microphone speech recognition');
    });
  }

  window.addEventListener('pagehide', flushBatch);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') {
      flushBatch();
    }
  });
})();
