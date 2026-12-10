# DataWatch - Cross-Browser Website Data Inspector

DataWatch is a privacy and personal-safety browser extension that reveals **what data each website silently collects without asking for permission**, along with the **actual values** read and **where data is sent**.

## What It Shows

1. **Silent Data Taken (No Permission Prompt)**
   - **Device & Hardware Identity**: `navigator.userAgent`, `userAgentData`, `platform`, `hardwareConcurrency` (CPU cores), `deviceMemory` (RAM), `maxTouchPoints`, `webdriver` (bot check), `navigator.connection`, `getBattery()`, `getGamepads()`, motion sensors.
   - **Screen, Display & Timezone**: `screen.width` / `height`, `colorDepth`, `devicePixelRatio`, `Intl.DateTimeFormat().resolvedOptions()` (`timeZone`, `locale`), `getTimezoneOffset()`.
   - **Canvas Fingerprinting**: `toDataURL()`, `toBlob()`, `getImageData()` dimensions & fingerprint hash.
   - **GPU & WebGL Fingerprinting**: `WebGL` / `WebGL2` `getParameter()` (exact GPU vendor & renderer strings), extensions, `readPixels()`.
   - **Audio Stack Fingerprinting**: `OfflineAudioContext.startRendering()`, `AudioBuffer.getChannelData()`, `AnalyserNode.getFloatFrequencyData()`.
   - **Fonts & Media Devices**: `document.fonts.check()`, burst `ctx.measureText()` font probing, and silent `navigator.mediaDevices.enumerateDevices()`.
   - **WebRTC IP / ICE Probing**: `RTCPeerConnection` offers and local SDP ICE candidates.
   - **Cookies & Storage**: `document.cookie` reads/writes, `localStorage`, `sessionStorage`, `indexedDB.open()`, plus a live cookie snapshot (including `HttpOnly` cookies).
   - **Silent Permission Probing**: `navigator.permissions.query()` checks.

2. **What Is Sent Over the Network**
   - JavaScript outbound payloads (`navigator.sendBeacon()`, `fetch()`, `XMLHttpRequest`).
   - Third-party domains contacted, request counts, resource types, and whether cookies or `Referer` were attached.
   - HTTP headers your browser sends automatically (`User-Agent`, `Referer`, `Cookie`, `Accept-Language`, `Sec-CH-UA*`).

3. **Permission-Gated APIs (Tracked Separately)**
   - Geolocation, Camera/Microphone (`getUserMedia` / `getDisplayMedia`), Clipboard, and Notifications so you can clearly distinguish silent tracking from permissioned requests.

## Coverage & Honesty Note

DataWatch runs 100% locally inside your browser and sends nothing to any external server. It observes client-side JavaScript API reads, cookies/storage, outgoing browser HTTP headers, and network request targets. Note that any remote server you connect to also inherently sees your network IP address and TLS handshake at the transport layer outside the browser DOM.

## How to Install in Every Browser

First, if you ever modify files inside `src/`, re-run `build.ps1` to update `dist/chromium` and `dist/firefox`.

### Chrome, Brave, Edge, Opera, Vivaldi, Arc (Chromium-based)
1. Open the extensions page:
   - Chrome: `chrome://extensions`
   - Edge: `edge://extensions`
   - Brave: `brave://extensions`
   - Opera: `opera://extensions`
   - Vivaldi: `vivaldi://extensions`
2. Enable **Developer mode**.
3. Click **Load unpacked** and select:
   `C:\Users\sujit\Documents\privacy-data-inspector\dist\chromium`

### Mozilla Firefox (v128+)
1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on…**.
3. Select:
   `C:\Users\sujit\Documents\privacy-data-inspector\dist\firefox\manifest.json`

### Apple Safari (macOS)
1. On macOS with Xcode installed, run:
   `xcrun safari-web-extension-converter path/to/dist/firefox`
2. Build and enable the extension in Safari Settings → Extensions.
