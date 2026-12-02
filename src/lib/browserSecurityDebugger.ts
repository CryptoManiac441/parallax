import { useSyncExternalStore } from 'react';

export type SecurityFindingSeverity = 'critical' | 'high' | 'medium' | 'info';

export type SecurityFindingCategory =
  | 'script-injection'
  | 'css-injection'
  | 'dom-hiding'
  | 'overlay-hijack'
  | 'api-override'
  | 'service-worker'
  | 'csp-missing';

export interface SecurityFinding {
  id: string;
  category: SecurityFindingCategory;
  severity: SecurityFindingSeverity;
  title: string;
  detail: string;
  target?: string;
  quarantined?: boolean;
  detectedAt: string;
}

export interface ElementStyleSnapshot {
  display?: string;
  visibility?: string;
  opacity?: string;
  position?: string;
  zIndex?: string;
  left?: string;
  top?: string;
  fontSize?: string;
  clipPath?: string;
  clip?: string;
  pointerEvents?: string;
  width?: string;
  height?: string;
}

export interface NativeApiSnapshot {
  fetchStr: string;
  xhrOpenStr: string;
  xhrSendStr: string;
  webSocketStr: string;
  functionStr: string;
  evalStr: string;
  postMessageStr: string;
  clipboardWriteStr?: string;
  cryptoSubtleDigestStr?: string;
  jsonParseStr: string;
  jsonStringifyStr: string;
  fetchMatchesBaseline?: boolean;
  xhrMatchesBaseline?: boolean;
  webSocketMatchesBaseline?: boolean;
  postMessageMatchesBaseline?: boolean;
}

export interface BrowserTargetTab {
  id: string;
  title: string;
  url: string;
  type: string;
  webSocketDebuggerUrl?: string;
}

export interface BrowserConnectionState {
  target: 'chrome' | 'firefox' | 'safari';
  endpoint: string;
  transport: 'direct-browser-loopback' | 'server-bridge' | 'in-session-only' | 'unreachable';
  remoteConnected: boolean;
  wsAttached?: boolean;
  attachedTargetId?: string | null;
  attachedTargetTitle?: string | null;
  mcpEndpoint?: string;
  protocol: string;
  browserInfo: string;
  webSocketDebuggerUrl?: string | null;
  targets: BrowserTargetTab[];
  error?: string;
  probeDurationMs?: number;
  sessionAudit: {
    detectedEngine: 'chrome' | 'firefox' | 'safari' | 'other';
    userAgent: string;
    resourceCount: number;
    externalDomains: string[];
    cookiesEnabled: boolean;
    crossOriginIsolated: boolean;
  };
  connectedAt: string;
}

export interface SecurityMonitorSnapshot {
  scanning: boolean;
  lastScanAt: string;
  scanCount: number;
  autoQuarantine: boolean;
  apisLocked: boolean;
  baselineCaptured: boolean;
  status: 'clean' | 'warning' | 'compromised';
  tamperedApis: string[];
  hostBridgeApis: string[];
  activeFindings: SecurityFinding[];
  quarantinedLog: SecurityFinding[];
  serviceWorkerCount: number;
  cspPresent: boolean;
  baselineScripts: string[];
  baselineStylesheets: string[];
  mcpAutoProbing: boolean;
  mcpConnection: BrowserConnectionState | null;
}

export const KNOWN_SAFE_OVERLAY_IDS = new Set([
  'reveal-gate-modal',
  'approve-tx-modal',
  'bot-drawer',
  'bot-dock',
  'root',
]);

export const BROWSER_CONNECT_PROFILES: Record<
  'chrome' | 'firefox' | 'safari',
  {
    label: string;
    defaultEndpoint: string;
    launchCommand: string;
    launchCommandsByOs: { mac: string; win: string; linux: string };
    mcpConfig: string;
  }
> = {
  chrome: {
    label: 'Connect to Chrome',
    defaultEndpoint: 'http://127.0.0.1:9222',
    launchCommand:
      'open -na "Google Chrome" --args --remote-debugging-port=9222 --remote-allow-origins=* --user-data-dir=/tmp/chrome-mcp',
    launchCommandsByOs: {
      mac: 'open -na "Google Chrome" --args --remote-debugging-port=9222 --remote-allow-origins=* --user-data-dir=/tmp/chrome-mcp',
      win: '"%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe" --remote-debugging-port=9222 --remote-allow-origins=* --user-data-dir=%TEMP%\\chrome-mcp',
      linux: 'google-chrome --remote-debugging-port=9222 --remote-allow-origins=* --user-data-dir=/tmp/chrome-mcp',
    },
    mcpConfig: `{
  "mcpServers": {
    "chrome-devtools": {
      "command": "npx",
      "args": ["-y", "chrome-devtools-mcp@latest", "--browserUrl=http://127.0.0.1:9222"]
    }
  }
}`,
  },
  firefox: {
    label: 'Connect to Firefox',
    defaultEndpoint: 'http://127.0.0.1:9223',
    launchCommand: '/Applications/Firefox.app/Contents/MacOS/firefox --remote-debugging-port 9223',
    launchCommandsByOs: {
      mac: '/Applications/Firefox.app/Contents/MacOS/firefox --remote-debugging-port 9223',
      win: '"%ProgramFiles%\\Mozilla Firefox\\firefox.exe" --remote-debugging-port 9223',
      linux: 'firefox --remote-debugging-port 9223',
    },
    mcpConfig: `{
  "mcpServers": {
    "firefox-devtools": {
      "command": "npx",
      "args": ["-y", "@anthropic-ai/firefox-devtools-mcp", "--port=9223"]
    }
  }
}`,
  },
  safari: {
    label: 'Connect to Safari',
    defaultEndpoint: 'http://127.0.0.1:4444',
    launchCommand: 'safaridriver --enable && safaridriver -p 4444',
    launchCommandsByOs: {
      mac: 'safaridriver --enable && safaridriver -p 4444',
      win: 'Safari WebDriver requires macOS (use Chrome or Firefox on Windows)',
      linux: 'Safari WebDriver requires macOS (use Chrome or Firefox on Linux)',
    },
    mcpConfig: `{
  "mcpServers": {
    "safari-webdriver": {
      "command": "safaridriver",
      "args": ["-p", "4444"]
    }
  }
}`,
  },
};

export const CHROME_DEVTOOLS_MCP_CONFIG = BROWSER_CONNECT_PROFILES.chrome.mcpConfig;

export const DEVTOOLS_CONSOLE_VERIFY_SNIPPET = `(() => {
  const nativeCheck = ['fetch','eval','Function','WebSocket','postMessage'].map(k => ({
    api: k,
    native: /\\[native code\\]/.test(Function.prototype.toString.call(window[k]))
  }));
  const extScripts = [...document.scripts].filter(s => s.src && !s.src.startsWith(location.origin)).map(s => s.src);
  const iframes = [...document.querySelectorAll('iframe')].map(f => f.src || 'inline');
  console.table(nativeCheck);
  return { origin: location.origin, extScripts, iframes, swControlled: !!navigator.serviceWorker?.controller };
})();`;

const ALLOWED_LOCAL_SCRIPT_PREFIXES = [
  '/src/',
  '/assets/',
  '/@vite/',
  '/@react-refresh',
  '/@id/',
  '/node_modules/',
];

const ALLOWED_EXTERNAL_STYLE_HOSTS = ['https://fonts.googleapis.com'];

function isNativeCodeString(fnStr: string): boolean {
  return /\{\s*\[native code\]\s*\}|\[native code\]/.test(fnStr);
}

function isKnownHostBootstrapBridge(fnStr: string, baselineVerified?: boolean): boolean {
  if (baselineVerified !== true) return false;
  return (
    fnStr.includes('bootstrapChannel') ||
    fnStr.includes('createWebSocket') ||
    fnStr.includes('__aistudio')
  );
}

function isNativeViteOrTailwindStyle(attrs: Record<string, string>, cssText: string): boolean {
  if (attrs['data-vite-dev-id']) return true;
  if (/^\/\*!\s*tailwindcss/i.test(cssText.trim()) || /@layer\s+(properties|theme|base|components|utilities)\b/.test(cssText)) {
    return true;
  }
  return false;
}

/**
 * Pure risk classifier for any DOM node's tag, attributes, and text content.
 * Detects script injections, inline event handlers, javascript: URIs, foreign iframes, and CSS exfil rules.
 */
export function analyzeDomNodeRisk(
  tagNameRaw: string,
  attrs: Record<string, string>,
  textContent = '',
  opts?: { origin?: string; allowedSrcs?: string[]; isBaselineStyle?: boolean },
): {
  suspicious: boolean;
  category?: SecurityFindingCategory;
  severity?: SecurityFindingSeverity;
  reason?: string;
} {
  const tag = tagNameRaw.toLowerCase().trim();
  const origin = opts?.origin || '';
  const allowedSrcs = new Set(opts?.allowedSrcs || []);

  // 1. Check inline event attributes (on*) and javascript: URIs on ANY element
  for (const [kRaw, vRaw] of Object.entries(attrs || {})) {
    const k = kRaw.toLowerCase();
    const v = String(vRaw || '').trim();
    if (/^on[a-z]{2,}$/.test(k)) {
      return {
        suspicious: true,
        category: 'script-injection',
        severity: 'high',
        reason: `Inline event handler "${k}" detected on <${tag}>.`,
      };
    }
    if (
      (k === 'href' || k === 'src' || k === 'action' || k === 'formaction' || k === 'xlink:href' || k === 'data') &&
      /^\s*javascript\s*:/i.test(v)
    ) {
      return {
        suspicious: true,
        category: 'script-injection',
        severity: 'critical',
        reason: `Executable javascript: URI detected in attribute "${k}" on <${tag}>.`,
      };
    }
  }

  // 2. Script elements
  if (tag === 'script') {
    const src = (attrs.src || '').trim();
    const typeAttr = (attrs.type || '').trim().toLowerCase();

    if (src) {
      if (/^(data|blob|vbscript):/i.test(src)) {
        return {
          suspicious: true,
          category: 'script-injection',
          severity: 'critical',
          reason: `Dynamic non-bundle script source (${src.slice(0, 40)}) injected into page.`,
        };
      }
      if (allowedSrcs.has(src)) {
        return { suspicious: false };
      }
      const isSameOriginLocal =
        (origin && src.startsWith(origin + '/')) ||
        ALLOWED_LOCAL_SCRIPT_PREFIXES.some((p) => src.startsWith(p));
      if (!isSameOriginLocal) {
        return {
          suspicious: true,
          category: 'script-injection',
          severity: 'critical',
          reason: `Unrecognized external script "${src}" outside Parallax bundle allowlist.`,
        };
      }
      return { suspicious: false };
    }

    if (typeAttr === 'application/json' || typeAttr === 'application/ld+json') {
      return { suspicious: false };
    }
    const body = textContent.trim();
    const isVitePreamble =
      body.includes('$RefreshReg$') ||
      body.includes('__vite_plugin_react_preamble_installed__') ||
      body.includes('/@vite/client');
    if (body && !isVitePreamble) {
      return {
        suspicious: true,
        category: 'script-injection',
        severity: 'critical',
        reason: `Non-native inline executable <script> detected (${body.slice(0, 64)}…).`,
      };
    }
    return { suspicious: false };
  }

  // 3. Unexpected <iframe> overlays / MITM embeds
  if (tag === 'iframe') {
    const src = (attrs.src || '').trim();
    if (src && origin && src.startsWith(origin + '/')) {
      return { suspicious: false };
    }
    return {
      suspicious: true,
      category: 'overlay-hijack',
      severity: 'critical',
      reason: `Unexpected <iframe> (${src || 'srcdoc / inline'}) could overlay or intercept wallet actions.`,
    };
  }

  // 4. CSS injections (<style> or <link rel="stylesheet">)
  if (tag === 'link' && (attrs.rel || '').toLowerCase().includes('stylesheet')) {
    const href = (attrs.href || '').trim();
    if (!href || allowedSrcs.has(href)) return { suspicious: false };
    const isSameOrigin =
      (origin && href.startsWith(origin + '/')) ||
      href.startsWith('/src/') ||
      href.startsWith('/assets/') ||
      ALLOWED_EXTERNAL_STYLE_HOSTS.some((h) => href.startsWith(h));
    if (!isSameOrigin) {
      return {
        suspicious: true,
        category: 'css-injection',
        severity: 'high',
        reason: `Unrecognized external stylesheet "${href}" injected into document.`,
      };
    }
  }

  if (tag === 'style' || attrs.style) {
    const cssText = tag === 'style' ? textContent : attrs.style || '';
    // Allow native Vite/Tailwind bundle stylesheets cleanly
    if (tag === 'style' && (opts?.isBaselineStyle || isNativeViteOrTailwindStyle(attrs, cssText))) {
      return { suspicious: false };
    }
    if (/@import\s+url\s*\(/i.test(cssText) || /expression\s*\(|-moz-binding/i.test(cssText)) {
      return {
        suspicious: true,
        category: 'css-injection',
        severity: 'critical',
        reason: 'Active CSS @import/expression directive capable of script execution or exfiltration.',
      };
    }
    if (/url\s*\(\s*['"]?https?:\/\//i.test(cssText) && !cssText.includes('fonts.gstatic.com')) {
      return {
        suspicious: true,
        category: 'css-injection',
        severity: 'high',
        reason: 'External CSS url(...) beacon detected inside injected stylesheet.',
      };
    }
    if (
      tag === 'style' &&
      /(display\s*:\s*none\s*!important|visibility\s*:\s*hidden\s*!important|opacity\s*:\s*0\s*!important)/i.test(cssText) &&
      /(#root|data-balance|balance|signer|claimable|warning|table|main)/i.test(cssText)
    ) {
      return {
        suspicious: true,
        category: 'dom-hiding',
        severity: 'critical',
        reason: 'Injected CSS rule forces hiding of live ledger/wallet UI elements.',
      };
    }
  }

  return { suspicious: false };
}

/**
 * Pure check for DOM elements hiding critical financial/wallet text or floating clickjacking overlays.
 */
export function detectHiddenOrRedressedElement(
  styles: ElementStyleSnapshot,
  textContent = '',
  id = '',
  role = '',
): {
  suspicious: boolean;
  category?: SecurityFindingCategory;
  severity?: SecurityFindingSeverity;
  reason?: string;
} {
  if (id && KNOWN_SAFE_OVERLAY_IDS.has(id)) {
    return { suspicious: false };
  }

  const pos = (styles.position || '').toLowerCase();
  const zNum = Number.parseInt(styles.zIndex || '0', 10);
  const opacityNum = styles.opacity !== undefined ? Number.parseFloat(styles.opacity) : 1;

  if ((pos === 'fixed' || pos === 'absolute') && !Number.isNaN(zNum)) {
    if (zNum >= 9000 || (zNum >= 50 && opacityNum <= 0.05 && styles.pointerEvents !== 'none')) {
      return {
        suspicious: true,
        category: 'overlay-hijack',
        severity: 'critical',
        reason: `Suspicious ${pos} overlay (z-index ${zNum}, opacity ${opacityNum}) outside Parallax modal allowlist.`,
      };
    }
  }

  const trimmedText = textContent.trim();
  const hasSensitiveLedgerText =
    trimmedText.length > 0 &&
    /\b(XLM|BTC|ETH|USDC|USDT|balance|wallet|claimable|signer|warning|threshold|G[A-Z2-7]{10,}|0x[0-9a-fA-F]{10,}|bc1[a-z0-9]{10,})\b/i.test(
      trimmedText,
    );

  if (hasSensitiveLedgerText && role !== 'presentation') {
    const leftPx = Number.parseFloat(styles.left || '0');
    const topPx = Number.parseFloat(styles.top || '0');
    const fontPx = styles.fontSize ? Number.parseFloat(styles.fontSize) : 14;
    const isHidden =
      styles.display === 'none' ||
      styles.visibility === 'hidden' ||
      (!Number.isNaN(opacityNum) && opacityNum === 0) ||
      (!Number.isNaN(leftPx) && leftPx <= -1000) ||
      (!Number.isNaN(topPx) && topPx <= -1000) ||
      (!Number.isNaN(fontPx) && fontPx === 0) ||
      (styles.clip || '').replace(/\s+/g, '') === 'rect(0px,0px,0px,0px)';

    if (isHidden) {
      return {
        suspicious: true,
        category: 'dom-hiding',
        severity: 'critical',
        reason: `Element containing live wallet/asset data ("${trimmedText.slice(0, 48)}…") is hidden via CSS/layout tampering.`,
      };
    }
  }

  return { suspicious: false };
}

/**
 * Pure check comparing native API prototypes/globals against expected [native code] signatures & startup baselines.
 * Recognizes the host sandbox bootstrapChannel wrapper when identical to page bootstrap without false-alarming.
 */
export function checkNativeApiIntegrity(snap: NativeApiSnapshot): {
  intact: boolean;
  tamperedApis: string[];
  hostBridgeApis: string[];
  details: string[];
} {
  const tamperedApis: string[] = [];
  const hostBridgeApis: string[] = [];
  const details: string[] = [];

  const checks: { name: string; str?: string; baselineOk?: boolean }[] = [
    { name: 'window.fetch', str: snap.fetchStr, baselineOk: snap.fetchMatchesBaseline },
    { name: 'XMLHttpRequest.prototype.open', str: snap.xhrOpenStr, baselineOk: snap.xhrMatchesBaseline },
    { name: 'XMLHttpRequest.prototype.send', str: snap.xhrSendStr },
    { name: 'window.WebSocket', str: snap.webSocketStr, baselineOk: snap.webSocketMatchesBaseline },
    { name: 'Function', str: snap.functionStr },
    { name: 'eval', str: snap.evalStr },
    { name: 'window.postMessage', str: snap.postMessageStr, baselineOk: snap.postMessageMatchesBaseline },
    { name: 'navigator.clipboard.writeText', str: snap.clipboardWriteStr },
    { name: 'crypto.subtle.digest', str: snap.cryptoSubtleDigestStr },
    { name: 'JSON.parse', str: snap.jsonParseStr },
    { name: 'JSON.stringify', str: snap.jsonStringifyStr },
  ];

  for (const item of checks) {
    if (item.baselineOk === false) {
      tamperedApis.push(item.name);
      details.push(`${item.name} reference changed after initial page bootstrap (runtime hook detected).`);
      continue;
    }
    if (item.str && !isNativeCodeString(item.str)) {
      if (isKnownHostBootstrapBridge(item.str, item.baselineOk)) {
        hostBridgeApis.push(item.name);
      } else {
        tamperedApis.push(item.name);
        details.push(`${item.name} failed native-code signature check: ${item.str.slice(0, 80)}`);
      }
    }
  }

  return {
    intact: tamperedApis.length === 0,
    tamperedApis,
    hostBridgeApis,
    details,
  };
}

// ============================================================================
// Live Chrome / Firefox / Safari Connection & Diagnostic Helpers
// ============================================================================

export function detectCurrentBrowserEngine(): 'chrome' | 'firefox' | 'safari' | 'other' {
  if (typeof navigator === 'undefined') return 'other';
  const ua = navigator.userAgent || '';
  if (/Firefox\//i.test(ua) && !/Seamonkey/i.test(ua)) return 'firefox';
  if (/Safari\//i.test(ua) && !/Chrome|Chromium|Edg\//i.test(ua)) return 'safari';
  if (/Chrome|Chromium|Edg\//i.test(ua)) return 'chrome';
  return 'other';
}

export function collectLiveSessionAudit(): BrowserConnectionState['sessionAudit'] {
  if (typeof window === 'undefined' || typeof performance === 'undefined') {
    return {
      detectedEngine: 'other',
      userAgent: '',
      resourceCount: 0,
      externalDomains: [],
      cookiesEnabled: false,
      crossOriginIsolated: false,
    };
  }
  const resources = performance.getEntriesByType('resource') as PerformanceResourceTiming[];
  const externalDomains = new Set<string>();
  for (const r of resources) {
    try {
      const u = new URL(r.name);
      if (u.origin !== window.location.origin) externalDomains.add(u.origin);
    } catch {
      // ignore relative/opaque entries
    }
  }
  return {
    detectedEngine: detectCurrentBrowserEngine(),
    userAgent: navigator.userAgent || '',
    resourceCount: resources.length,
    externalDomains: Array.from(externalDomains).slice(0, 20),
    cookiesEnabled: navigator.cookieEnabled,
    crossOriginIsolated: Boolean(window.crossOriginIsolated),
  };
}

export async function connectToBrowserDevTools(
  target: 'chrome' | 'firefox' | 'safari',
  customEndpoint?: string,
  options?: { updateSnapshot?: boolean },
): Promise<BrowserConnectionState> {
  const endpoint = (customEndpoint || BROWSER_CONNECT_PROFILES[target].defaultEndpoint).trim().replace(/\/+$/, '');
  const sessionAudit = collectLiveSessionAudit();
  const connectedAt = new Date().toISOString();
  const shouldSyncSnapshot = options?.updateSnapshot !== false;

  const commitConn = (state: BrowserConnectionState): BrowserConnectionState => {
    if (shouldSyncSnapshot) {
      snapshot = { ...snapshot, mcpConnection: state };
      emit();
    }
    return state;
  };

  // 1. Direct Browser Loopback Probe (works from user's own browser when targeting local 127.0.0.1/localhost & CORS allowed)
  const isLoopback = /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/i.test(endpoint);
  if (isLoopback && typeof window !== 'undefined') {
    const startMs = performance.now();
    try {
      const ctrl = new AbortController();
      const timer = window.setTimeout(() => ctrl.abort(), 1100);
      if (target === 'chrome' || target === 'firefox') {
        const verRes = await fetch(`${endpoint}/json/version`, { signal: ctrl.signal });
        window.clearTimeout(timer);
        if (verRes.ok) {
          const verJson = (await verRes.json()) as Record<string, string>;
          const listRes = await fetch(`${endpoint}/json/list`).catch(() => null);
          const rawTargets = listRes && listRes.ok ? ((await listRes.json()) as Record<string, string>[]) : [];
          return commitConn({
            target,
            endpoint,
            transport: 'direct-browser-loopback',
            remoteConnected: true,
            protocol: target === 'chrome' ? 'Chrome DevTools Protocol (CDP)' : 'Firefox Remote Debugging / CDP',
            browserInfo: verJson.Browser || verJson['User-Agent'] || `${target} remote debugger`,
            webSocketDebuggerUrl: verJson.webSocketDebuggerUrl || null,
            targets: rawTargets.slice(0, 20).map((t) => ({
              id: t.id || '',
              title: t.title || '(untitled tab)',
              url: t.url || '',
              type: t.type || 'page',
              webSocketDebuggerUrl: t.webSocketDebuggerUrl || '',
            })),
            probeDurationMs: Math.round(performance.now() - startMs),
            sessionAudit,
            connectedAt,
          });
        }
      } else {
        const sRes = await fetch(`${endpoint}/status`, { signal: ctrl.signal });
        window.clearTimeout(timer);
        if (sRes.ok) {
          const sJson = (await sRes.json()) as { value?: { message?: string } };
          return commitConn({
            target,
            endpoint,
            transport: 'direct-browser-loopback',
            remoteConnected: true,
            protocol: 'Safari WebDriver (safaridriver)',
            browserInfo: sJson.value?.message || 'safaridriver active',
            targets: [],
            probeDurationMs: Math.round(performance.now() - startMs),
            sessionAudit,
            connectedAt,
          });
        }
      }
    } catch {
      // Fall through to server-side probe (handles tunnel URLs and local server hosting)
    }
  }

  // 2. Server-side probe (/api/devtools/connect)
  try {
    const res = await fetch('/api/devtools/connect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target, endpointUrl: endpoint }),
    });
    const text = await res.text();
    let json: Record<string, unknown> = {};
    try {
      json = JSON.parse(text) as Record<string, unknown>;
    } catch {
      return commitConn({
        target,
        endpoint,
        transport: 'unreachable',
        remoteConnected: false,
        protocol: `${target.toUpperCase()} DevTools`,
        browserInfo: 'Server probe returned non-JSON',
        targets: [],
        error: `HTTP ${res.status} returned non-JSON from /api/devtools/connect`,
        sessionAudit,
        connectedAt,
      });
    }

    return commitConn({
      target,
      endpoint: String(json.endpoint || endpoint),
      transport: json.reachable ? 'server-bridge' : 'unreachable',
      remoteConnected: Boolean(json.reachable),
      wsAttached: Boolean(json.wsAttached),
      attachedTargetId: typeof json.attachedTargetId === 'string' ? json.attachedTargetId : null,
      attachedTargetTitle: typeof json.attachedTargetTitle === 'string' ? json.attachedTargetTitle : null,
      mcpEndpoint: typeof json.mcpEndpoint === 'string' ? json.mcpEndpoint : '/api/mcp/devtools',
      protocol: String(json.protocol || `${target} DevTools`),
      browserInfo: String(
        json.browserInfo || (json.reachable ? `${target} debugger active` : 'Remote debug port unreachable'),
      ),
      webSocketDebuggerUrl: typeof json.webSocketDebuggerUrl === 'string' ? json.webSocketDebuggerUrl : null,
      targets: Array.isArray(json.targets) ? (json.targets as BrowserTargetTab[]) : [],
      error: typeof json.error === 'string' ? json.error : undefined,
      probeDurationMs: typeof json.probeDurationMs === 'number' ? json.probeDurationMs : undefined,
      sessionAudit,
      connectedAt,
    });
  } catch (err) {
    return commitConn({
      target,
      endpoint,
      transport: 'unreachable',
      remoteConnected: false,
      wsAttached: false,
      mcpEndpoint: '/api/mcp/devtools',
      protocol: `${target.toUpperCase()} DevTools`,
      browserInfo: 'Network error probing DevTools bridge',
      targets: [],
      error: err instanceof Error ? err.message : 'Unable to probe DevTools bridge',
      sessionAudit,
      connectedAt,
    });
  }
}

export async function attachDevToolsTarget(targetId: string): Promise<{ ok: boolean; error?: string }> {
  try {
    const res = await fetch('/api/devtools/attach', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ targetId }),
    });
    const json = (await res.json()) as Record<string, unknown>;
    if (snapshot.mcpConnection) {
      snapshot = {
        ...snapshot,
        mcpConnection: {
          ...snapshot.mcpConnection,
          wsAttached: Boolean(json.cdpConnected),
          attachedTargetId:
            (json.attachedTarget as { id?: string } | null)?.id || snapshot.mcpConnection.attachedTargetId || null,
          attachedTargetTitle:
            (json.attachedTarget as { title?: string } | null)?.title || snapshot.mcpConnection.attachedTargetTitle || null,
        },
      };
      emit();
    }
    return { ok: Boolean(json.ok), error: typeof json.error === 'string' ? json.error : undefined };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : 'Failed to attach CDP target' };
  }
}

export async function disconnectDevTools(): Promise<void> {
  try {
    await fetch('/api/devtools/disconnect', { method: 'POST' });
  } catch {
    // ignore disconnect network error
  }
  if (snapshot.mcpConnection) {
    snapshot = {
      ...snapshot,
      mcpConnection: {
        ...snapshot.mcpConnection,
        remoteConnected: false,
        wsAttached: false,
        attachedTargetId: null,
        attachedTargetTitle: null,
      },
    };
    emit();
  }
}

export async function autoDiscoverBrowserDevTools(customEndpoint?: string): Promise<BrowserConnectionState> {
  snapshot = { ...snapshot, mcpAutoProbing: true };
  emit();

  try {
    const engine = detectCurrentBrowserEngine();
    const order: ('chrome' | 'firefox' | 'safari')[] =
      engine === 'firefox'
        ? ['firefox', 'chrome', 'safari']
        : engine === 'safari'
          ? ['safari', 'chrome', 'firefox']
          : ['chrome', 'firefox', 'safari'];

    if (customEndpoint && customEndpoint.trim()) {
      const customRes = await connectToBrowserDevTools(order[0], customEndpoint.trim(), { updateSnapshot: true });
      return customRes;
    }

    let firstFailure: BrowserConnectionState | null = null;
    for (const target of order) {
      const attempt = await connectToBrowserDevTools(target, undefined, { updateSnapshot: false });
      if (attempt.remoteConnected) {
        snapshot = { ...snapshot, mcpConnection: attempt };
        emit();
        return attempt;
      }
      if (!firstFailure) firstFailure = attempt;
    }

    const finalState =
      firstFailure ||
      (await connectToBrowserDevTools(order[0], undefined, { updateSnapshot: false }));
    snapshot = { ...snapshot, mcpConnection: finalState };
    emit();
    return finalState;
  } finally {
    snapshot = { ...snapshot, mcpAutoProbing: false };
    emit();
  }
}

// ============================================================================
// Continuous Runtime Monitor Singleton (DOM + CSS + Prototype + MCP Bridge)
// ============================================================================

const listeners = new Set<() => void>();
let baselineCaptured = false;
let baselineFetch: unknown = null;
let baselineXhrOpen: unknown = null;
let baselineWebSocket: unknown = null;
let baselinePostMessage: unknown = null;
const baselineScripts = new Set<string>();
const baselineStylesheets = new Set<string>();
const baselineStyleElements = new WeakSet<Element>();
const flaggedNodeRefs = new Map<string, Element>();
let observerStarted = false;
let rescanTimer: number | null = null;
let monitorSweepInterval: number | null = null;

let snapshot: SecurityMonitorSnapshot = {
  scanning: false,
  lastScanAt: '',
  scanCount: 0,
  autoQuarantine: false,
  apisLocked: false,
  baselineCaptured: false,
  status: 'clean',
  tamperedApis: [],
  hostBridgeApis: [],
  activeFindings: [],
  quarantinedLog: [],
  serviceWorkerCount: 0,
  cspPresent: false,
  baselineScripts: [],
  baselineStylesheets: [],
  mcpAutoProbing: false,
  mcpConnection: null,
};

function emit() {
  for (const fn of listeners) fn();
}

function captureBaseline() {
  if (baselineCaptured || typeof window === 'undefined' || typeof document === 'undefined') return;
  baselineCaptured = true;
  baselineFetch = window.fetch;
  baselineXhrOpen = window.XMLHttpRequest?.prototype?.open;
  baselineWebSocket = window.WebSocket;
  baselinePostMessage = window.postMessage;

  document.querySelectorAll('script[src]').forEach((el) => {
    const src = el.getAttribute('src');
    if (src) baselineScripts.add(src);
  });
  document.querySelectorAll('link[rel~="stylesheet"]').forEach((el) => {
    const href = el.getAttribute('href');
    if (href) baselineStylesheets.add(href);
  });
  document.querySelectorAll('style').forEach((el) => {
    baselineStyleElements.add(el);
  });

  snapshot = {
    ...snapshot,
    baselineCaptured: true,
    baselineScripts: Array.from(baselineScripts),
    baselineStylesheets: Array.from(baselineStylesheets),
  };
}

function safeFnToString(fn: unknown): string {
  if (typeof fn !== 'function') return String(fn);
  try {
    return Function.prototype.toString.call(fn);
  } catch {
    return 'unavailable';
  }
}

function getAttrsMap(el: Element): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < el.attributes.length; i++) {
    const attr = el.attributes[i];
    out[attr.name] = attr.value;
  }
  return out;
}

export async function runFullSecuritySweep(): Promise<SecurityMonitorSnapshot> {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return snapshot;
  }

  captureBaseline();
  snapshot = { ...snapshot, scanning: true };
  emit();

  const nowIso = new Date().toISOString();
  const findings: SecurityFinding[] = [];
  flaggedNodeRefs.clear();

  const origin = window.location.origin;
  const allowedSrcs = [...Array.from(baselineScripts), ...Array.from(baselineStylesheets)];

  // 1. Native API Integrity (distinguishes genuine post-load/unknown overrides from verified host iframe bridge)
  const apiSnap: NativeApiSnapshot = {
    fetchStr: safeFnToString(window.fetch),
    xhrOpenStr: safeFnToString(window.XMLHttpRequest?.prototype?.open),
    xhrSendStr: safeFnToString(window.XMLHttpRequest?.prototype?.send),
    webSocketStr: safeFnToString(window.WebSocket),
    functionStr: safeFnToString(window.Function),
    evalStr: safeFnToString(window.eval),
    postMessageStr: safeFnToString(window.postMessage),
    clipboardWriteStr: navigator.clipboard?.writeText ? safeFnToString(navigator.clipboard.writeText) : undefined,
    cryptoSubtleDigestStr: window.crypto?.subtle?.digest ? safeFnToString(window.crypto.subtle.digest) : undefined,
    jsonParseStr: safeFnToString(JSON.parse),
    jsonStringifyStr: safeFnToString(JSON.stringify),
    fetchMatchesBaseline: baselineFetch ? window.fetch === baselineFetch : true,
    xhrMatchesBaseline: baselineXhrOpen ? window.XMLHttpRequest?.prototype?.open === baselineXhrOpen : true,
    webSocketMatchesBaseline: baselineWebSocket ? window.WebSocket === baselineWebSocket : true,
    postMessageMatchesBaseline: baselinePostMessage ? window.postMessage === baselinePostMessage : true,
  };

  const apiCheck = checkNativeApiIntegrity(apiSnap);
  for (let i = 0; i < apiCheck.tamperedApis.length; i++) {
    findings.push({
      id: `api-${apiCheck.tamperedApis[i]}`,
      category: 'api-override',
      severity: 'critical',
      title: `API Override Detected: ${apiCheck.tamperedApis[i]}`,
      detail: apiCheck.details[i],
      target: apiCheck.tamperedApis[i],
      detectedAt: nowIso,
    });
  }

  // 2. DOM Scripts, Styles, Links, Iframes, and Inline Event/JS Attributes
  const inspectedNodes = document.querySelectorAll('script, style, link[rel~="stylesheet"], iframe');
  inspectedNodes.forEach((el, idx) => {
    const attrs = getAttrsMap(el);
    const isBaselineStyle = el.tagName.toLowerCase() === 'style' && baselineStyleElements.has(el);
    const risk = analyzeDomNodeRisk(el.tagName, attrs, el.textContent || '', {
      origin,
      allowedSrcs,
      isBaselineStyle,
    });
    if (risk.suspicious && risk.category && risk.severity && risk.reason) {
      const fid = `dom-${el.tagName.toLowerCase()}-${idx}`;
      flaggedNodeRefs.set(fid, el);
      findings.push({
        id: fid,
        category: risk.category,
        severity: risk.severity,
        title: `Injected <${el.tagName.toLowerCase()}> Anomaly`,
        detail: risk.reason,
        target: attrs.src || attrs.href || el.tagName.toLowerCase(),
        detectedAt: nowIso,
      });
    }
  });

  // Scan interactive DOM elements for inline on* handlers or javascript: URIs
  const interactiveAll = document.querySelectorAll('a, form, button, img, svg, div, span, input');
  let inlineEventCount = 0;
  interactiveAll.forEach((el) => {
    for (let i = 0; i < el.attributes.length; i++) {
      const a = el.attributes[i];
      if (
        /^on[a-z]{2,}$/i.test(a.name) ||
        (/^(href|src|action|formaction)$/i.test(a.name) && /^\s*javascript:/i.test(a.value))
      ) {
        inlineEventCount++;
        const fid = `inline-attr-${inlineEventCount}`;
        flaggedNodeRefs.set(fid, el);
        findings.push({
          id: fid,
          category: 'script-injection',
          severity: 'critical',
          title: `Inline Handler / JS URI on <${el.tagName.toLowerCase()}>`,
          detail: `Attribute ${a.name}="${a.value.slice(0, 60)}" injected into active DOM.`,
          target: `<${el.tagName.toLowerCase()} ${a.name}>`,
          detectedAt: nowIso,
        });
      }
    }
  });

  // 3. CSSStyleSheet inspection (skips Vite/Tailwind baseline sheets cleanly)
  try {
    for (let sIdx = 0; sIdx < document.styleSheets.length; sIdx++) {
      const sheet = document.styleSheets[sIdx];
      const ownerNode = sheet.ownerNode as Element | null;
      if (ownerNode && (baselineStyleElements.has(ownerNode) || ownerNode.getAttribute?.('data-vite-dev-id'))) {
        continue;
      }
      const href = sheet.href || '';
      if (
        href &&
        !allowedSrcs.includes(href) &&
        !href.startsWith(origin + '/') &&
        !ALLOWED_EXTERNAL_STYLE_HOSTS.some((h) => href.startsWith(h))
      ) {
        findings.push({
          id: `sheet-ext-${sIdx}`,
          category: 'css-injection',
          severity: 'high',
          title: 'Foreign Active CSSStylesheet',
          detail: `Stylesheet ${href} is loaded outside Parallax origin.`,
          target: href,
          detectedAt: nowIso,
        });
      }
      try {
        const rules = sheet.cssRules;
        for (let rIdx = 0; rIdx < Math.min(rules.length, 300); rIdx++) {
          const cssText = rules[rIdx].cssText || '';
          if (/^@layer\s+(base|properties|theme|utilities)/i.test(cssText.trim())) continue;
          if (
            /(display\s*:\s*none\s*!important|visibility\s*:\s*hidden\s*!important)/i.test(cssText) &&
            /(#root|data-balance|balance|claimable|signer|main)/i.test(cssText)
          ) {
            findings.push({
              id: `css-rule-${sIdx}-${rIdx}`,
              category: 'dom-hiding',
              severity: 'critical',
              title: 'Injected CSS Hiding Rule Detected',
              detail: cssText.slice(0, 120),
              target: href || 'inline-stylesheet',
              detectedAt: nowIso,
            });
          }
        }
      } catch {
        // Cross-origin stylesheet
      }
    }
  } catch {
    // ignore stylesheet iteration errors
  }

  // 4. Hidden Wallet Data & Foreign Clickjacking Overlays
  const checkEls = document.querySelectorAll('body > *, #root main, #root table, [data-balance], [data-wallet-metric]');
  checkEls.forEach((el, idx) => {
    const id = el.id || '';
    if (KNOWN_SAFE_OVERLAY_IDS.has(id)) return;
    if (
      el.closest('#bot-drawer') ||
      el.closest('#bot-dock') ||
      el.closest('#reveal-gate-modal') ||
      el.closest('#approve-tx-modal')
    ) {
      return;
    }
    const cs = window.getComputedStyle(el);
    const hiddenCheck = detectHiddenOrRedressedElement(
      {
        display: cs.display,
        visibility: cs.visibility,
        opacity: cs.opacity,
        position: cs.position,
        zIndex: cs.zIndex,
        left: cs.left,
        top: cs.top,
        fontSize: cs.fontSize,
        clip: cs.clip,
        pointerEvents: cs.pointerEvents,
      },
      el.textContent || '',
      id,
      el.getAttribute('role') || '',
    );
    if (hiddenCheck.suspicious && hiddenCheck.category && hiddenCheck.severity && hiddenCheck.reason) {
      const fid = `layout-${idx}-${id || el.tagName.toLowerCase()}`;
      flaggedNodeRefs.set(fid, el);
      findings.push({
        id: fid,
        category: hiddenCheck.category,
        severity: hiddenCheck.severity,
        title: hiddenCheck.category === 'overlay-hijack' ? 'Unauthorized High-Z Overlay' : 'Hidden Ledger Data Detected',
        detail: hiddenCheck.reason,
        target: id ? `#${id}` : el.tagName.toLowerCase(),
        detectedAt: nowIso,
      });
    }
  });

  // 5. CSP meta & Service Worker inspection
  const cspPresent = Boolean(document.querySelector('meta[http-equiv="Content-Security-Policy"]'));
  let swCount = 0;
  if (navigator.serviceWorker?.getRegistrations) {
    try {
      const regs = await navigator.serviceWorker.getRegistrations();
      swCount = regs.length;
      if (swCount > 0) {
        findings.push({
          id: 'sw-registered',
          category: 'service-worker',
          severity: 'high',
          title: `Active Service Worker (${swCount})`,
          detail: 'Unexpected Service Worker registration can intercept network requests.',
          target: regs.map((r) => r.scope).join(', '),
          detectedAt: nowIso,
        });
      }
    } catch {
      // ignore SW access error
    }
  }

  let updatedQuarantined = snapshot.quarantinedLog;
  let remainingFindings = findings;
  if (snapshot.autoQuarantine && flaggedNodeRefs.size > 0) {
    const res = quarantineFlaggedElementsInternal(findings);
    updatedQuarantined = [...res.newlyQuarantined, ...updatedQuarantined].slice(0, 40);
    remainingFindings = res.remaining;
  }

  const hasCritical = remainingFindings.some((f) => f.severity === 'critical');
  const hasHigh = remainingFindings.some((f) => f.severity === 'high' || f.severity === 'medium');

  snapshot = {
    ...snapshot,
    scanning: false,
    lastScanAt: nowIso,
    scanCount: snapshot.scanCount + 1,
    status: hasCritical ? 'compromised' : hasHigh ? 'warning' : 'clean',
    tamperedApis: apiCheck.tamperedApis,
    hostBridgeApis: apiCheck.hostBridgeApis,
    activeFindings: remainingFindings,
    quarantinedLog: updatedQuarantined,
    serviceWorkerCount: swCount,
    cspPresent,
  };
  emit();
  return snapshot;
}

function quarantineFlaggedElementsInternal(currentFindings: SecurityFinding[]): {
  newlyQuarantined: SecurityFinding[];
  remaining: SecurityFinding[];
} {
  const newlyQuarantined: SecurityFinding[] = [];
  const remaining: SecurityFinding[] = [];

  for (const finding of currentFindings) {
    const el = flaggedNodeRefs.get(finding.id);
    if (!el) {
      remaining.push(finding);
      continue;
    }

    try {
      if (finding.category === 'dom-hiding') {
        const htmlEl = el as HTMLElement;
        htmlEl.style.removeProperty('display');
        htmlEl.style.removeProperty('visibility');
        htmlEl.style.removeProperty('opacity');
        htmlEl.style.removeProperty('clip');
        htmlEl.style.removeProperty('left');
        htmlEl.style.removeProperty('top');
        newlyQuarantined.push({ ...finding, quarantined: true });
      } else if (
        finding.category === 'script-injection' ||
        finding.category === 'css-injection' ||
        finding.category === 'overlay-hijack'
      ) {
        const tag = el.tagName.toLowerCase();
        if (
          tag === 'script' ||
          tag === 'iframe' ||
          tag === 'style' ||
          tag === 'link' ||
          finding.category === 'overlay-hijack'
        ) {
          el.remove();
        } else {
          const toRemove: string[] = [];
          for (let i = 0; i < el.attributes.length; i++) {
            const attr = el.attributes[i];
            if (
              /^on[a-z]{2,}$/i.test(attr.name) ||
              (/^(href|src|action|formaction)$/i.test(attr.name) && /^\s*javascript:/i.test(attr.value))
            ) {
              toRemove.push(attr.name);
            }
          }
          toRemove.forEach((name) => el.removeAttribute(name));
        }
        newlyQuarantined.push({ ...finding, quarantined: true });
      } else {
        remaining.push(finding);
      }
    } catch {
      remaining.push(finding);
    }
  }

  flaggedNodeRefs.clear();
  return { newlyQuarantined, remaining };
}

export function quarantineSuspiciousNodes(): number {
  const { newlyQuarantined, remaining } = quarantineFlaggedElementsInternal(snapshot.activeFindings);
  const hasCritical = remaining.some((f) => f.severity === 'critical');
  const hasHigh = remaining.some((f) => f.severity === 'high' || f.severity === 'medium');
  snapshot = {
    ...snapshot,
    activeFindings: remaining,
    quarantinedLog: [...newlyQuarantined, ...snapshot.quarantinedLog].slice(0, 40),
    status: hasCritical ? 'compromised' : hasHigh ? 'warning' : 'clean',
  };
  emit();
  void runFullSecuritySweep();
  return newlyQuarantined.length;
}

export function toggleAutoQuarantine(): boolean {
  const next = !snapshot.autoQuarantine;
  snapshot = { ...snapshot, autoQuarantine: next };
  emit();
  if (next) {
    quarantineSuspiciousNodes();
  }
  return next;
}

export function freezeNativeApis(): { ok: boolean; locked: string[]; note: string } {
  if (typeof window === 'undefined') {
    return { ok: false, locked: [], note: 'Browser context unavailable' };
  }
  const locked: string[] = [];
  const targets: { obj: object; prop: string; label: string }[] = [
    { obj: window, prop: 'fetch', label: 'window.fetch' },
    { obj: window, prop: 'postMessage', label: 'window.postMessage' },
    { obj: JSON, prop: 'parse', label: 'JSON.parse' },
    { obj: JSON, prop: 'stringify', label: 'JSON.stringify' },
  ];
  for (const t of targets) {
    try {
      const desc = Object.getOwnPropertyDescriptor(t.obj, t.prop);
      if (!desc || desc.configurable) {
        Object.defineProperty(t.obj, t.prop, {
          value: (t.obj as Record<string, unknown>)[t.prop],
          writable: false,
          configurable: false,
        });
        locked.push(t.label);
      }
    } catch {
      // Property may already be non-configurable
    }
  }
  snapshot = { ...snapshot, apisLocked: true };
  emit();
  return {
    ok: true,
    locked,
    note:
      locked.length > 0
        ? `Locked ${locked.join(', ')} against runtime monkey-patching in this tab.`
        : 'Native API descriptors already frozen or restricted by host runtime.',
  };
}

export function buildForensicTelemetry(currentPath = '/'): Record<string, unknown> {
  return {
    origin: typeof window !== 'undefined' ? window.location.origin : '',
    currentPath,
    scanCount: snapshot.scanCount,
    lastScanAt: snapshot.lastScanAt,
    status: snapshot.status,
    autoQuarantine: snapshot.autoQuarantine,
    apisLocked: snapshot.apisLocked,
    cspPresent: snapshot.cspPresent,
    serviceWorkerCount: snapshot.serviceWorkerCount,
    tamperedApis: snapshot.tamperedApis,
    hostBridgeApis: snapshot.hostBridgeApis,
    activeFindings: snapshot.activeFindings,
    recentQuarantinedCount: snapshot.quarantinedLog.length,
    baselineScriptsCount: snapshot.baselineScripts.length,
    baselineStylesheetsCount: snapshot.baselineStylesheets.length,
    sessionAudit: collectLiveSessionAudit(),
  };
}

export function startContinuousSecurityMonitor() {
  if (observerStarted || typeof window === 'undefined' || typeof document === 'undefined') return;
  observerStarted = true;
  captureBaseline();
  void runFullSecuritySweep();

  const observer = new MutationObserver(() => {
    if (rescanTimer !== null) return;
    rescanTimer = window.setTimeout(() => {
      rescanTimer = null;
      void runFullSecuritySweep();
    }, 350);
  });

  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ['src', 'href', 'style', 'class', 'hidden', 'onload', 'onerror', 'onclick'],
  });

  monitorSweepInterval = window.setInterval(() => {
    void runFullSecuritySweep();
  }, 3500);
}

export function stopContinuousSecurityMonitorForTest() {
  if (monitorSweepInterval !== null && typeof window !== 'undefined') {
    window.clearInterval(monitorSweepInterval);
    monitorSweepInterval = null;
  }
  observerStarted = false;
}

export function getSecurityMonitorSnapshot(): SecurityMonitorSnapshot {
  return snapshot;
}

export function subscribeSecurityMonitor(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useSecurityMonitor(): SecurityMonitorSnapshot {
  return useSyncExternalStore(subscribeSecurityMonitor, getSecurityMonitorSnapshot, getSecurityMonitorSnapshot);
}
