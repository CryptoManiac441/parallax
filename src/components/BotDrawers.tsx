import React, { useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  Check,
  CheckCircle2,
  Copy,
  Globe,
  Link2,
  Loader2,
  Lock,
  RefreshCw,
  Send,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
  XCircle,
} from 'lucide-react';
import {
  attachDevToolsTarget,
  autoDiscoverBrowserDevTools,
  BROWSER_CONNECT_PROFILES,
  buildForensicTelemetry,
  connectToBrowserDevTools,
  detectCurrentBrowserEngine,
  DEVTOOLS_CONSOLE_VERIFY_SNIPPET,
  disconnectDevTools,
  freezeNativeApis,
  quarantineSuspiciousNodes,
  runFullSecuritySweep,
  startContinuousSecurityMonitor,
  toggleAutoQuarantine,
  useSecurityMonitor,
} from '../lib/browserSecurityDebugger';

interface ChatTurn {
  role: 'user' | 'model';
  text: string;
  toolsExecuted?: string[];
}

const BOT1_STARTERS = [
  'Check my loaded wallets & tell me which claimable balances or assets I can move right now.',
  'Which wallet & asset gives me the highest-value permitted transaction?',
  'Walk me step-by-step from wallet unlock to signing a Stellar claimable or payment.',
  'Check mainnet ETH/Base gas tiers and spot prices before staging.',
];

const BOT2_STARTERS = [
  'Audit my current browser DOM, CSS stylesheets, and native API integrity telemetry.',
  'Walk me through step-by-step connecting Chrome, Firefox, or Safari MCP DevTools.',
  'How do I verify in DevTools that no extension or stylesheet is hiding balances?',
  'What strict CSP headers and runtime freezes stop DOM redressing & fetch tampering?',
];

async function safeParseApiJson(res: Response): Promise<{ parsed: Record<string, unknown> | null; rawText: string }> {
  const rawText = await res.text();
  try {
    return { parsed: JSON.parse(rawText) as Record<string, unknown>, rawText };
  } catch {
    return { parsed: null, rawText };
  }
}

function detectInitialOs(): 'mac' | 'win' | 'linux' {
  if (typeof navigator === 'undefined') return 'mac';
  const pf = `${navigator.platform || ''} ${navigator.userAgent || ''}`.toLowerCase();
  if (pf.includes('win')) return 'win';
  if (pf.includes('linux')) return 'linux';
  return 'mac';
}

export function BotDrawers({
  currentPath,
  onNavigate,
}: {
  currentPath: string;
  onNavigate: (path: string) => void;
}) {
  const sec = useSecurityMonitor();
  const [openBot, setOpenBot] = useState<'guide' | 'debugger' | null>(null);

  // Bot 1 state
  const [guideInput, setGuideInput] = useState('');
  const [guideBusy, setGuideBusy] = useState(false);
  const [guideTurns, setGuideTurns] = useState<ChatTurn[]>([
    {
      role: 'model',
      text: 'Parallax Wallet-to-Transaction Guide ready. Ask about any loaded wallet, claimable balance, signer weight, issuer authority, reserve limit, or mainnet transaction flow.',
    },
  ]);

  // Bot 2 state
  const [dbgInput, setDbgInput] = useState('');
  const [dbgBusy, setDbgBusy] = useState(false);
  const [shieldMessage, setShieldMessage] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [connectBusy, setConnectBusy] = useState<'chrome' | 'firefox' | 'safari' | 'auto' | null>(null);
  const [selectedOs, setSelectedOs] = useState<'mac' | 'win' | 'linux'>(detectInitialOs);
  const [selectedBrowserTab, setSelectedBrowserTab] = useState<'chrome' | 'firefox' | 'safari'>(() => {
    const eng = detectCurrentBrowserEngine();
    return eng === 'firefox' || eng === 'safari' ? eng : 'chrome';
  });
  const [customDebugUrl, setCustomDebugUrl] = useState('');
  const [showSetupGuide, setShowSetupGuide] = useState(true);
  const [dbgTurns, setDbgTurns] = useState<ChatTurn[]>([
    {
      role: 'model',
      text: 'Browser, DevTools & MCP Security Debugger active. Live DOM/CSS/API scanning runs automatically in this tab, and the MCP status bar above shows whether an external Chrome, Firefox, or Safari debug port is connected.',
    },
  ]);

  const browserConn = sec.mcpConnection;

  useEffect(() => {
    startContinuousSecurityMonitor();
    void autoDiscoverBrowserDevTools();
  }, []);

  useEffect(() => {
    if (openBot === 'debugger') {
      void autoDiscoverBrowserDevTools(customDebugUrl || undefined);
    }
  }, [openBot]);

  const sendGuideMessage = async (textRaw?: string) => {
    const prompt = (textRaw ?? guideInput).trim();
    if (!prompt || guideBusy) return;
    if (!textRaw) setGuideInput('');
    const nextHistory = [...guideTurns, { role: 'user' as const, text: prompt }];
    setGuideTurns(nextHistory);
    setGuideBusy(true);
    try {
      const res = await fetch('/api/ai/assist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: prompt,
          history: nextHistory.slice(-10),
          wizardContext: { currentPath },
        }),
      });
      const { parsed, rawText } = await safeParseApiJson(res);
      const reply = parsed
        ? parsed.ok
          ? String(parsed.reply || '')
          : String(parsed.error || 'Advisor request failed.')
        : `Server returned HTTP ${res.status} (non-JSON). If the dev server just restarted, refresh once and retry. Preview: ${rawText.slice(0, 120)}`;
      setGuideTurns((prev) => [...prev, { role: 'model', text: reply }]);
    } catch (err) {
      setGuideTurns((prev) => [
        ...prev,
        { role: 'model', text: err instanceof Error ? err.message : 'Network error calling /api/ai/assist.' },
      ]);
    } finally {
      setGuideBusy(false);
    }
  };

  const sendDebuggerMessage = async (textRaw?: string) => {
    const prompt = (textRaw ?? dbgInput).trim();
    if (!prompt || dbgBusy) return;
    if (!textRaw) setDbgInput('');
    const latest = await runFullSecuritySweep();
    const nextHistory = [...dbgTurns, { role: 'user' as const, text: prompt }];
    setDbgTurns(nextHistory);
    setDbgBusy(true);
    try {
      const res = await fetch('/api/ai/security-debugger', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: prompt,
          history: nextHistory.slice(-10),
          telemetry: {
            ...buildForensicTelemetry(currentPath),
            liveScanStatus: latest.status,
            activeFindings: latest.activeFindings,
            browserConnection: latest.mcpConnection,
          },
        }),
      });
      const { parsed, rawText } = await safeParseApiJson(res);
      const reply = parsed
        ? parsed.ok
          ? String(parsed.reply || '')
          : String(parsed.error || 'Security debugger AI request failed.')
        : `Server returned HTTP ${res.status} (non-JSON). Refresh once or check backend status. Preview: ${rawText.slice(0, 120)}`;
      const toolsExecuted = Array.isArray(parsed?.toolsExecuted)
        ? parsed.toolsExecuted.map(String)
        : undefined;
      setDbgTurns((prev) => [...prev, { role: 'model', text: reply, toolsExecuted }]);
    } catch (err) {
      setDbgTurns((prev) => [
        ...prev,
        {
          role: 'model',
          text: err instanceof Error ? err.message : 'Network error calling /api/ai/security-debugger.',
        },
      ]);
    } finally {
      setDbgBusy(false);
    }
  };

  const handleConnectBrowser = async (target: 'chrome' | 'firefox' | 'safari') => {
    setSelectedBrowserTab(target);
    setConnectBusy(target);
    try {
      const endpointOverride = customDebugUrl.trim() || BROWSER_CONNECT_PROFILES[target].defaultEndpoint;
      await connectToBrowserDevTools(target, endpointOverride);
    } finally {
      setConnectBusy(null);
    }
  };

  const handleAutoDiscover = async () => {
    setConnectBusy('auto');
    try {
      await autoDiscoverBrowserDevTools(customDebugUrl || undefined);
    } finally {
      setConnectBusy(null);
    }
  };

  const handleCopy = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1600);
    } catch {
      // ignore clipboard errors
    }
  };

  const anomalyCount = sec.activeFindings.length;
  const mcpConnected = Boolean(browserConn?.remoteConnected);
  const statusTone =
    sec.status === 'compromised'
      ? 'border-rose-400/50 bg-rose-500/20 text-rose-200'
      : sec.status === 'warning'
        ? 'border-amber-400/50 bg-amber-500/20 text-amber-200'
        : 'border-[#53eabc]/35 bg-[#0e1a17]/95 text-[#53eabc]';

  const activeProfile = BROWSER_CONNECT_PROFILES[selectedBrowserTab];
  const osLaunchCmd = activeProfile.launchCommandsByOs[selectedOs];

  return (
    <>
      {/* Floating bottom-right compact dock with live MCP + Runtime indicators */}
      <div
        id="bot-dock"
        className="fixed bottom-4 right-4 z-40 flex items-center gap-2 rounded-xl border border-white/10 bg-[#0b0d11]/95 p-1.5 shadow-2xl backdrop-blur-md"
      >
        <button
          type="button"
          onClick={() => setOpenBot(openBot === 'guide' ? null : 'guide')}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-xs font-semibold transition-colors ${
            openBot === 'guide'
              ? 'bg-[#53eabc] text-[#061812]'
              : 'bg-white/[0.06] text-white hover:bg-white/10'
          }`}
        >
          <Bot className="size-3.5" aria-hidden="true" />
          <span>Tx Guide</span>
        </button>

        <button
          type="button"
          onClick={() => setOpenBot(openBot === 'debugger' ? null : 'debugger')}
          className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold transition-colors ${
            openBot === 'debugger' ? 'ring-2 ring-[#53eabc]' : ''
          } ${statusTone}`}
        >
          {anomalyCount > 0 ? (
            <ShieldAlert className="size-3.5 animate-pulse" aria-hidden="true" />
          ) : (
            <ShieldCheck className="size-3.5" aria-hidden="true" />
          )}
          <span>DevTools MCP Agent</span>
          <span
            className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
              mcpConnected
                ? 'bg-emerald-400/20 text-emerald-200 border border-emerald-400/40'
                : sec.mcpAutoProbing
                  ? 'bg-sky-400/20 text-sky-200 border border-sky-400/35'
                  : 'bg-amber-400/15 text-amber-200 border border-amber-400/30'
            }`}
          >
            {sec.mcpAutoProbing ? 'PROBING' : mcpConnected ? (browserConn?.wsAttached ? 'CDP: WS' : 'MCP: LIVE') : 'MCP: STANDBY'}
          </span>
          {anomalyCount > 0 ? (
            <span className="rounded bg-rose-500 px-1.5 py-0.5 text-[10px] font-bold text-white">
              {anomalyCount}
            </span>
          ) : null}
        </button>
      </div>

      {/* Slide-over drawer */}
      {openBot ? (
        <aside
          id="bot-drawer"
          aria-label={openBot === 'guide' ? 'Transaction Guide AI Drawer' : 'Browser & MCP Security Debugger Drawer'}
          className="fixed bottom-16 right-4 z-50 flex h-[min(84vh,740px)] w-[min(95vw,520px)] flex-col overflow-hidden rounded-2xl border border-white/15 bg-[#0d0f13] shadow-2xl"
        >
          {openBot === 'guide' ? (
            <>
              <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] bg-[#11141a] px-4 py-3">
                <div className="flex items-center gap-2 min-w-0">
                  <div className="flex size-8 items-center justify-center rounded-lg border border-[#53eabc]/30 bg-[#53eabc]/10 text-[#53eabc] shrink-0">
                    <Bot className="size-4" />
                  </div>
                  <div className="min-w-0">
                    <div className="truncate font-display text-sm font-semibold text-white">
                      Wallet-to-Transaction Guide
                    </div>
                    <div className="truncate text-[11px] text-white/45">
                      Live wallet, claimables &amp; tx execution tools
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setOpenBot(null)}
                  aria-label="Close transaction guide"
                  className="rounded-lg p-1.5 text-white/50 hover:bg-white/10 hover:text-white"
                >
                  <X className="size-4" />
                </button>
              </div>

              <div className="flex flex-wrap gap-1.5 border-b border-white/[0.07] bg-black/30 px-3 py-2">
                <button
                  type="button"
                  onClick={() => {
                    onNavigate('/workflow?tab=claimables');
                    setOpenBot(null);
                  }}
                  className="rounded border border-[#53eabc]/30 bg-[#53eabc]/10 px-2 py-1 text-[11px] text-[#53eabc] hover:bg-[#53eabc]/20"
                >
                  Claimable Balances
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onNavigate('/workflow?tab=ranked');
                    setOpenBot(null);
                  }}
                  className="rounded border border-white/15 bg-white/[0.04] px-2 py-1 text-[11px] text-white/80 hover:bg-white/10"
                >
                  Ranked Moves
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onNavigate('/wizard');
                    setOpenBot(null);
                  }}
                  className="rounded border border-white/15 bg-white/[0.04] px-2 py-1 text-[11px] text-white/80 hover:bg-white/10"
                >
                  Route Wizard
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onNavigate('/portfolio');
                    setOpenBot(null);
                  }}
                  className="rounded border border-white/15 bg-white/[0.04] px-2 py-1 text-[11px] text-white/80 hover:bg-white/10"
                >
                  Portfolio
                </button>
              </div>

              <div className="flex-1 space-y-3 overflow-y-auto p-4 text-xs">
                <div className="flex flex-wrap gap-1.5">
                  {BOT1_STARTERS.map((s) => (
                    <button
                      key={s}
                      type="button"
                      onClick={() => void sendGuideMessage(s)}
                      className="rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-1.5 text-left text-[11px] text-white/75 hover:border-[#53eabc]/35 hover:text-white"
                    >
                      {s}
                    </button>
                  ))}
                </div>

                {guideTurns.map((t, idx) => (
                  <div
                    key={idx}
                    className={`rounded-xl p-3 leading-relaxed whitespace-pre-wrap ${
                      t.role === 'user'
                        ? 'ml-6 border border-[#53eabc]/30 bg-[#53eabc]/10 text-white'
                        : 'mr-4 border border-white/10 bg-white/[0.03] text-white/85'
                    }`}
                  >
                    <div className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-white/45">
                      {t.role === 'user' ? 'Operator' : 'Parallax Tx Guide'}
                    </div>
                    {t.text}
                  </div>
                ))}

                {guideBusy ? (
                  <div className="rounded-xl border border-white/10 bg-white/[0.03] p-3 text-white/60">
                    Inspecting live wallet balances, claimables &amp; signer weights…
                  </div>
                ) : null}
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void sendGuideMessage();
                }}
                className="flex items-center gap-2 border-t border-white/[0.08] bg-[#11141a] p-3"
              >
                <input
                  type="text"
                  value={guideInput}
                  onChange={(e) => setGuideInput(e.target.value)}
                  placeholder="Ask anything about wallets, claimables, limits, or transactions…"
                  className="h-9 flex-1 rounded-lg border border-white/15 bg-black/50 px-3 text-xs text-white placeholder:text-white/35 focus:border-[#53eabc] focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={guideBusy || !guideInput.trim()}
                  className="inline-flex h-9 items-center gap-1 rounded-lg bg-[#53eabc] px-3 text-xs font-semibold text-[#061812] disabled:opacity-45"
                >
                  <Send className="size-3.5" />
                  Send
                </button>
              </form>
            </>
          ) : (
            <>
              <div className="flex items-center justify-between gap-2 border-b border-white/[0.08] bg-[#11141a] px-4 py-3">
                <div className="flex items-center gap-2 min-w-0">
                  <div
                    className={`flex size-8 items-center justify-center rounded-lg border shrink-0 ${
                      sec.status === 'clean'
                        ? 'border-[#53eabc]/35 bg-[#53eabc]/10 text-[#53eabc]'
                        : 'border-rose-400/40 bg-rose-400/15 text-rose-300'
                    }`}
                  >
                    {sec.status === 'clean' ? (
                      <ShieldCheck className="size-4" />
                    ) : (
                      <ShieldAlert className="size-4" />
                    )}
                  </div>
                  <div className="min-w-0">
                    <div className="truncate font-display text-sm font-semibold text-white">
                      DevTools &amp; MCP Chatbot Agent
                    </div>
                    <div className="truncate text-[11px] text-white/50">
                      Agent MCP Tools: 6 Armed (#{sec.scanCount}) ·{' '}
                      <span className={mcpConnected ? 'text-emerald-300 font-semibold' : 'text-amber-300 font-semibold'}>
                        {sec.mcpAutoProbing
                          ? 'Probing MCP ports…'
                          : mcpConnected
                            ? `CDP ${browserConn?.wsAttached ? 'WS Attached' : 'Live'} (${browserConn?.target.toUpperCase()} · ${browserConn?.targets.length || 0} tab(s))`
                            : 'Remote Port 9222 Closed (In-Tab Audit Active)'}
                      </span>
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setOpenBot(null)}
                  aria-label="Close security debugger"
                  className="rounded-lg p-1.5 text-white/50 hover:bg-white/10 hover:text-white"
                >
                  <X className="size-4" />
                </button>
              </div>

              {/* Dual Connection Status Banner */}
              <div className="grid grid-cols-2 gap-2 border-b border-white/[0.08] bg-black/50 px-3.5 py-2 text-[11px]">
                <div className="flex items-center gap-1.5 rounded-lg border border-emerald-400/30 bg-emerald-400/10 px-2.5 py-1.5 text-emerald-200">
                  <CheckCircle2 className="size-3.5 shrink-0 text-emerald-300" />
                  <span className="truncate">
                    MCP Agent: <strong>6 TOOLS LIVE</strong>
                  </span>
                </div>
                <div
                  className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 ${
                    mcpConnected
                      ? 'border-emerald-400/40 bg-emerald-500/15 text-emerald-200'
                      : sec.mcpAutoProbing
                        ? 'border-sky-400/35 bg-sky-500/10 text-sky-200'
                        : 'border-amber-400/35 bg-amber-500/10 text-amber-200'
                  }`}
                >
                  {sec.mcpAutoProbing ? (
                    <Loader2 className="size-3.5 shrink-0 animate-spin" />
                  ) : mcpConnected ? (
                    <CheckCircle2 className="size-3.5 shrink-0 text-emerald-300" />
                  ) : (
                    <XCircle className="size-3.5 shrink-0 text-amber-300" />
                  )}
                  <span className="truncate">
                    CDP Socket:{' '}
                    <strong>
                      {sec.mcpAutoProbing
                        ? 'PROBING'
                        : browserConn?.wsAttached
                          ? 'WS ATTACHED'
                          : mcpConnected
                            ? 'CONNECTED'
                            : 'STANDBY'}
                    </strong>
                  </span>
                </div>
              </div>

              <div className="flex-1 space-y-3 overflow-y-auto p-3.5 text-xs">
                {/* Real Browser DevTools Connection + Clear 1-2-3 Setup */}
                <div className="rounded-xl border border-[#53eabc]/25 bg-black/50 p-3 space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 font-semibold text-white">
                      <Globe className="size-3.5 text-[#53eabc]" />
                      <span>Browser DevTools &amp; MCP Connection</span>
                    </div>
                    <button
                      type="button"
                      disabled={connectBusy !== null}
                      onClick={() => void handleAutoDiscover()}
                      className="inline-flex items-center gap-1 rounded border border-[#53eabc]/40 bg-[#53eabc]/15 px-2 py-0.5 text-[10px] font-semibold text-[#53eabc] hover:bg-[#53eabc]/25 disabled:opacity-50"
                    >
                      <RefreshCw className={`size-3 ${connectBusy === 'auto' ? 'animate-spin' : ''}`} />
                      Auto-Connect
                    </button>
                  </div>

                  <div className="grid grid-cols-3 gap-1.5">
                    <button
                      type="button"
                      disabled={connectBusy !== null}
                      onClick={() => void handleConnectBrowser('chrome')}
                      className={`inline-flex items-center justify-center gap-1.5 rounded-lg border px-2.5 py-2 text-[11px] font-semibold transition-colors disabled:opacity-50 ${
                        selectedBrowserTab === 'chrome'
                          ? 'border-[#53eabc] bg-[#53eabc]/20 text-[#53eabc]'
                          : 'border-[#53eabc]/35 bg-[#53eabc]/10 text-[#53eabc]/85 hover:bg-[#53eabc]/20'
                      }`}
                    >
                      <Link2 className="size-3 shrink-0" />
                      <span>{connectBusy === 'chrome' ? 'Probing…' : 'Connect to Chrome'}</span>
                    </button>

                    <button
                      type="button"
                      disabled={connectBusy !== null}
                      onClick={() => void handleConnectBrowser('firefox')}
                      className={`inline-flex items-center justify-center gap-1.5 rounded-lg border px-2.5 py-2 text-[11px] font-semibold transition-colors disabled:opacity-50 ${
                        selectedBrowserTab === 'firefox'
                          ? 'border-amber-400 bg-amber-400/25 text-amber-100'
                          : 'border-amber-400/35 bg-amber-400/10 text-amber-200 hover:bg-amber-400/20'
                      }`}
                    >
                      <Link2 className="size-3 shrink-0" />
                      <span>{connectBusy === 'firefox' ? 'Probing…' : 'Connect to Firefox'}</span>
                    </button>

                    <button
                      type="button"
                      disabled={connectBusy !== null}
                      onClick={() => void handleConnectBrowser('safari')}
                      className={`inline-flex items-center justify-center gap-1.5 rounded-lg border px-2.5 py-2 text-[11px] font-semibold transition-colors disabled:opacity-50 ${
                        selectedBrowserTab === 'safari'
                          ? 'border-sky-400 bg-sky-400/25 text-sky-100'
                          : 'border-sky-400/35 bg-sky-400/10 text-sky-200 hover:bg-sky-400/20'
                      }`}
                    >
                      <Link2 className="size-3 shrink-0" />
                      <span>{connectBusy === 'safari' ? 'Probing…' : 'Connect to Safari'}</span>
                    </button>
                  </div>

                  <input
                    type="text"
                    value={customDebugUrl}
                    onChange={(e) => setCustomDebugUrl(e.target.value)}
                    placeholder="Optional debug port or HTTPS tunnel (default :9222 Chrome, :9223 Firefox, :4444 Safari)"
                    className="mono h-8 w-full rounded-lg border border-white/15 bg-black/50 px-2.5 text-[11px] text-white placeholder:text-white/35 focus:border-[#53eabc] focus:outline-none"
                  />

                  {browserConn ? (
                    <div
                      className={`rounded-lg border p-2.5 space-y-1.5 ${
                        browserConn.remoteConnected
                          ? 'border-emerald-400/40 bg-emerald-500/10'
                          : 'border-amber-400/35 bg-amber-500/[0.07]'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-white">
                          {browserConn.target.toUpperCase()} ·{' '}
                          <span className={browserConn.remoteConnected ? 'text-emerald-300' : 'text-amber-300'}>
                            {browserConn.remoteConnected
                              ? `CONNECTED (${browserConn.transport})`
                              : 'NOT CONNECTED (Port closed or blocked)'}
                          </span>
                        </span>
                        <span className="mono text-[10px] text-white/55">
                          {browserConn.endpoint}
                          {browserConn.probeDurationMs ? ` · ${browserConn.probeDurationMs}ms` : ''}
                        </span>
                      </div>

                      <div className="text-[11px] text-white/80">
                        <span className="text-white/50">Protocol:</span> {browserConn.protocol} ·{' '}
                        <span className="text-white/50">Detected Engine:</span>{' '}
                        <span className="mono text-[#53eabc]">{browserConn.sessionAudit.detectedEngine}</span> ·{' '}
                        {browserConn.sessionAudit.resourceCount} live resource(s)
                      </div>

                      {browserConn.webSocketDebuggerUrl ? (
                        <div className="mono break-all text-[10px] text-emerald-300">
                          WS Debugger: {browserConn.webSocketDebuggerUrl}
                        </div>
                      ) : null}

                      {browserConn.targets.length > 0 ? (
                        <div className="max-h-36 space-y-1 overflow-y-auto border-t border-white/10 pt-1.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-[10px] font-semibold uppercase tracking-wider text-emerald-300">
                              Live Open Debugger Targets ({browserConn.targets.length})
                            </span>
                            {browserConn.wsAttached ? (
                              <button
                                type="button"
                                onClick={() => void disconnectDevTools()}
                                className="rounded border border-rose-400/30 bg-rose-500/10 px-1.5 py-0.5 text-[10px] text-rose-200 hover:bg-rose-500/20"
                              >
                                Disconnect WS
                              </button>
                            ) : null}
                          </div>
                          {browserConn.targets.map((t, idx) => {
                            const isAttached = browserConn.attachedTargetId === t.id && browserConn.wsAttached;
                            return (
                              <div
                                key={t.id || idx}
                                className="flex items-center justify-between gap-2 rounded bg-black/45 px-2 py-1 text-[10px]"
                              >
                                <div className="min-w-0">
                                  <div className="truncate font-medium text-white">{t.title}</div>
                                  <div className="mono truncate text-white/55">{t.url}</div>
                                </div>
                                {t.webSocketDebuggerUrl ? (
                                  <button
                                    type="button"
                                    onClick={() =>
                                      void attachDevToolsTarget(t.id).then((r) =>
                                        setShieldMessage(
                                          r.ok
                                            ? `CDP WebSocket attached to tab "${t.title}".`
                                            : r.error || 'Failed to attach CDP WebSocket.',
                                        ),
                                      )
                                    }
                                    className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                                      isAttached
                                        ? 'border-emerald-400 bg-emerald-400/20 text-emerald-200'
                                        : 'border-white/20 bg-white/[0.06] text-white/80 hover:border-[#53eabc]'
                                    }`}
                                  >
                                    {isAttached ? 'Attached' : 'Attach Tab'}
                                  </button>
                                ) : null}
                              </div>
                            );
                          })}
                        </div>
                      ) : null}

                      {browserConn.error ? (
                        <div className="rounded bg-black/45 p-2 text-[10px] text-amber-200">
                          {browserConn.error}
                        </div>
                      ) : null}
                    </div>
                  ) : null}

                  {/* Clear Step-by-Step Guide */}
                  <div className="rounded-lg border border-white/10 bg-black/40 p-2.5 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-semibold text-white">
                        Quick 3-Step MCP Connection Guide
                      </span>
                      <button
                        type="button"
                        onClick={() => setShowSetupGuide((v) => !v)}
                        className="text-[10px] text-[#53eabc] hover:underline"
                      >
                        {showSetupGuide ? 'Hide' : 'Show steps'}
                      </button>
                    </div>

                    {showSetupGuide ? (
                      <div className="space-y-2 text-[11px] text-white/75">
                        <p className="text-[10px] leading-relaxed text-white/60">
                          Security note: browsers disable external debugger ports by default. Launch a debug window once
                          below, then click <strong>Auto-Connect</strong> (works directly over{' '}
                          <code className="mono text-white/85">127.0.0.1</code> even from hosted apps!).
                        </p>

                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-white/90">
                            1. Launch {selectedBrowserTab.toUpperCase()} with debug port:
                          </span>
                          <div className="flex gap-1">
                            {(['mac', 'win', 'linux'] as const).map((osKey) => (
                              <button
                                key={osKey}
                                type="button"
                                onClick={() => setSelectedOs(osKey)}
                                className={`rounded px-1.5 py-0.5 text-[10px] uppercase ${
                                  selectedOs === osKey
                                    ? 'bg-[#53eabc] text-[#061812] font-bold'
                                    : 'bg-white/10 text-white/65 hover:text-white'
                                }`}
                              >
                                {osKey}
                              </button>
                            ))}
                          </div>
                        </div>

                        <div className="flex items-start justify-between gap-2 rounded border border-white/10 bg-black/60 p-2">
                          <code className="mono break-all text-[10px] text-emerald-200">{osLaunchCmd}</code>
                          <button
                            type="button"
                            onClick={() => void handleCopy('launch-cmd', osLaunchCmd)}
                            className="shrink-0 inline-flex items-center gap-1 rounded border border-white/15 bg-white/10 px-2 py-0.5 text-[10px] text-white"
                          >
                            {copiedId === 'launch-cmd' ? (
                              <Check className="size-3 text-[#53eabc]" />
                            ) : (
                              <Copy className="size-3" />
                            )}
                            Copy
                          </button>
                        </div>

                        <div>
                          <span className="font-medium text-white/90">
                            2. Click &ldquo;Auto-Connect&rdquo; or &ldquo;Connect to{' '}
                            {selectedBrowserTab.charAt(0).toUpperCase() + selectedBrowserTab.slice(1)}&rdquo;
                          </span>{' '}
                          until the top badge turns green <strong className="text-emerald-300">CONNECTED</strong>. (If
                          blocked by corporate firewall, run{' '}
                          <code className="mono text-white/85">cloudflared tunnel --url http://127.0.0.1:9222</code> and
                          paste the URL above.)
                        </div>

                        <div className="flex items-center justify-between gap-2 pt-0.5">
                          <span className="font-medium text-white/90">
                            3. Paste MCP config into Cursor / Claude / Gemini CLI:
                          </span>
                          <div className="flex gap-1.5 shrink-0">
                            <button
                              type="button"
                              onClick={() => void handleCopy('mcp', activeProfile.mcpConfig)}
                              className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/[0.06] px-2 py-0.5 text-[10px] text-white hover:bg-white/10"
                            >
                              {copiedId === 'mcp' ? (
                                <Check className="size-3 text-[#53eabc]" />
                              ) : (
                                <Copy className="size-3" />
                              )}
                              MCP JSON
                            </button>
                            <button
                              type="button"
                              onClick={() => void handleCopy('console', DEVTOOLS_CONSOLE_VERIFY_SNIPPET)}
                              className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/[0.06] px-2 py-0.5 text-[10px] text-white hover:bg-white/10"
                            >
                              {copiedId === 'console' ? (
                                <Check className="size-3 text-[#53eabc]" />
                              ) : (
                                <Terminal className="size-3" />
                              )}
                              Console Probe
                            </button>
                          </div>
                        </div>
                      </div>
                    ) : null}
                  </div>
                </div>

                {/* Live Continuous Runtime Telemetry Card */}
                <div className="rounded-xl border border-white/10 bg-black/45 p-3 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Activity
                        className={`size-3.5 ${sec.status === 'clean' ? 'text-[#53eabc]' : 'text-rose-300'}`}
                      />
                      <span className="font-semibold text-white">
                        Runtime Integrity:{' '}
                        <span
                          className={
                            sec.status === 'clean'
                              ? 'text-[#53eabc]'
                              : sec.status === 'warning'
                                ? 'text-amber-300'
                                : 'text-rose-300'
                          }
                        >
                          {sec.status.toUpperCase()}
                        </span>
                      </span>
                    </div>
                    <span className="mono text-[10px] text-white/45">
                      {sec.baselineScripts.length} scripts · {sec.baselineStylesheets.length} CSS ·{' '}
                      {sec.serviceWorkerCount} SW
                    </span>
                  </div>

                  {sec.hostBridgeApis.length > 0 ? (
                    <div className="rounded-lg border border-sky-400/25 bg-sky-400/[0.06] px-2.5 py-1.5 text-[10px] text-sky-200">
                      Preview Frame Host Bridge verified at bootstrap ({sec.hostBridgeApis.join(', ')}). Monitoring for post-load overrides.
                    </div>
                  ) : null}

                  {/* Hybrid Defense Action Row */}
                  <div className="flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        void runFullSecuritySweep().then((res) =>
                          setShieldMessage(
                            `Sweep #${res.scanCount} finished: ${res.activeFindings.length} active alert(s).`,
                          ),
                        );
                      }}
                      className="inline-flex items-center gap-1 rounded border border-white/15 bg-white/[0.06] px-2 py-1 text-[11px] text-white hover:bg-white/10"
                    >
                      <RefreshCw className="size-3" />
                      Sweep Now
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        const count = quarantineSuspiciousNodes();
                        setShieldMessage(
                          count > 0
                            ? `Quarantined ${count} suspicious DOM/CSS/overlay node(s).`
                            : 'No removable DOM injections found in current sweep.',
                        );
                      }}
                      className="inline-flex items-center gap-1 rounded border border-amber-400/35 bg-amber-400/10 px-2 py-1 text-[11px] text-amber-200 hover:bg-amber-400/20"
                    >
                      <Trash2 className="size-3" />
                      Quarantine Nodes
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        const armed = toggleAutoQuarantine();
                        setShieldMessage(
                          armed ? 'Auto-Quarantine armed on MutationObserver.' : 'Auto-Quarantine paused (alert-only).',
                        );
                      }}
                      className={`inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] ${
                        sec.autoQuarantine
                          ? 'border-[#53eabc]/40 bg-[#53eabc]/15 text-[#53eabc]'
                          : 'border-white/15 bg-white/[0.04] text-white/75'
                      }`}
                    >
                      <ShieldCheck className="size-3" />
                      Auto-Quarantine: {sec.autoQuarantine ? 'ON' : 'OFF'}
                    </button>

                    <button
                      type="button"
                      onClick={() => {
                        const res = freezeNativeApis();
                        setShieldMessage(res.note);
                      }}
                      className={`inline-flex items-center gap-1 rounded border px-2 py-1 text-[11px] ${
                        sec.apisLocked
                          ? 'border-[#53eabc]/40 bg-[#53eabc]/15 text-[#53eabc]'
                          : 'border-white/15 bg-white/[0.04] text-white/75'
                      }`}
                    >
                      <Lock className="size-3" />
                      {sec.apisLocked ? 'APIs Frozen' : 'Freeze Native APIs'}
                    </button>
                  </div>

                  {shieldMessage ? (
                    <div className="rounded-lg border border-[#53eabc]/25 bg-[#53eabc]/[0.07] px-2.5 py-1.5 text-[11px] text-[#53eabc]">
                      {shieldMessage}
                    </div>
                  ) : null}

                  {sec.activeFindings.length > 0 ? (
                    <div className="space-y-1.5 border-t border-white/[0.08] pt-2">
                      <div className="text-[10px] font-semibold uppercase tracking-wider text-rose-300">
                        Active Runtime Alerts ({sec.activeFindings.length})
                      </div>
                      {sec.activeFindings.map((f) => (
                        <div
                          key={f.id}
                          className="rounded-lg border border-rose-400/35 bg-rose-400/10 p-2 text-[11px] text-rose-100"
                        >
                          <div className="font-semibold">
                            [{f.severity.toUpperCase()}] {f.title}
                          </div>
                          <div className="mt-0.5 text-rose-200/85">{f.detail}</div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="text-[11px] text-emerald-300/90">
                      Zero unapproved scripts, hidden ledger overlays, CSS exfil rules, or unexpected API overrides detected.
                    </div>
                  )}

                  {sec.quarantinedLog.length > 0 ? (
                    <div className="border-t border-white/[0.08] pt-2 text-[10px] text-white/55">
                      Quarantined in session: {sec.quarantinedLog.length} item(s) neutralized (latest: {sec.quarantinedLog[0]?.title}).
                    </div>
                  ) : null}
                </div>

                {/* Interactive Debugger Prompts & Chat */}
                <div className="flex flex-wrap gap-1.5">
                  {BOT2_STARTERS.map((s) => (
                    <button
                      key={s}
                      type="button"
                      onClick={() => void sendDebuggerMessage(s)}
                      className="rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-1.5 text-left text-[11px] text-white/75 hover:border-[#53eabc]/35 hover:text-white"
                    >
                      {s}
                    </button>
                  ))}
                </div>

                {dbgTurns.map((t, idx) => (
                  <div
                    key={idx}
                    className={`rounded-xl p-3 leading-relaxed whitespace-pre-wrap ${
                      t.role === 'user'
                        ? 'ml-6 border border-[#53eabc]/30 bg-[#53eabc]/10 text-white'
                        : 'mr-4 border border-white/10 bg-white/[0.03] text-white/85'
                    }`}
                  >
                    <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[10px] font-semibold uppercase tracking-wider text-white/45">
                        {t.role === 'user' ? 'Operator' : 'DevTools & MCP Agent'}
                      </span>
                      {t.toolsExecuted && t.toolsExecuted.length > 0 ? (
                        <div className="flex flex-wrap gap-1">
                          {Array.from(new Set(t.toolsExecuted)).map((tool) => (
                            <span
                              key={tool}
                              className="mono rounded border border-[#53eabc]/35 bg-[#53eabc]/10 px-1.5 py-0.5 text-[9px] text-[#53eabc]"
                            >
                              {tool}
                            </span>
                          ))}
                        </div>
                      ) : null}
                    </div>
                    {t.text}
                  </div>
                ))}

                {dbgBusy ? (
                  <div className="rounded-xl border border-white/10 bg-white/[0.03] p-3 text-white/60">
                    Analyzing runtime telemetry, prototype integrity &amp; DevTools MCP checks…
                  </div>
                ) : null}
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void sendDebuggerMessage();
                }}
                className="flex items-center gap-2 border-t border-white/[0.08] bg-[#11141a] p-3"
              >
                <input
                  type="text"
                  value={dbgInput}
                  onChange={(e) => setDbgInput(e.target.value)}
                  placeholder="Ask about Chrome/Firefox/Safari connection, MCP, or DOM integrity…"
                  className="h-9 flex-1 rounded-lg border border-white/15 bg-black/50 px-3 text-xs text-white placeholder:text-white/35 focus:border-[#53eabc] focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={dbgBusy || !dbgInput.trim()}
                  className="inline-flex h-9 items-center gap-1 rounded-lg bg-[#53eabc] px-3 text-xs font-semibold text-[#061812] disabled:opacity-45"
                >
                  <Send className="size-3.5" />
                  Debug
                </button>
              </form>
            </>
          )}
        </aside>
      ) : null}
    </>
  );
}
