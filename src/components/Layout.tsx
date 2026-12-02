import React from 'react';
import { Shield, Terminal, GitBranch, Layers, Compass, Briefcase, Radio, ScrollText, Wand2, Lock, Loader2, CheckCircle2 } from 'lucide-react';
import { dismissUploadReport, useUploadManager } from '../lib/uploadManager';

export interface NavItem {
  path: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

export const NAV_ITEMS: NavItem[] = [
  { path: '/', label: 'Console', icon: Terminal },
  { path: '/wizard', label: 'Wizard', icon: Wand2 },
  { path: '/workflow', label: 'Workflow', icon: GitBranch },
  { path: '/batch', label: 'Batch keys', icon: Layers },
  { path: '/atlas', label: 'Atlas', icon: Compass },
  { path: '/portfolio', label: 'Portfolio', icon: Briefcase },
  { path: '/canary', label: 'Canary', icon: Radio },
  { path: '/log', label: 'Log', icon: ScrollText },
];

export function Eyebrow({ children, className = '' }: { children: React.ReactNode; className?: string }) {
  return <div className={`eyebrow ${className}`}>{children}</div>;
}

export function StatusTag({
  tone = 'neutral',
  children,
  className = '',
}: {
  tone?: 'good' | 'bad' | 'warn' | 'info' | 'neutral';
  children: React.ReactNode;
  className?: string;
}) {
  const styles: Record<string, string> = {
    good: 'text-emerald-300 border-emerald-400/25 bg-emerald-400/10',
    bad: 'text-rose-300 border-rose-400/25 bg-rose-400/10',
    warn: 'text-amber-300 border-amber-400/25 bg-amber-400/10',
    info: 'text-sky-300 border-sky-400/25 bg-sky-400/10',
    neutral: 'text-white/60 border-white/10 bg-white/[0.03]',
  };
  return (
    <span
      className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium border whitespace-nowrap shrink-0 ${styles[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

export function Layout({
  currentPath,
  onNavigate,
  children,
}: {
  currentPath: string;
  onNavigate: (path: string) => void;
  children: React.ReactNode;
}) {
  const { activeLock, report } = useUploadManager();
  const routePath = (currentPath.split('?')[0] || '/');

  const isRouteActive = (itemPath: string) => {
    if (itemPath === '/') return routePath === '/';
    return routePath === itemPath || routePath.startsWith(itemPath + '/');
  };

  const showGlobalUploadStrip =
    report && (activeLock || (routePath !== '/' && routePath !== '/batch'));
  const pct =
    report && report.totalBytes > 0
      ? Math.min(100, Math.round((report.bytesRead / report.totalBytes) * 100))
      : report?.phase === 'complete'
        ? 100
        : 0;

  return (
    <div className="min-h-screen flex flex-col bg-[#09090b] text-[#f3f5f8]">
      <header className="sticky top-0 z-40 border-b border-white/[0.08] bg-[#09090b]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-8 px-5 py-3.5 sm:px-8">
          <a
            href="/"
            onClick={(e) => {
              e.preventDefault();
              onNavigate('/');
            }}
            className="flex items-center gap-2.5 font-display text-lg font-semibold tracking-tight text-white whitespace-nowrap shrink-0"
          >
            <Shield className="size-4 text-[#53eabc]" aria-hidden="true" />
            <span>Parallax</span>
          </a>

          <nav aria-label="Primary navigation" className="hidden md:flex items-center gap-6 text-[13px] font-medium">
            {NAV_ITEMS.map((item) => {
              const active = isRouteActive(item.path);
              return (
                <a
                  key={item.path}
                  href={item.path}
                  onClick={(e) => {
                    e.preventDefault();
                    onNavigate(item.path);
                  }}
                  className={`whitespace-nowrap shrink-0 py-1 transition-colors border-b ${
                    active
                      ? 'border-[#53eabc] text-white'
                      : 'border-transparent text-white/55 hover:text-white'
                  }`}
                >
                  {item.label}
                </a>
              );
            })}
          </nav>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onNavigate(routePath === '/workflow' ? '/' : '/workflow')}
              className="rounded-lg bg-[#53eabc] px-3.5 py-2 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#53eabc]"
            >
              {routePath === '/workflow' ? 'Open Console' : 'Open Workflow'}
            </button>
          </div>
        </div>

        {/* Mobile Nav */}
        <nav
          aria-label="Mobile navigation"
          className="flex md:hidden items-center gap-4 overflow-x-auto border-t border-white/[0.06] px-5 py-2 text-xs"
        >
          {NAV_ITEMS.map((item) => {
            const active = isRouteActive(item.path);
            return (
              <a
                key={item.path}
                href={item.path}
                onClick={(e) => {
                  e.preventDefault();
                  onNavigate(item.path);
                }}
                className={`whitespace-nowrap shrink-0 py-1 ${active ? 'text-[#53eabc] font-semibold' : 'text-white/55'}`}
              >
                {item.label}
              </a>
            );
          })}
        </nav>

        {/* Persistent Locked-In Upload Strip across all routes/tabs */}
        {showGlobalUploadStrip && report ? (
          <div
            data-testid="global-locked-upload-strip"
            className="border-t border-[#53eabc]/25 bg-[#0d1916]/95 px-5 py-2 sm:px-8"
          >
            <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 text-xs">
              <div className="flex items-center gap-2 min-w-0">
                {activeLock ? (
                  <Loader2 className="size-3.5 animate-spin text-[#53eabc] shrink-0" />
                ) : (
                  <CheckCircle2 className="size-3.5 text-[#53eabc] shrink-0" />
                )}
                <Lock className="size-3 text-[#53eabc] shrink-0" />
                <span className="font-medium text-white truncate">
                  {activeLock
                    ? `Locked Upload Active (${pct}%) · ${report.fileIndex}/${report.totalFiles} file(s)`
                    : `Locked Upload Complete · ${report.totalFiles} file(s)`}
                </span>
                <span className="mono text-[11px] text-[#53eabc]">
                  {report.secretsFound} key(s) · {report.walletsSynced} synced
                </span>
                {report.isPreviewTruncated ? (
                  <span className="rounded bg-amber-400/15 px-1.5 py-0.5 text-[10px] text-amber-200">
                    Preview truncated ({report.truncatedChars.toLocaleString()} chars omitted; 100% scanned)
                  </span>
                ) : null}
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {!activeLock && report.walletsSynced > 0 ? (
                  <button
                    type="button"
                    onClick={() => onNavigate('/workflow?tab=claimables')}
                    className="rounded bg-[#53eabc] px-2.5 py-1 text-[11px] font-semibold text-[#061812] hover:bg-[#6ef0c8]"
                  >
                    Inspect Claimables &amp; Ranked Moves
                  </button>
                ) : null}
                {currentPath !== '/' ? (
                  <button
                    type="button"
                    onClick={() => onNavigate('/')}
                    className="rounded border border-[#53eabc]/35 bg-[#53eabc]/10 px-2.5 py-1 text-[11px] font-medium text-[#53eabc] hover:bg-[#53eabc]/20"
                  >
                    Master Dashboard
                  </button>
                ) : null}
                {!activeLock ? (
                  <button
                    type="button"
                    onClick={dismissUploadReport}
                    className="rounded px-2 py-1 text-[11px] text-white/55 hover:text-white"
                  >
                    Dismiss
                  </button>
                ) : null}
              </div>
            </div>
          </div>
        ) : null}
      </header>

      <main className="flex-1">{children}</main>

      <footer className="border-t border-white/[0.07] py-8 mt-12">
        <div className="mx-auto flex max-w-6xl flex-col gap-3 px-5 text-xs text-white/40 sm:flex-row sm:items-center sm:justify-between sm:px-8">
          <div className="flex items-center gap-3">
            <span className="font-display font-medium text-white/75">Parallax</span>
            <span aria-hidden="true">·</span>
            <span>Universal public-ledger intelligence</span>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <span>Keys derived in this tab. Zero auto-broadcast.</span>
            <span aria-hidden="true">·</span>
            <span>Information only — not financial advice.</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
