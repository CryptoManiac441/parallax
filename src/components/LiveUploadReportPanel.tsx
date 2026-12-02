import React from 'react';
import { AlertTriangle, ArrowRight, CheckCircle2, FileWarning, Loader2, Lock, ShieldCheck, X } from 'lucide-react';
import type { UploadProgressSnapshot } from '../lib/fileScanner';

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

export function LiveUploadReportPanel({
  report,
  onDismiss,
  onInspectClaimables,
}: {
  report: UploadProgressSnapshot | null;
  onDismiss?: () => void;
  onInspectClaimables?: () => void;
}) {
  if (!report) return null;

  const pct =
    report.totalBytes > 0
      ? Math.min(100, Math.round((report.bytesRead / report.totalBytes) * 100))
      : report.phase === 'complete'
        ? 100
        : 0;

  const isRunning = report.phase === 'scanning' || report.phase === 'syncing';
  const hasTruncation = report.isPreviewTruncated || report.truncatedChars > 0;

  return (
    <div
      data-testid="live-upload-report"
      className="rounded-xl border border-[#53eabc]/25 bg-black/55 p-4 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          {report.phase === 'error' ? (
            <FileWarning className="size-4 text-rose-400" />
          ) : isRunning ? (
            <Loader2 className="size-4 animate-spin text-[#53eabc]" />
          ) : (
            <CheckCircle2 className="size-4 text-[#53eabc]" />
          )}
          <span className="text-xs font-semibold text-white">
            {report.phase === 'scanning'
              ? `Background Worker Scan · File ${report.fileIndex} of ${report.totalFiles}`
              : report.phase === 'syncing'
                ? 'Encrypting & Committing Wallets to Store…'
                : report.phase === 'error'
                  ? 'Upload Scan Error'
                  : `Upload Complete · ${report.totalFiles} file(s) scanned (100% bytes checked)`}
          </span>
          <span
            data-testid="upload-lock-badge"
            className="inline-flex items-center gap-1 rounded border border-[#53eabc]/30 bg-[#53eabc]/10 px-2 py-0.5 text-[10px] font-medium text-[#53eabc]"
          >
            <Lock className="size-2.5" />
            {isRunning ? 'Locked In · Safe to switch pages & tabs' : 'Encrypted & Committed'}
          </span>
          {report.retryCount > 0 ? (
            <span className="mono text-[10px] text-amber-200">
              Auto-recovered ({report.retryCount} retries)
            </span>
          ) : null}
        </div>
        <div className="flex items-center gap-2">
          <span className="mono text-[11px] text-[#53eabc] tabular-nums">
            {formatBytes(report.bytesRead)} / {formatBytes(report.totalBytes)} ({pct}%)
          </span>
          {onInspectClaimables && report.phase === 'complete' && (report.walletsSynced > 0 || report.secretsFound > 0) ? (
            <button
              type="button"
              onClick={onInspectClaimables}
              className="inline-flex items-center gap-1 rounded-md bg-[#53eabc] px-2.5 py-1 text-[11px] font-semibold text-[#061812] hover:bg-[#6ef0c8] whitespace-nowrap"
            >
              Inspect Claimables &amp; Ranked Moves
              <ArrowRight className="size-3" />
            </button>
          ) : null}
          {onDismiss && !isRunning ? (
            <button
              type="button"
              onClick={onDismiss}
              aria-label="Close live upload report"
              className="rounded p-0.5 text-white/40 hover:bg-white/10 hover:text-white"
            >
              <X className="size-3.5" />
            </button>
          ) : null}
        </div>
      </div>

      {/* Progress bar */}
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/10">
        <div
          className={`h-full transition-all duration-150 ${
            report.phase === 'error' ? 'bg-rose-400' : 'bg-[#53eabc]'
          }`}
          style={{ width: `${pct}%` }}
        />
      </div>

      {/* Active stream telemetry */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-white/60">
        <span className="mono truncate max-w-[460px]" title={report.fileName}>
          {isRunning
            ? `Streaming: ${report.fileName} (chunk ${report.chunkIndex}/${report.totalChunks})`
            : `Last file: ${report.fileName}`}
        </span>
        <span className="mono tabular-nums text-white/50">
          Decoded: {report.totalDecodedChars.toLocaleString()} chars · Preview: {report.previewChars.toLocaleString()} chars
        </span>
      </div>

      {/* Live extraction metrics */}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        <div className="rounded-lg border border-white/[0.07] bg-white/[0.02] px-3 py-2">
          <div className="text-[10px] uppercase tracking-wider text-white/45">Secret Keys</div>
          <div className="mono mt-0.5 text-sm font-semibold text-[#53eabc] tabular-nums">
            {report.secretsFound.toLocaleString()}
          </div>
        </div>
        <div className="rounded-lg border border-white/[0.07] bg-white/[0.02] px-3 py-2">
          <div className="text-[10px] uppercase tracking-wider text-white/45">BIP-39 Phrases</div>
          <div className="mono mt-0.5 text-sm font-semibold text-white tabular-nums">
            {report.mnemonicsFound.toLocaleString()}
          </div>
        </div>
        <div className="rounded-lg border border-white/[0.07] bg-white/[0.02] px-3 py-2">
          <div className="text-[10px] uppercase tracking-wider text-white/45">Vaults / Addrs</div>
          <div className="mono mt-0.5 text-sm font-semibold text-white tabular-nums">
            {report.vaultsFound.toLocaleString()} / {report.addressesFound.toLocaleString()}
          </div>
        </div>
        <div className="rounded-lg border border-white/[0.07] bg-white/[0.02] px-3 py-2">
          <div className="text-[10px] uppercase tracking-wider text-white/45">Wallets Synced</div>
          <div className="mono mt-0.5 text-sm font-semibold text-[#53eabc] tabular-nums">
            {report.walletsSynced.toLocaleString()}
          </div>
        </div>
      </div>

      {/* Explicit Live Truncation Report */}
      {report.phase === 'error' && report.errorMessage ? (
        <div className="rounded-lg border border-rose-400/30 bg-rose-400/10 px-3 py-2 text-xs text-rose-200">
          {report.errorMessage}
        </div>
      ) : hasTruncation ? (
        <div
          data-testid="truncation-report-banner"
          className="flex items-start gap-2.5 rounded-lg border border-amber-400/35 bg-amber-400/10 px-3 py-2.5 text-xs text-amber-100"
        >
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-amber-300" />
          <div className="space-y-1">
            <div className="font-medium text-amber-200">
              Textarea Preview Capped ({report.truncatedChars.toLocaleString()} chars omitted from DOM editor)
            </div>
            <p className="text-[11px] leading-relaxed text-amber-100/80">
              Background Web Worker scanned 100% of decoded payload ({report.totalDecodedChars.toLocaleString()} chars across{' '}
              {formatBytes(report.bytesRead)}) with zero dropped keys. Only the visual editor preview was capped at{' '}
              {report.previewChars.toLocaleString()} chars to keep browser rendering responsive.
              {report.truncatedFileNames.length > 0
                ? ` Affected file(s): ${report.truncatedFileNames.slice(0, 5).join(', ')}${
                    report.truncatedFileNames.length > 5 ? ` (+${report.truncatedFileNames.length - 5} more)` : ''
                  }.`
                : ''}
            </p>
          </div>
        </div>
      ) : (
        <div
          data-testid="truncation-report-banner"
          className="flex items-center gap-2 rounded-lg border border-emerald-400/20 bg-emerald-400/[0.06] px-3 py-2 text-[11px] text-emerald-200/90"
        >
          <ShieldCheck className="size-3.5 shrink-0 text-emerald-300" />
          <span>
            Full payload ({report.totalDecodedChars.toLocaleString()} chars) scanned cleanly across {report.fileIndex}/{report.totalFiles} file(s).
          </span>
        </div>
      )}

      {/* Live completed file feed during folder / multi-file uploads */}
      {report.recentArtifacts.length > 0 ? (
        <div className="max-h-28 overflow-y-auto rounded-lg border border-white/[0.06] bg-black/40 divide-y divide-white/[0.05]">
          {report.recentArtifacts.map((art, i) => (
            <div key={`${art.fileName}-${i}`} className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 text-[11px]">
              <div className="flex items-center gap-2 min-w-0">
                <span className="mono text-white/85 truncate max-w-[240px]" title={art.fileName}>
                  {art.fileName}
                </span>
                <span className="text-white/40">{art.formatHint}</span>
                {art.previewTruncated ? (
                  <span className="rounded bg-amber-400/15 px-1.5 py-0.5 text-[10px] text-amber-200">
                    preview capped
                  </span>
                ) : null}
              </div>
              <span className="mono text-[#53eabc] tabular-nums">
                {art.secretsFound} key(s) · {art.mnemonicsFound} phrase(s)
              </span>
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}
