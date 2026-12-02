import React from 'react';
import { AlertTriangle, CheckCircle2, ShieldAlert, Wrench, X, XCircle } from 'lucide-react';
import { diagnoseAndSelfHeal } from '../lib/workflowEngine';

export interface StagedConfirmation {
  title: string;
  chain: string;
  signer: string;
  humanSummary: string;
  details: { label: string; value: string }[];
  payloadPreview?: string;
  error?: string | null;
  fields?: Record<string, string | number | string[]>;
  canBroadcast?: boolean;
}

export function ApproveTxModal({
  staged,
  busy,
  onApprove,
  onSimulate,
  onDeny,
  onSelfHeal,
}: {
  staged: StagedConfirmation | null;
  busy?: boolean;
  onApprove: () => void;
  onSimulate?: () => void;
  onDeny: () => void;
  onSelfHeal?: (patch: Record<string, string | number>) => void;
}) {
  if (!staged) return null;

  const heal = staged.error ? diagnoseAndSelfHeal(staged.error, staged.fields || {}) : null;

  return (
    <div
      id="approve-tx-modal"
      role="dialog"
      aria-modal="true"
      aria-labelledby="approve-tx-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-2xl rounded-2xl border border-white/15 bg-[#101115] p-6 shadow-2xl max-h-[90vh] overflow-y-auto">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <div className="flex size-9 items-center justify-center rounded-lg border border-[#53eabc]/30 bg-[#53eabc]/10 text-[#53eabc]">
              <ShieldAlert className="size-4" aria-hidden="true" />
            </div>
            <div>
              <h2 id="approve-tx-title" className="font-display text-lg font-semibold text-white">
                {staged.title}
              </h2>
              <p className="text-xs text-white/50">
                Human-in-the-Loop Verification · Zero auto-broadcast
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onDeny}
            aria-label="Close transaction verification dialog"
            className="rounded-lg p-1.5 text-white/45 hover:bg-white/10 hover:text-white"
          >
            <X className="size-4" />
          </button>
        </div>

        <div className="mt-4 rounded-xl border border-white/10 bg-white/[0.03] p-4">
          <div className="eyebrow">Plain-English Action Summary</div>
          <p className="mt-1.5 text-sm leading-relaxed text-white/90">{staged.humanSummary}</p>
        </div>

        <div className="mt-4 grid gap-2 sm:grid-cols-2">
          <div className="rounded-lg border border-white/[0.07] bg-black/35 p-2.5">
            <div className="text-[10px] uppercase tracking-wider text-white/40">Network</div>
            <div className="mt-0.5 text-xs font-medium text-white">{staged.chain}</div>
          </div>
          <div className="rounded-lg border border-white/[0.07] bg-black/35 p-2.5">
            <div className="text-[10px] uppercase tracking-wider text-white/40">Signer</div>
            <div className="mono mt-0.5 break-all text-[11px] text-[#53eabc]">{staged.signer}</div>
          </div>
          {staged.details.map((d) => (
            <div key={d.label} className="rounded-lg border border-white/[0.07] bg-black/35 p-2.5">
              <div className="text-[10px] uppercase tracking-wider text-white/40">{d.label}</div>
              <div className="mono mt-0.5 break-all text-[11px] text-white/85">{d.value}</div>
            </div>
          ))}
        </div>

        {staged.payloadPreview ? (
          <div className="mt-4">
            <div className="eyebrow mb-1.5">Signed / Staged Payload Preview</div>
            <pre className="mono max-h-40 overflow-auto whitespace-pre-wrap break-all rounded-xl border border-white/[0.08] bg-black/50 p-3 text-[10px] leading-relaxed text-white/65">
              {staged.payloadPreview}
            </pre>
          </div>
        ) : null}

        {staged.error ? (
          <div className="mt-4 rounded-xl border border-rose-400/30 bg-rose-400/10 p-3.5">
            <div className="flex items-start gap-2 text-xs text-rose-200">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-rose-300" />
              <div className="flex-1">
                <div className="font-semibold">Preflight / Broadcast Error</div>
                <p className="mt-0.5 break-words text-rose-200/85">{staged.error}</p>
                {heal && onSelfHeal ? (
                  <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-400/25 bg-amber-400/10 px-3 py-2">
                    <span className="text-[11px] text-amber-200">{heal.diagnosis}</span>
                    <button
                      type="button"
                      onClick={() => onSelfHeal(heal.patch)}
                      className="inline-flex items-center gap-1.5 rounded-md bg-amber-400 px-2.5 py-1 text-[11px] font-semibold text-[#1b1200] hover:bg-amber-300"
                    >
                      <Wrench className="size-3" />
                      {heal.healLabel}
                    </button>
                  </div>
                ) : null}
              </div>
            </div>
          </div>
        ) : null}

        <div className="mt-5 flex flex-wrap items-center justify-end gap-2.5 border-t border-white/[0.08] pt-4">
          <button
            type="button"
            onClick={onDeny}
            disabled={busy}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-400/30 bg-rose-400/10 px-4 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-400/20"
          >
            <XCircle className="size-3.5" />
            Deny & Cancel
          </button>

          {onSimulate ? (
            <button
              type="button"
              onClick={onSimulate}
              disabled={busy}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.06] px-4 py-2 text-xs font-medium text-white hover:bg-white/10 disabled:opacity-50"
            >
              Verify & Record (Dry Run)
            </button>
          ) : null}

          {staged.canBroadcast !== false ? (
            <button
              type="button"
              onClick={onApprove}
              disabled={busy}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#53eabc] px-4 py-2 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-50"
            >
              <CheckCircle2 className="size-3.5" />
              {busy ? 'Broadcasting…' : 'Approve & Broadcast'}
            </button>
          ) : null}
        </div>
      </div>
    </div>
  );
}
