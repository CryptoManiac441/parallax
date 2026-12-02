import React, { useEffect, useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Copy, Download, RefreshCw, ScrollText } from 'lucide-react';
import { Eyebrow, StatusTag } from '../components/Layout';
import { downloadTextFile, formatTxLogText, formatTxRunText, type TxRunRecord } from '../lib/textExport';

interface ScanRunSummary {
  id: string;
  label: string;
  totalKeys: number;
  fundedCount: number;
  createdAt: string;
}

export function LogPage() {
  const [txRuns, setTxRuns] = useState<TxRunRecord[]>([]);
  const [scanRuns, setScanRuns] = useState<ScanRunSummary[]>([]);
  const [filter, setFilter] = useState<'all' | 'landed' | 'simulated' | 'refused' | 'running'>('all');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const loadLogs = async () => {
    const [txRes, scRes] = await Promise.all([fetch('/api/tx-runs'), fetch('/api/scan-runs')]);
    const txJson = await txRes.json();
    const scJson = await scRes.json();
    setTxRuns(txJson.items || []);
    setScanRuns(scJson.items || []);
  };

  useEffect(() => {
    loadLogs();
  }, []);

  const filteredRuns = useMemo(() => {
    if (filter === 'all') return txRuns;
    return txRuns.filter((r) => r.status === filter);
  }, [txRuns, filter]);

  const copyXdr = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // ignore
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-6 px-5 py-10 sm:px-8">
      <section className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <Eyebrow>Audit &amp; Execution Log</Eyebrow>
          <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-white sm:text-4xl">
            Every preflight, XDR signature, and broadcast attempt.
          </h1>
          <p className="mt-2 max-w-2xl text-sm leading-relaxed text-white/55">
            Complete persistent history of dry-run simulations, landed ledger transactions, Horizon refusals, and multi-chain batch scans.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={loadLogs}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-3 text-xs text-white/85 hover:bg-white/10"
          >
            <RefreshCw className="size-3.5" />
            Refresh
          </button>
          <button
            type="button"
            disabled={filteredRuns.length === 0}
            onClick={() => downloadTextFile(`parallax-run-log-${Date.now()}.txt`, formatTxLogText(filteredRuns))}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-[#53eabc] px-3.5 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-40"
          >
            <Download className="size-3.5" />
            Export Log TXT
          </button>
        </div>
      </section>

      {/* Filter Bar */}
      <section className="flex flex-wrap items-center gap-2">
        {(['all', 'landed', 'simulated', 'refused', 'running'] as const).map((status) => (
          <button
            key={status}
            type="button"
            onClick={() => setFilter(status)}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium capitalize transition-colors ${
              filter === status
                ? 'bg-[#53eabc] text-[#061812]'
                : 'border border-white/10 bg-white/[0.03] text-white/65 hover:text-white'
            }`}
          >
            {status}
          </button>
        ))}
        <span className="mono ml-auto text-xs text-white/45">{filteredRuns.length} transaction run(s)</span>
      </section>

      {/* Transaction Runs */}
      <section className="space-y-3">
        {filteredRuns.length === 0 ? (
          <div className="panel p-8 text-center text-xs text-white/45">
            No transaction runs match the selected filter.
          </div>
        ) : (
          filteredRuns.map((run, idx) => {
            const isOpen = !!expanded[run.id];
            return (
              <article key={run.id} className="panel overflow-hidden">
                <div className="flex flex-wrap items-center justify-between gap-3 p-4">
                  <button
                    type="button"
                    onClick={() => setExpanded((prev) => ({ ...prev, [run.id]: !isOpen }))}
                    className="flex items-center gap-2.5 text-left"
                  >
                    {isOpen ? <ChevronDown className="size-4 text-white/45" /> : <ChevronRight className="size-4 text-white/45" />}
                    <div>
                      <div className="font-display text-sm font-semibold text-white">{run.label}</div>
                      <div className="mono text-[11px] text-white/45">
                        {run.network || 'Stellar'} · {new Date(run.startedAt).toLocaleString()}
                      </div>
                    </div>
                  </button>

                  <div className="flex flex-wrap items-center gap-2">
                    <StatusTag
                      tone={
                        run.status === 'landed'
                          ? 'good'
                          : run.status === 'simulated'
                            ? 'info'
                            : run.status === 'refused'
                              ? 'bad'
                              : 'warn'
                      }
                    >
                      {run.status}
                    </StatusTag>
                    <button
                      type="button"
                      onClick={() =>
                        downloadTextFile(`parallax-run-${run.id}.txt`, formatTxRunText(run, idx + 1))
                      }
                      className="inline-flex items-center gap-1 rounded border border-white/12 bg-white/[0.04] px-2.5 py-1 text-[11px] text-white/80 hover:bg-white/10"
                    >
                      <Download className="size-3" />
                      TXT
                    </button>
                  </div>
                </div>

                {isOpen ? (
                  <div className="space-y-3 border-t border-white/[0.06] bg-black/35 p-4 text-xs">
                    <div className="grid gap-2 sm:grid-cols-3">
                      <div className="rounded-lg border border-white/[0.06] bg-black/40 p-2.5">
                        <div className="text-[10px] uppercase tracking-wider text-white/40">Source Account</div>
                        <div className="mono mt-0.5 break-all text-[11px] text-[#53eabc]">{run.source || '—'}</div>
                      </div>
                      <div className="rounded-lg border border-white/[0.06] bg-black/40 p-2.5">
                        <div className="text-[10px] uppercase tracking-wider text-white/40">Sequence / Fee</div>
                        <div className="mono mt-0.5 text-[11px] text-white/85">
                          {run.sequence || '—'} · {run.fee ?? '—'} stroops
                        </div>
                      </div>
                      <div className="rounded-lg border border-white/[0.06] bg-black/40 p-2.5">
                        <div className="text-[10px] uppercase tracking-wider text-white/40">Transaction Hash</div>
                        <div className="mono mt-0.5 break-all text-[11px] text-white/80">{run.hash || 'Dry-run only'}</div>
                      </div>
                    </div>

                    {run.operations?.length ? (
                      <div>
                        <div className="eyebrow mb-1">Operations</div>
                        <ul className="space-y-1">
                          {run.operations.map((op, i) => (
                            <li key={i} className="mono rounded border border-white/[0.06] bg-black/40 px-2.5 py-1.5 text-[11px] text-white/80">
                              {i + 1}. {op}
                            </li>
                          ))}
                        </ul>
                      </div>
                    ) : null}

                    {run.steps?.length ? (
                      <div>
                        <div className="eyebrow mb-1">Step Timeline</div>
                        <div className="space-y-1">
                          {run.steps.map((st, i) => (
                            <div key={i} className="flex flex-wrap items-center justify-between gap-2 rounded border border-white/[0.06] bg-black/40 px-2.5 py-1.5 text-[11px]">
                              <span className="font-medium text-white/85">{st.name}</span>
                              <span className="mono text-white/55">{st.detail}</span>
                              <StatusTag tone={st.status === 'ok' ? 'good' : st.status === 'failed' ? 'bad' : 'warn'}>
                                {st.status}
                              </StatusTag>
                            </div>
                          ))}
                        </div>
                      </div>
                    ) : null}

                    {run.error ? (
                      <div className="rounded-lg border border-rose-400/25 bg-rose-400/10 p-3 text-xs text-rose-200">
                        {run.error}
                      </div>
                    ) : null}

                    {run.signedXdr ? (
                      <div>
                        <div className="mb-1 flex items-center justify-between">
                          <div className="eyebrow">Signed Envelope XDR</div>
                          <button
                            type="button"
                            onClick={() => copyXdr(run.id, run.signedXdr!)}
                            className="inline-flex items-center gap-1 rounded border border-white/12 px-2 py-0.5 text-[10px] text-white/75 hover:bg-white/10"
                          >
                            <Copy className="size-3" />
                            {copiedId === run.id ? 'Copied' : 'Copy XDR'}
                          </button>
                        </div>
                        <pre className="mono max-h-32 overflow-auto break-all whitespace-pre-wrap rounded-lg border border-white/[0.08] bg-black/60 p-2.5 text-[10px] text-white/60">
                          {run.signedXdr}
                        </pre>
                      </div>
                    ) : null}
                  </div>
                ) : null}
              </article>
            );
          })
        )}
      </section>

      {/* Batch Scan Runs */}
      <section className="panel p-5 space-y-3">
        <div className="flex items-center justify-between">
          <Eyebrow>Batch Scan Runs ({scanRuns.length})</Eyebrow>
          <ScrollText className="size-4 text-white/40" />
        </div>
        {scanRuns.length === 0 ? (
          <p className="text-xs text-white/45">No batch key sweeps recorded yet. Run a sweep on the Batch keys page.</p>
        ) : (
          <div className="divide-y divide-white/[0.06]">
            {scanRuns.map((sr) => (
              <div key={sr.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs">
                <div>
                  <span className="font-medium text-white">{sr.label}</span>
                  <span className="mono ml-2 text-[11px] text-white/45">
                    {new Date(sr.createdAt).toLocaleString()}
                  </span>
                </div>
                <StatusTag tone={sr.fundedCount > 0 ? 'good' : 'neutral'}>
                  {sr.totalKeys} keys · {sr.fundedCount} active hits
                </StatusTag>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
