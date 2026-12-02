import React, { useEffect, useState } from 'react';
import { Check, Copy, Plus, Radio, ShieldAlert, Trash2 } from 'lucide-react';
import { Eyebrow, StatusTag } from '../components/Layout';

interface CanaryHit {
  at: string;
  ip: string;
  referer: string;
  ua: string;
}

interface CanaryRecord {
  id: string;
  label: string;
  token: string;
  armed: boolean;
  hitsCount: number;
  hits: CanaryHit[];
  lastHit?: string;
  created_date: string;
}

export function CanaryPage() {
  const [canaries, setCanaries] = useState<CanaryRecord[]>([]);
  const [label, setLabel] = useState('');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);

  const loadCanaries = async () => {
    const res = await fetch('/api/canaries');
    const json = await res.json();
    setCanaries(json.items || []);
  };

  useEffect(() => {
    loadCanaries();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!label.trim()) return;
    setCreating(true);
    try {
      const res = await fetch('/api/canaries', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ label: label.trim() }),
      });
      if (res.ok) {
        const created = (await res.json()) as CanaryRecord;
        setCanaries((prev) => [created, ...prev]);
        setLabel('');
      }
    } finally {
      setCreating(false);
    }
  };

  const handleToggleArm = async (item: CanaryRecord) => {
    const nextArmed = !item.armed;
    await fetch(`/api/canaries/${item.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ armed: nextArmed }),
    });
    setCanaries((prev) => prev.map((c) => (c.id === item.id ? { ...c, armed: nextArmed } : c)));
  };

  const handleTestTrigger = async (token: string) => {
    await fetch(`/api/canary/${token}`);
    await loadCanaries();
  };

  const handleDelete = async (id: string) => {
    await fetch(`/api/canaries/${id}`, { method: 'DELETE' });
    setCanaries((prev) => prev.filter((c) => c.id !== id));
  };

  const getCanaryUrl = (token: string) =>
    typeof window !== 'undefined' ? `${window.location.origin}/api/canary/${token}` : `/api/canary/${token}`;

  const handleCopy = async (id: string, url: string) => {
    try {
      await navigator.clipboard.writeText(url);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1600);
    } catch {
      // ignore clipboard error
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-6 px-5 py-10 sm:px-8">
      <section>
        <Eyebrow>Canary Tokens</Eyebrow>
        <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-white sm:text-4xl">
          Tripwire beacons for cold-storage backups.
        </h1>
        <p className="mt-2 max-w-2xl text-sm leading-relaxed text-white/55">
          Embed a unique canary URL inside exported wallet archives, paper-backup QR metadata, or private repositories. Any request to an armed beacon logs timestamp, IP, and User-Agent.
        </p>
      </section>

      {/* Create Canary Form */}
      <section className="panel p-5">
        <form onSubmit={handleCreate} className="flex flex-wrap items-end gap-3">
          <label className="min-w-[240px] flex-1">
            <Eyebrow>Label for new tripwire beacon</Eyebrow>
            <input
              type="text"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="e.g. Hardware Backup Envelope · Vault B"
              className="mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white placeholder:text-white/25"
            />
          </label>
          <button
            type="submit"
            disabled={creating || !label.trim()}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-[#53eabc] px-4 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-40"
          >
            <Plus className="size-3.5" />
            Arm New Canary
          </button>
        </form>
      </section>

      {/* Canary List */}
      <section className="space-y-3">
        {canaries.length === 0 ? (
          <div className="panel p-8 text-center text-xs text-white/45">
            No canary beacons armed yet. Create one above to generate a tripwire endpoint.
          </div>
        ) : (
          canaries.map((c) => {
            const url = getCanaryUrl(c.token);
            return (
              <article key={c.id} className="panel p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <Radio className={`size-4 ${c.armed ? 'text-[#53eabc]' : 'text-white/35'}`} />
                    <div>
                      <h2 className="font-display text-sm font-semibold text-white">{c.label}</h2>
                      <p className="text-[11px] text-white/40">Created {new Date(c.created_date).toLocaleString()}</p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <StatusTag tone={c.hitsCount > 0 ? 'bad' : c.armed ? 'good' : 'neutral'}>
                      {c.hitsCount > 0 ? `${c.hitsCount} hit(s) detected` : c.armed ? 'armed' : 'disarmed'}
                    </StatusTag>
                    <button
                      type="button"
                      onClick={() => handleToggleArm(c)}
                      className="rounded-lg border border-white/15 bg-white/[0.04] px-2.5 py-1 text-xs text-white/80 hover:bg-white/10"
                    >
                      {c.armed ? 'Disarm' : 'Re-arm'}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleTestTrigger(c.token)}
                      className="rounded-lg border border-white/15 bg-white/[0.04] px-2.5 py-1 text-xs text-white/80 hover:bg-white/10"
                    >
                      Test Ping
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(c.id)}
                      aria-label={`Delete ${c.label}`}
                      className="rounded-lg border border-rose-400/20 bg-rose-400/10 p-1.5 text-rose-200 hover:bg-rose-400/20"
                    >
                      <Trash2 className="size-3.5" />
                    </button>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.07] bg-black/45 px-3.5 py-2.5">
                  <span className="mono break-all text-xs text-[#53eabc]">{url}</span>
                  <button
                    type="button"
                    onClick={() => handleCopy(c.id, url)}
                    className="inline-flex items-center gap-1 rounded-md border border-white/15 bg-white/[0.05] px-2.5 py-1 text-[11px] text-white/85 hover:bg-white/10 shrink-0"
                  >
                    {copiedId === c.id ? <Check className="size-3 text-[#53eabc]" /> : <Copy className="size-3" />}
                    {copiedId === c.id ? 'Copied URL' : 'Copy URL'}
                  </button>
                </div>

                {c.hits?.length ? (
                  <div className="space-y-1.5 border-t border-white/[0.06] pt-3">
                    <div className="flex items-center gap-1.5 text-xs font-medium text-rose-300">
                      <ShieldAlert className="size-3.5" />
                      Recorded Trigger Events
                    </div>
                    {c.hits.map((h, idx) => (
                      <div key={idx} className="panel-tight flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[11px]">
                        <span className="mono text-white/80">{h.ip}</span>
                        <span className="mono truncate text-white/50 max-w-md">{h.ua || 'Unknown client'}</span>
                        <span className="mono text-white/45">{new Date(h.at).toLocaleString()}</span>
                      </div>
                    ))}
                  </div>
                ) : null}
              </article>
            );
          })
        )}
      </section>
    </div>
  );
}
