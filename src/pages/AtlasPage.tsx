import React, { useEffect, useMemo, useState } from 'react';
import { ArrowRight, Compass, KeyRound, Loader2, RefreshCw, ShieldAlert } from 'lucide-react';
import { Eyebrow, StatusTag } from '../components/Layout';
import { buildAtlasData, type WalletFileRecord } from '../lib/atlasEngine';
import type { StellarPortfolio } from '../lib/workflowEngine';
import { filterSecretBackedWallets } from '../lib/walletPolicy';

export function AtlasPage({ onNavigate }: { onNavigate: (path: string) => void }) {
  const [wallets, setWallets] = useState<WalletFileRecord[]>([]);
  const [liveByWalletId, setLiveByWalletId] = useState<Record<string, StellarPortfolio | null>>({});
  const [loading, setLoading] = useState(true);
  const [activeRoleTab, setActiveRoleTab] = useState<
    'issuers' | 'signers' | 'anchors' | 'sponsors' | 'sponsored' | 'permissioned' | 'holders'
  >('issuers');

  const loadAtlas = async () => {
    setLoading(true);
    try {
      const wRes = await fetch('/api/wallets');
      const wJson = await wRes.json();
      const list = filterSecretBackedWallets((wJson.items || []) as WalletFileRecord[]);
      setWallets(list);

      const liveEntries = await Promise.all(
        list.map(async (w) => {
          if (!w.addresses?.stellar) return [w.id, null] as const;
          try {
            const pRes = await fetch('/api/stellar/portfolio', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ stellar: w.addresses.stellar, historyLimit: 5 }),
            });
            const pJson = (await pRes.json()) as StellarPortfolio;
            return [w.id, pJson] as const;
          } catch {
            return [w.id, null] as const;
          }
        }),
      );
      setLiveByWalletId(Object.fromEntries(liveEntries));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAtlas();
  }, []);

  const atlas = useMemo(() => buildAtlasData(wallets, liveByWalletId), [wallets, liveByWalletId]);

  const roleTabs: { id: typeof activeRoleTab; label: string; count: number }[] = [
    { id: 'issuers', label: 'Issuers', count: atlas.stellar.issuers.length },
    { id: 'signers', label: 'Signers', count: atlas.stellar.signers.length },
    { id: 'holders', label: 'Holders', count: atlas.stellar.holders.length },
    { id: 'anchors', label: 'Anchors', count: atlas.stellar.anchors.length },
    { id: 'sponsors', label: 'Sponsors', count: atlas.stellar.sponsors.length },
    { id: 'sponsored', label: 'Sponsored', count: atlas.stellar.sponsored.length },
    { id: 'permissioned', label: 'Permissioned', count: atlas.stellar.permissioned.length },
  ];

  return (
    <div className="mx-auto max-w-6xl space-y-6 px-5 py-10 sm:px-8">
      <section className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <Eyebrow>Wallet Atlas</Eyebrow>
          <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-white sm:text-4xl">
            Every wallet, every role, every signer relationship.
          </h1>
          <p className="mt-2 max-w-2xl text-sm leading-relaxed text-white/55">
            Maps your saved folder across 8 network families, indexes Stellar co-signers against threshold weights, and classifies live on-chain roles.
          </p>
        </div>

        <button
          type="button"
          onClick={loadAtlas}
          disabled={loading}
          className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-3.5 text-xs text-white/85 hover:bg-white/10 disabled:opacity-50"
        >
          {loading ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
          Refresh Live Graph
        </button>
      </section>

      {/* KPI Strip */}
      <section className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        {[
          { label: 'Loaded Wallets', val: atlas.totals.wallets },
          { label: 'Funded On-Chain', val: atlas.totals.funded },
          { label: 'Networks Reached', val: atlas.totals.networks },
          { label: 'Asset Issuers', val: atlas.totals.issuers },
          { label: 'Indexed Signers', val: atlas.totals.signers },
        ].map((kpi) => (
          <div key={kpi.label} className="panel p-4">
            <div className="font-display text-2xl font-semibold text-white tabular-nums">{kpi.val}</div>
            <div className="mt-1 text-[11px] text-white/45">{kpi.label}</div>
          </div>
        ))}
      </section>

      {/* 7 Stellar Roles Explorer */}
      <section className="panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <Eyebrow>Stellar Account Roles</Eyebrow>
            <p className="mt-0.5 text-xs text-white/50">
              Live role classification computed from Horizon thresholds, issued assets, sponsorship reserves, and TOML declarations.
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {roleTabs.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setActiveRoleTab(t.id)}
                className={`rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  activeRoleTab === t.id
                    ? 'bg-[#53eabc] text-[#061812]'
                    : 'border border-white/10 bg-white/[0.03] text-white/65 hover:text-white'
                }`}
              >
                {t.label} ({t.count})
              </button>
            ))}
          </div>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          {activeRoleTab === 'issuers' ? (
            atlas.stellar.issuers.length === 0 ? (
              <p className="py-4 text-xs text-white/45">No asset issuers detected in loaded wallets.</p>
            ) : (
              atlas.stellar.issuers.map((item) => (
                <div key={item.wallet.id} className="panel-tight p-4 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-display text-sm font-semibold text-white">{item.wallet.name}</span>
                    <StatusTag tone="good">{item.wallet.assetCode || `${item.issued.length} issued`}</StatusTag>
                  </div>
                  <div className="mono break-all text-[11px] text-[#53eabc]">{item.wallet.addresses.stellar}</div>
                  <div className="text-xs text-white/55">Home domain: {item.domain || 'unset'}</div>
                  <div className="flex justify-end pt-1">
                    <button
                      type="button"
                      onClick={() => onNavigate(`/portfolio/${item.wallet.id}`)}
                      className="inline-flex items-center gap-1 text-xs text-[#53eabc] hover:underline"
                    >
                      Inspect account
                      <ArrowRight className="size-3" />
                    </button>
                  </div>
                </div>
              ))
            )
          ) : null}

          {activeRoleTab === 'signers' ? (
            atlas.stellar.signers.length === 0 ? (
              <p className="py-4 text-xs text-white/45">No multi-sig or co-signer wallets found.</p>
            ) : (
              atlas.stellar.signers.map((item) => (
                <div key={item.wallet.id} className="panel-tight p-4 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-display text-sm font-semibold text-white">{item.wallet.name}</span>
                    <StatusTag tone="info">weight {item.weight ?? 'n/a'}</StatusTag>
                  </div>
                  <div className="mono break-all text-[11px] text-[#53eabc]">{item.wallet.addresses.stellar}</div>
                  {item.thresholds ? (
                    <div className="mono text-[11px] text-white/50">
                      Thresholds L/M/H: {item.thresholds.low_threshold}/{item.thresholds.med_threshold}/
                      {item.thresholds.high_threshold}
                    </div>
                  ) : null}
                  {item.signsFor.length > 0 ? (
                    <div className="text-[11px] text-emerald-300">
                      Co-signs for {item.signsFor.length} account(s)
                    </div>
                  ) : null}
                </div>
              ))
            )
          ) : null}

          {activeRoleTab === 'holders' ? (
            atlas.stellar.holders.length === 0 ? (
              <p className="py-4 text-xs text-white/45">No holder accounts in wallet folder.</p>
            ) : (
              atlas.stellar.holders.map((item) => (
                <div key={item.wallet.id} className="panel-tight p-4 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-display text-sm font-semibold text-white">{item.wallet.name}</span>
                    <StatusTag tone={item.balance.length ? 'good' : 'neutral'}>
                      {item.balance.length} balance(s)
                    </StatusTag>
                  </div>
                  <div className="mono break-all text-[11px] text-[#53eabc]">{item.wallet.addresses.stellar}</div>
                  <div className="flex items-center justify-between pt-1">
                    <span className="text-[11px] text-white/45">{item.wallet.verification || item.wallet.curve}</span>
                    <button
                      type="button"
                      onClick={() => onNavigate(`/portfolio/${item.wallet.id}`)}
                      className="inline-flex items-center gap-1 text-xs text-[#53eabc] hover:underline"
                    >
                      Open Detail
                      <ArrowRight className="size-3" />
                    </button>
                  </div>
                </div>
              ))
            )
          ) : null}

          {activeRoleTab === 'anchors' ? (
            atlas.stellar.anchors.length === 0 ? (
              <p className="py-4 text-xs text-white/45">No SEP-24 / SEP-6 anchor endpoints discovered yet.</p>
            ) : (
              atlas.stellar.anchors.map((a) => (
                <div key={a.wallet.id} className="panel-tight p-4">
                  <div className="font-display text-sm font-semibold text-white">{a.wallet.name}</div>
                  <div className="mono mt-1 text-xs text-[#53eabc]">{a.domain}</div>
                </div>
              ))
            )
          ) : null}

          {activeRoleTab === 'sponsors' ? (
            atlas.stellar.sponsors.length === 0 ? (
              <p className="py-4 text-xs text-white/45">No accounts currently sponsoring external ledger entries.</p>
            ) : (
              atlas.stellar.sponsors.map((s) => (
                <div key={s.wallet.id} className="panel-tight p-4">
                  <div className="font-display text-sm font-semibold text-white">{s.wallet.name}</div>
                  <div className="mono mt-1 text-xs text-white/65">Sponsoring {s.sponsoring} entries</div>
                </div>
              ))
            )
          ) : null}

          {activeRoleTab === 'sponsored' ? (
            atlas.stellar.sponsored.length === 0 ? (
              <p className="py-4 text-xs text-white/45">No reserve-sponsored accounts detected.</p>
            ) : (
              atlas.stellar.sponsored.map((s) => (
                <div key={s.wallet.id} className="panel-tight p-4">
                  <div className="font-display text-sm font-semibold text-white">{s.wallet.name}</div>
                  <div className="mono mt-1 text-xs text-white/65">Sponsor: {s.sponsor || `${s.sponsored} entries`}</div>
                </div>
              ))
            )
          ) : null}

          {activeRoleTab === 'permissioned' ? (
            atlas.stellar.permissioned.length === 0 ? (
              <p className="py-4 text-xs text-white/45">No permissioned (master_weight = 0) accounts detected.</p>
            ) : (
              atlas.stellar.permissioned.map((p) => (
                <div key={p.wallet.id} className="panel-tight p-4 space-y-1">
                  <div className="flex items-center gap-2">
                    <ShieldAlert className="size-4 text-amber-300" />
                    <span className="font-display text-sm font-semibold text-white">{p.wallet.name}</span>
                  </div>
                  <div className="mono text-[11px] text-white/60">{p.signers.length} delegated signer(s)</div>
                </div>
              ))
            )
          ) : null}
        </div>
      </section>

      {/* Cross-Account Signer Index */}
      <section className="panel p-5 space-y-3">
        <div className="flex items-center justify-between">
          <Eyebrow>Cross-Account Signer Index ({atlas.signerMap.length})</Eyebrow>
          <KeyRound className="size-4 text-white/40" />
        </div>
        {atlas.signerMap.length === 0 ? (
          <p className="text-xs text-white/45">
            No delegated external signers active across your Stellar folder yet.
          </p>
        ) : (
          <div className="space-y-2">
            {atlas.signerMap.map((entry) => (
              <div key={entry.key} className="panel-tight p-3.5 space-y-2">
                <div className="mono break-all text-xs text-[#53eabc]">{entry.key}</div>
                <div className="flex flex-wrap gap-2">
                  {entry.accounts.map((acc) => (
                    <span
                      key={acc.account}
                      className="mono rounded border border-white/10 bg-black/40 px-2 py-1 text-[11px] text-white/75"
                    >
                      {acc.walletName} (weight {acc.weight})
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Network Family Clusters */}
      <section className="space-y-3">
        <Eyebrow>Network Family Clusters ({atlas.clusters.length})</Eyebrow>
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
          {atlas.clusters.map((cluster) => (
            <article key={cluster.id} className="panel p-4 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Compass className="size-4 text-[#53eabc]" />
                  <h2 className="font-display text-sm font-semibold text-white">{cluster.label}</h2>
                </div>
                <StatusTag tone="neutral">{cluster.wallets.length} wallet(s)</StatusTag>
              </div>
              <p className="text-xs text-white/50">{cluster.networks.length} derived networks reached</p>
              <div className="flex flex-wrap gap-1.5 pt-1">
                {cluster.networks.slice(0, 8).map((n) => (
                  <span
                    key={n}
                    className="rounded border border-white/[0.08] bg-white/[0.03] px-2 py-0.5 text-[11px] text-white/70"
                  >
                    {n}
                  </span>
                ))}
                {cluster.networks.length > 8 ? (
                  <span className="text-[11px] text-white/40">+{cluster.networks.length - 8} more</span>
                ) : null}
              </div>
            </article>
          ))}
        </div>
      </section>
    </div>
  );
}
