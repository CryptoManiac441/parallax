import React, { useEffect, useMemo, useState } from 'react';
import { ArrowLeft, Download, KeyRound, Loader2, RefreshCw, Trash2 } from 'lucide-react';
import { Eyebrow, StatusTag } from '../components/Layout';
import type { RevealPayload } from '../components/RevealGateModal';
import type { StagedConfirmation } from '../components/ApproveTxModal';
import { MasterDashboardTable, type DashboardAssetRow } from '../components/MasterDashboardTable';
import { MultiChainTxStaging, type ChainModelType } from '../components/MultiChainTxStaging';
import { encodeStellarSecretSeed, hexToBytes } from '../lib/crypto';
import type { WalletFileRecord } from '../lib/atlasEngine';
import type { StellarPortfolio } from '../lib/workflowEngine';
import { downloadTextFile } from '../lib/textExport';
import { formatUsdValue, type HeldAssetItem } from '../lib/masterTable';
import { filterSecretBackedWallets } from '../lib/walletPolicy';

interface LiveChainSummary {
  exists: boolean;
  status: 'Active' | 'Unfunded' | 'Derived' | 'Error';
  assetsHeld: HeldAssetItem[];
  nonZeroAssets: HeldAssetItem[];
  totalUsd: number | null;
  meta?: Record<string, unknown>;
  error?: string;
}

interface WalletLivePayload {
  ok: boolean;
  priceSource: string;
  priceUpdatedAt: string;
  prices: Record<string, number>;
  chains: Record<string, LiveChainSummary>;
}

export function PortfolioPage({
  fileId,
  onReveal,
  onStageTx,
  onNavigate,
}: {
  fileId?: string;
  onReveal: (payload: RevealPayload) => void;
  onStageTx: (staged: StagedConfirmation, onExecute: (simulateOnly: boolean) => Promise<{ ok: boolean; error?: string }>) => void;
  onNavigate: (path: string) => void;
}) {
  const [wallets, setWallets] = useState<WalletFileRecord[]>([]);
  const [liveByWallet, setLiveByWallet] = useState<Record<string, StellarPortfolio | null>>({});
  const [multiLiveByWallet, setMultiLiveByWallet] = useState<Record<string, WalletLivePayload | null>>({});
  const [priceSource, setPriceSource] = useState<string>('');
  const [loading, setLoading] = useState(true);
  const [stagingTarget, setStagingTarget] = useState<{
    model: ChainModelType;
    address: string;
    template?: string;
  } | null>(null);

  const loadPortfolio = async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/wallets');
      const json = await res.json();
      const list = filterSecretBackedWallets((json.items || []) as WalletFileRecord[]);
      setWallets(list);

      const entries = await Promise.all(
        list.map(async (w) => {
          try {
            const pRes = await fetch('/api/portfolio/wallet-live', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ addresses: w.addresses || {} }),
            });
            const payload = (await pRes.json()) as WalletLivePayload;
            const rawStellar = (payload.chains?.stellar?.meta?.rawPortfolio as StellarPortfolio | undefined) || null;
            return { id: w.id, payload, rawStellar };
          } catch {
            return { id: w.id, payload: null, rawStellar: null };
          }
        }),
      );

      const multiMap: Record<string, WalletLivePayload | null> = {};
      const stellarMap: Record<string, StellarPortfolio | null> = {};
      let latestPriceSource = '';
      for (const e of entries) {
        multiMap[e.id] = e.payload;
        stellarMap[e.id] = e.rawStellar;
        if (e.payload?.priceSource && e.payload.priceSource !== 'Unavailable') {
          latestPriceSource = e.payload.priceSource;
        }
      }
      setMultiLiveByWallet(multiMap);
      setLiveByWallet(stellarMap);
      setPriceSource(latestPriceSource);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadPortfolio();
  }, [fileId]);

  const selectedWallet = useMemo(
    () => (fileId ? wallets.find((w) => w.id === fileId) || null : null),
    [wallets, fileId],
  );

  // Build Master Dashboard rows for all wallets (or selected wallet) with live assets & USD value
  const dashboardRows: DashboardAssetRow[] = useMemo(() => {
    const scope = selectedWallet ? [selectedWallet] : wallets;
    const rows: DashboardAssetRow[] = [];

    for (const w of scope) {
      const multi = multiLiveByWallet[w.id];
      const live = liveByWallet[w.id];
      const stellarAddr = w.addresses?.stellar;
      if (stellarAddr) {
        const stellarLive = multi?.chains?.stellar;
        const balances = stellarLive?.nonZeroAssets?.length
          ? stellarLive.nonZeroAssets.map((h) => `${h.balance} ${h.code}`).join(' · ')
          : live?.exists === false
            ? '0 XLM (Unfunded)'
            : loading
              ? 'Checking Horizon…'
              : '0 XLM';
        rows.push({
          id: `${w.id}-stellar`,
          walletId: w.id,
          hasSecret: Boolean(w.secret || w.hasSecret),
          claimablesCount: live?.claimables?.length || 0,
          chain: 'Stellar (XLM)',
          chainModel: 'stellar',
          publicAddress: stellarAddr,
          balanceLabel: balances,
          assetsAndPools: `${live?.pools?.length || 0} pools · ${live?.claimables?.length || 0} claimables · ${live?.signers?.length || 0} signers`,
          assetsHeld: stellarLive?.assetsHeld,
          totalUsd: stellarLive ? stellarLive.totalUsd : null,
          sourceArtifact: w.source || w.name,
          status: stellarLive?.status || (live?.exists ? 'Active' : 'Derived'),
          secretHex: w.secret,
          stellarSecret: w.secret && w.curve === 'ed25519' ? encodeStellarSecretSeed(hexToBytes(w.secret)) : undefined,
          path: w.hdPath || "m/44'/148'/0'",
        });
      }

      if (w.addresses?.ethereum) {
        const evmLive = multi?.chains?.ethereum;
        rows.push({
          id: `${w.id}-evm`,
          walletId: w.id,
          hasSecret: Boolean(w.curve === 'secp256k1' && (w.secret || w.hasSecret)),
          chain: 'Ethereum / EVM',
          chainModel: 'evm',
          publicAddress: w.addresses.ethereum,
          balanceLabel: evmLive?.nonZeroAssets?.length
            ? evmLive.nonZeroAssets.map((a) => `${a.balance} ${a.code}`).join(' · ')
            : '0 ETH across primary EVM L1/L2s',
          assetsAndPools: `${evmLive?.meta?.chainsChecked || 5} EVM chains queried`,
          assetsHeld: evmLive?.assetsHeld,
          totalUsd: evmLive ? evmLive.totalUsd : null,
          sourceArtifact: w.source || w.name,
          status: evmLive?.status || 'Derived',
          secretHex: w.curve === 'secp256k1' ? w.secret : undefined,
          path: w.hdPath || "m/44'/60'/0'/0/0",
        });
      }

      if (w.addresses?.bitcoin) {
        const btcLive = multi?.chains?.bitcoin;
        rows.push({
          id: `${w.id}-btc`,
          walletId: w.id,
          hasSecret: Boolean(w.curve === 'secp256k1' && (w.secret || w.hasSecret)),
          chain: 'Bitcoin SegWit',
          chainModel: 'bitcoin',
          publicAddress: w.addresses.bitcoin,
          balanceLabel: btcLive?.nonZeroAssets?.length
            ? btcLive.nonZeroAssets.map((a) => `${a.balance} ${a.code}`).join(' · ')
            : '0 BTC (BIP-84 P2WPKH)',
          assetsAndPools: String(btcLive?.meta?.reason || 'Blockstream UTXO probe'),
          assetsHeld: btcLive?.assetsHeld,
          totalUsd: btcLive ? btcLive.totalUsd : null,
          sourceArtifact: w.source || w.name,
          status: btcLive?.status || 'Derived',
          secretHex: w.curve === 'secp256k1' ? w.secret : undefined,
          path: w.hdPath || "m/84'/0'/0'/0/0",
        });
      }

      if (w.addresses?.xrpl) {
        const xrplLive = multi?.chains?.xrpl;
        rows.push({
          id: `${w.id}-xrpl`,
          walletId: w.id,
          hasSecret: Boolean(w.secret || w.hasSecret),
          chain: 'XRPL',
          chainModel: 'xrpl',
          publicAddress: w.addresses.xrpl,
          balanceLabel: xrplLive?.nonZeroAssets?.length
            ? xrplLive.nonZeroAssets.map((a) => `${a.balance} ${a.code}`).join(' · ')
            : '0 XRP',
          assetsAndPools: String(xrplLive?.meta?.reason || 'XRPL Mainnet'),
          assetsHeld: xrplLive?.assetsHeld,
          totalUsd: xrplLive ? xrplLive.totalUsd : null,
          sourceArtifact: w.source || w.name,
          status: xrplLive?.status || 'Derived',
          secretHex: w.secret,
          path: w.hdPath || "m/44'/144'/0'/0/0",
        });
      }
    }
    return rows;
  }, [wallets, selectedWallet, liveByWallet, multiLiveByWallet, loading]);

  const totals = useMemo(() => {
    let funded = 0;
    let holdings = 0;
    let pools = 0;
    let claimables = 0;
    let totalUsd = 0;
    for (const live of Object.values(liveByWallet)) {
      if (!live) continue;
      if (live.exists) funded++;
      holdings += live.holdings?.filter((h) => Number(h.balance || 0) > 0).length || 0;
      pools += live.pools?.length || 0;
      claimables += live.claimables?.length || 0;
    }
    for (const row of dashboardRows) {
      if (typeof row.totalUsd === 'number' && Number.isFinite(row.totalUsd)) {
        totalUsd += row.totalUsd;
      }
    }
    return { wallets: wallets.length, funded, holdings, pools, claimables, totalUsd };
  }, [wallets, liveByWallet, dashboardRows]);

  const handleExportPortfolio = () => {
    const scope = selectedWallet ? [selectedWallet] : wallets;
    const lines = [
      'PARALLAX — PORTFOLIO EXPORT (PRIVATE KEYS REDACTED)',
      `Exported: ${new Date().toISOString()}`,
      `Wallets: ${scope.length}`,
      '',
    ];
    for (const w of scope) {
      const live = liveByWallet[w.id];
      lines.push('====================================================================');
      lines.push(`${w.name} (${w.role} · ${w.curve})`);
      lines.push(`Verification: ${w.verification || '—'}`);
      for (const [k, v] of Object.entries(w.addresses || {})) {
        lines.push(`  ${k}: ${v}`);
      }
      if (live?.holdings?.length) {
        lines.push('  Balances:');
        for (const h of live.holdings) {
          lines.push(`    ${h.balance} ${h.code}${h.issuer ? ` (${h.issuer})` : ''}`);
        }
      }
      lines.push('');
    }
    downloadTextFile(`parallax-portfolio-${Date.now()}.txt`, lines.join('\n'));
  };

  const handleDeleteWallet = async (id: string) => {
    await fetch(`/api/wallets/${id}`, { method: 'DELETE' });
    setWallets((prev) => prev.filter((w) => w.id !== id));
    if (fileId === id) onNavigate('/portfolio');
  };

  return (
    <div className="mx-auto max-w-6xl space-y-6 px-5 py-10 sm:px-8">
      <section className="flex flex-wrap items-end justify-between gap-4">
        <div>
          {selectedWallet ? (
            <button
              type="button"
              onClick={() => onNavigate('/portfolio')}
              className="mb-2 inline-flex items-center gap-1.5 text-xs text-white/60 hover:text-white"
            >
              <ArrowLeft className="size-3.5" />
              All wallets in portfolio
            </button>
          ) : null}
          <Eyebrow>{selectedWallet ? 'Wallet Detail' : 'Portfolio'}</Eyebrow>
          <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-white sm:text-4xl">
            {selectedWallet ? selectedWallet.name : 'Aggregated holdings, pools, and claimables.'}
          </h1>
          <p className="mt-2 max-w-2xl text-sm leading-relaxed text-white/55">
            {selectedWallet
              ? selectedWallet.verification || 'Multi-chain addresses derived in-tab and queried against live ledgers.'
              : 'Live account state aggregated across your saved wallet folder with context-aware transaction staging.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={loadPortfolio}
            disabled={loading}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-3 text-xs text-white/85 hover:bg-white/10"
          >
            {loading ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
            Refresh Live Balances
          </button>
          <button
            type="button"
            onClick={handleExportPortfolio}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-[#53eabc] px-3.5 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8]"
          >
            <Download className="size-3.5" />
            Export TXT
          </button>
        </div>
      </section>

      {!selectedWallet ? (
        <section className="grid grid-cols-2 gap-3 sm:grid-cols-5">
          {[
            { label: 'Total USD Value', val: formatUsdValue(totals.totalUsd) },
            { label: 'Wallets in Folder', val: totals.wallets },
            { label: 'Funded Accounts', val: totals.funded },
            { label: 'Held Assets', val: totals.holdings },
            { label: 'Pools / Claimables', val: `${totals.pools} / ${totals.claimables}` },
          ].map((k) => (
            <div key={k.label} className="panel p-4">
              <div className="font-display text-2xl font-semibold text-white tabular-nums">{k.val}</div>
              <div className="mt-1 text-[11px] text-white/45">{k.label}</div>
            </div>
          ))}
        </section>
      ) : null}

      {/* Master Dashboard Table */}
      <MasterDashboardTable
        rows={dashboardRows}
        priceSource={priceSource}
        onReveal={onReveal}
        onClaimablesShortcut={(row) =>
          onNavigate(`/workflow?tab=claimables&wallet=${encodeURIComponent(row.publicAddress)}`)
        }
        onAction={(row, action) => {
          const tpl =
            action === 'merge'
              ? row.chainModel === 'bitcoin'
                ? 'utxo-consolidation'
                : row.chainModel === 'stellar'
                  ? 'accountMerge'
                  : undefined
              : action === 'sell' && row.chainModel === 'evm'
                ? 'erc20-swap'
                : undefined;
          setStagingTarget({ model: row.chainModel, address: row.publicAddress, template: tpl });
        }}
      />

      {stagingTarget ? (
        <MultiChainTxStaging
          initialChainModel={stagingTarget.model}
          initialAddress={stagingTarget.address}
          initialTemplate={stagingTarget.template}
          onStageConfirm={(staged) =>
            onStageTx(staged, async (simulateOnly) => {
              await fetch('/api/tx-runs', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                  id: `run-${Date.now()}`,
                  label: staged.title,
                  kind: 'single',
                  process: 'portfolio-master-table',
                  status: simulateOnly ? 'simulated' : 'staged',
                  network: staged.chain,
                  source: staged.signer,
                  signerAddress: staged.signer,
                  operations: [staged.humanSummary],
                  startedAt: new Date().toISOString(),
                  endedAt: new Date().toISOString(),
                }),
              });
              return { ok: true };
            })
          }
        />
      ) : null}

      {/* Wallet Cards List or Detail View */}
      {selectedWallet ? (
        <section className="panel p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <Eyebrow>Derived Network Addresses ({Object.keys(selectedWallet.addresses || {}).length})</Eyebrow>
            <div className="flex items-center gap-2">
              {selectedWallet.secret || selectedWallet.hasSecret ? (
                <button
                  type="button"
                  onClick={() =>
                    onReveal({
                      title: `Reveal ${selectedWallet.name} Secret`,
                      label:
                        selectedWallet.curve === 'ed25519'
                          ? 'Stellar Secret Seed (S…)'
                          : 'Raw 256-bit Secret Hex',
                      value: selectedWallet.secret
                        ? selectedWallet.curve === 'ed25519'
                          ? encodeStellarSecretSeed(hexToBytes(selectedWallet.secret))
                          : selectedWallet.secret
                        : '',
                      secondaryLabel: 'Raw 32-Byte Hex',
                      secondaryValue: selectedWallet.secret,
                      walletId: selectedWallet.id,
                      address: selectedWallet.addresses?.stellar || selectedWallet.addresses?.ethereum,
                    })
                  }
                  className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400/25 bg-amber-400/10 px-3 py-1.5 text-xs text-amber-200 hover:bg-amber-400/20"
                >
                  <KeyRound className="size-3.5" />
                  View Private Key
                </button>
              ) : null}
              <button
                type="button"
                onClick={() => handleDeleteWallet(selectedWallet.id)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-rose-400/25 bg-rose-400/10 px-3 py-1.5 text-xs text-rose-200 hover:bg-rose-400/20"
              >
                <Trash2 className="size-3.5" />
                Remove Wallet
              </button>
            </div>
          </div>

          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            {Object.entries(selectedWallet.addresses || {}).map(([net, addr]) => (
              <div key={net} className="panel-tight p-3">
                <div className="text-[10px] uppercase tracking-wider text-white/40">{net}</div>
                <div className="mono mt-1 break-all text-[11px] text-[#53eabc]">{addr}</div>
              </div>
            ))}
          </div>
        </section>
      ) : (
        <section className="space-y-3">
          <Eyebrow>Saved Wallets ({wallets.length})</Eyebrow>
          <div className="grid gap-3 md:grid-cols-2">
            {wallets.map((w) => {
              const live = liveByWallet[w.id];
              return (
                <article key={w.id} className="panel p-4 space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <h2 className="font-display text-sm font-semibold text-white">{w.name}</h2>
                      <p className="text-xs text-white/45">{w.verification || w.source || w.curve}</p>
                    </div>
                    <StatusTag tone={live?.exists ? 'good' : 'neutral'}>
                      {live?.exists ? `${live.holdings.length} asset(s)` : w.role}
                    </StatusTag>
                  </div>
                  <div className="mono truncate text-[11px] text-[#53eabc]">
                    {w.addresses?.stellar || w.addresses?.ethereum || '—'}
                  </div>
                  <div className="flex items-center justify-between border-t border-white/[0.06] pt-2.5 text-xs">
                    <button
                      type="button"
                      onClick={() => onNavigate(`/portfolio/${w.id}`)}
                      className="text-[#53eabc] hover:underline"
                    >
                      Inspect full addresses
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDeleteWallet(w.id)}
                      className="text-white/40 hover:text-rose-300"
                    >
                      Remove
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
