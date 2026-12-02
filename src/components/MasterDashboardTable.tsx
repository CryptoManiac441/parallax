import React from 'react';
import { ArrowRightLeft, Coins, KeyRound, Merge, Send, Tag } from 'lucide-react';
import type { RevealPayload } from './RevealGateModal';
import { formatAssetAmount, formatUsdValue, type HeldAssetItem } from '../lib/masterTable';

export interface DashboardAssetRow {
  id: string;
  walletId?: string;
  hasSecret?: boolean;
  claimablesCount?: number;
  chain: string;
  chainModel: 'bitcoin' | 'evm' | 'xrpl' | 'stellar' | 'solana' | 'cosmos';
  publicAddress: string;
  balanceLabel: string;
  assetsAndPools: string;
  assetsHeld?: HeldAssetItem[];
  totalUsd?: number | null;
  sourceArtifact: string;
  status: 'Active' | 'Unfunded' | 'Derived' | 'Error';
  secretHex?: string;
  stellarSecret?: string;
  wifCompressed?: string;
  path?: string;
}

export function MasterDashboardTable({
  rows,
  priceSource,
  onAction,
  onReveal,
  onClaimablesShortcut,
}: {
  rows: DashboardAssetRow[];
  priceSource?: string | null;
  onAction: (row: DashboardAssetRow, action: 'sell' | 'withdraw' | 'merge' | 'stage') => void;
  onReveal: (payload: RevealPayload) => void;
  onClaimablesShortcut?: (row: DashboardAssetRow) => void;
}) {
  const [filterMode, setFilterMode] = React.useState<'all' | 'held'>('all');
  const [searchQuery, setSearchQuery] = React.useState('');
  const [page, setPage] = React.useState(0);
  const PAGE_SIZE = 40;

  const sortedRows = React.useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const base =
      filterMode === 'held'
        ? rows.filter(
            (r) =>
              (r.totalUsd ?? 0) > 0 ||
              (r.assetsHeld ? r.assetsHeld.some((a) => Number(a.balance || 0) > 0) : false),
          )
        : rows;
    const filtered = q
      ? base.filter(
          (r) =>
            r.chain.toLowerCase().includes(q) ||
            r.publicAddress.toLowerCase().includes(q) ||
            r.sourceArtifact.toLowerCase().includes(q) ||
            r.balanceLabel.toLowerCase().includes(q),
        )
      : base;
    return [...filtered].sort((a, b) => {
      const usdDiff = (b.totalUsd ?? -1) - (a.totalUsd ?? -1);
      if (usdDiff !== 0) return usdDiff;
      const aHeld = a.assetsHeld?.some((x) => Number(x.balance || 0) > 0) ? 1 : 0;
      const bHeld = b.assetsHeld?.some((x) => Number(x.balance || 0) > 0) ? 1 : 0;
      if (bHeld !== aHeld) return bHeld - aHeld;
      if (a.status === 'Active' && b.status !== 'Active') return -1;
      if (b.status === 'Active' && a.status !== 'Active') return 1;
      return 0;
    });
  }, [rows, filterMode, searchQuery]);

  React.useEffect(() => {
    setPage(0);
  }, [filterMode, searchQuery, rows.length]);

  const totalPages = Math.max(1, Math.ceil(sortedRows.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages - 1);
  const visibleRows = React.useMemo(
    () => sortedRows.slice(safePage * PAGE_SIZE, (safePage + 1) * PAGE_SIZE),
    [sortedRows, safePage],
  );

  const pricedRows = rows.filter((r) => typeof r.totalUsd === 'number' && Number.isFinite(r.totalUsd));
  const grandTotalUsd = pricedRows.reduce((sum, r) => sum + (r.totalUsd || 0), 0);
  const totalNonZeroHoldings = rows.reduce(
    (sum, r) => sum + (r.assetsHeld ? r.assetsHeld.filter((a) => Number(a.balance || 0) > 0).length : 0),
    0,
  );

  return (
    <div className="panel overflow-hidden" data-testid="master-dashboard-table">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.07] px-5 py-3.5">
        <div>
          <div className="eyebrow">Master Dashboard Table</div>
          <p className="mt-0.5 text-xs text-white/50">
            Assets held and live US dollar valuation across derived and funded accounts
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 text-xs">
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter address, chain, artifact…"
            className="h-7 w-44 rounded-lg border border-white/15 bg-black/40 px-2.5 text-[11px] text-white placeholder:text-white/35 focus:border-[#53eabc] focus:outline-none"
          />
          <div className="inline-flex items-center gap-1 rounded-lg border border-white/10 bg-black/40 p-0.5">
            <button
              type="button"
              onClick={() => setFilterMode('all')}
              className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors whitespace-nowrap ${
                filterMode === 'all' ? 'bg-white/12 text-white' : 'text-white/50 hover:text-white'
              }`}
            >
              All ({rows.length})
            </button>
            <button
              type="button"
              onClick={() => setFilterMode('held')}
              className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition-colors whitespace-nowrap ${
                filterMode === 'held' ? 'bg-[#53eabc] text-[#061812]' : 'text-white/50 hover:text-white'
              }`}
            >
              Held Assets ({totalNonZeroHoldings})
            </button>
          </div>
          {totalPages > 1 ? (
            <div className="inline-flex items-center gap-1 text-[11px] text-white/75">
              <button
                type="button"
                disabled={safePage === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                className="rounded border border-white/15 bg-white/[0.04] px-2 py-0.5 hover:bg-white/10 disabled:opacity-40"
              >
                Prev
              </button>
              <span className="mono px-1">
                {safePage + 1}/{totalPages}
              </span>
              <button
                type="button"
                disabled={safePage >= totalPages - 1}
                onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                className="rounded border border-white/15 bg-white/[0.04] px-2 py-0.5 hover:bg-white/10 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          ) : null}
          <span className="text-white/45">
            {totalNonZeroHoldings} held asset(s)
            {priceSource ? (
              <>
                <span aria-hidden="true"> · </span>
                <span>{priceSource}</span>
              </>
            ) : null}
          </span>
          <div className="border-l border-white/10 pl-3 text-right">
            <span className="text-[10px] uppercase tracking-wider text-white/40 block">Total Value</span>
            <span className="mono text-sm font-semibold text-[#53eabc] tabular-nums">
              {pricedRows.length > 0 ? formatUsdValue(grandTotalUsd) : '—'}
            </span>
          </div>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-white/[0.07] bg-white/[0.015] text-[10px] uppercase tracking-wider text-white/40">
              <th className="px-4 py-3 font-medium">Chain</th>
              <th className="px-4 py-3 font-medium">Public Address</th>
              <th className="px-4 py-3 font-medium">Assets Held</th>
              <th className="px-4 py-3 text-right font-medium">USD Value</th>
              <th className="px-4 py-3 font-medium">Status</th>
              <th className="px-4 py-3 text-right font-medium">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.05]">
            {sortedRows.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-white/45">
                  {filterMode === 'held'
                    ? 'No rows with non-zero balances yet. Switch to All or refresh live balances.'
                    : 'Load a wallet, paste an address, or derive a BIP-39 mnemonic to populate assets held and USD values.'}
                </td>
              </tr>
            ) : (
              visibleRows.map((row) => {
                const nonZero = (row.assetsHeld || []).filter((a) => Number(a.balance || 0) > 0);
                const zeroTrustlines = (row.assetsHeld || []).filter((a) => Number(a.balance || 0) === 0);

                return (
                  <tr key={row.id} className="hover:bg-white/[0.02] transition-colors align-top">
                    <td className="px-4 py-3 whitespace-nowrap">
                      <div className="font-medium text-white">{row.chain}</div>
                      <div className="mono mt-0.5 text-[10px] text-white/40 truncate max-w-[140px]" title={row.sourceArtifact}>
                        {row.sourceArtifact}
                      </div>
                    </td>
                    <td className="mono px-4 py-3 text-[11px] text-[#53eabc] max-w-[210px] truncate" title={row.publicAddress}>
                      {row.publicAddress}
                    </td>
                    <td className="px-4 py-3 min-w-[230px]">
                      {nonZero.length > 0 ? (
                        <div className="space-y-1">
                          {nonZero.slice(0, 6).map((asset, idx) => (
                            <div key={`${asset.code}-${asset.issuer || idx}`} className="flex items-baseline justify-between gap-3">
                              <span className="mono text-white/90 tabular-nums">
                                {formatAssetAmount(asset.balance)} <span className="text-white/70">{asset.code}</span>
                              </span>
                              <span className="mono text-[11px] text-white/45 tabular-nums">
                                {asset.valueUsd !== null && asset.valueUsd !== undefined ? formatUsdValue(asset.valueUsd) : '—'}
                              </span>
                            </div>
                          ))}
                          {nonZero.length > 6 ? (
                            <div className="text-[11px] text-white/45">+{nonZero.length - 6} more asset(s)</div>
                          ) : null}
                          {zeroTrustlines.length > 0 || row.assetsAndPools ? (
                            <div className="pt-0.5 text-[11px] text-white/40">
                              {zeroTrustlines.length > 0 ? `${zeroTrustlines.length} zero-balance trustline(s)` : ''}
                              {zeroTrustlines.length > 0 && row.assetsAndPools ? ' · ' : ''}
                              {row.assetsAndPools}
                            </div>
                          ) : null}
                        </div>
                      ) : (
                        <div>
                          <div className="mono text-white/75">{row.balanceLabel}</div>
                          {row.assetsAndPools ? <div className="text-[11px] text-white/45">{row.assetsAndPools}</div> : null}
                        </div>
                      )}
                      {onClaimablesShortcut && row.chainModel === 'stellar' ? (
                        <button
                          type="button"
                          onClick={() => onClaimablesShortcut(row)}
                          className="mt-1.5 inline-flex items-center gap-1 rounded border border-[#53eabc]/25 bg-[#53eabc]/[0.07] px-2 py-0.5 text-[10px] font-medium text-[#53eabc] hover:bg-[#53eabc]/15"
                        >
                          <Coins className="size-2.5" />
                          {row.claimablesCount && row.claimablesCount > 0
                            ? `${row.claimablesCount} Claimable · Inspect →`
                            : 'Claimables & Auth →'}
                        </button>
                      ) : null}
                    </td>
                    <td className="mono px-4 py-3 text-right whitespace-nowrap tabular-nums">
                      <div className="font-medium text-white">
                        {row.totalUsd !== undefined && row.totalUsd !== null ? formatUsdValue(row.totalUsd) : '—'}
                      </div>
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <span
                        className={`text-[11px] font-medium ${
                          row.status === 'Active'
                            ? 'text-emerald-300'
                            : row.status === 'Error'
                              ? 'text-rose-300'
                              : row.status === 'Unfunded'
                                ? 'text-white/50'
                                : 'text-white/60'
                        }`}
                      >
                        {row.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                        <button
                          type="button"
                          onClick={() => onAction(row, 'sell')}
                          className="inline-flex items-center gap-1 rounded border border-white/10 bg-white/[0.04] px-2 py-1 text-[11px] text-white/80 hover:bg-white/10 whitespace-nowrap"
                        >
                          <Tag className="size-3" />
                          Sell
                        </button>
                        <button
                          type="button"
                          onClick={() => onAction(row, 'withdraw')}
                          className="inline-flex items-center gap-1 rounded border border-white/10 bg-white/[0.04] px-2 py-1 text-[11px] text-white/80 hover:bg-white/10 whitespace-nowrap"
                        >
                          <Send className="size-3" />
                          Withdraw
                        </button>
                        <button
                          type="button"
                          onClick={() => onAction(row, 'merge')}
                          className="inline-flex items-center gap-1 rounded border border-white/10 bg-white/[0.04] px-2 py-1 text-[11px] text-white/80 hover:bg-white/10 whitespace-nowrap"
                        >
                          <Merge className="size-3" />
                          Merge Tool
                        </button>
                        <button
                          type="button"
                          onClick={() => onAction(row, 'stage')}
                          className="inline-flex items-center gap-1 rounded border border-[#53eabc]/25 bg-[#53eabc]/10 px-2 py-1 text-[11px] text-[#53eabc] hover:bg-[#53eabc]/20 whitespace-nowrap"
                        >
                          <ArrowRightLeft className="size-3" />
                          Stage Tx
                        </button>
                        {row.wifCompressed || row.stellarSecret || row.secretHex || row.hasSecret ? (
                          <button
                            type="button"
                            onClick={() =>
                              onReveal({
                                title: `Reveal ${row.chain} Private Key`,
                                label: row.wifCompressed
                                  ? 'WIF Private Key (Compressed) - Ready for Lobstr'
                                  : row.stellarSecret
                                    ? 'Stellar Secret Seed (S…)'
                                    : row.chainModel === 'stellar'
                                      ? 'Stellar Secret Seed (Server Encrypted)'
                                      : 'Raw 256-bit Secret Key (Hex)',
                                value: row.wifCompressed || row.stellarSecret || row.secretHex || '',
                                secondaryLabel:
                                  row.wifCompressed || row.stellarSecret || row.hasSecret
                                    ? 'Raw 32-Byte Hex'
                                    : undefined,
                                secondaryValue: row.secretHex,
                                walletId: row.walletId,
                                address: row.publicAddress,
                                path: row.path,
                              })
                            }
                            className="inline-flex items-center gap-1 rounded border border-amber-400/25 bg-amber-400/10 px-2 py-1 text-[11px] text-amber-200 hover:bg-amber-400/20 whitespace-nowrap"
                          >
                            <KeyRound className="size-3" />
                            {row.wifCompressed ? 'Export WIF' : 'View Private Key'}
                          </button>
                        ) : null}
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
