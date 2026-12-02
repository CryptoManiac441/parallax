export interface HeldAssetItem {
  code: string;
  asset?: string;
  issuer?: string | null;
  balance: string;
  priceUsd?: number | null;
  valueUsd?: number | null;
  authorized?: boolean;
}

const STABLE_USD_CODES = new Set(['USDC', 'USDT', 'PYUSD', 'USD', 'YUSDC', 'USDS', 'DAI', 'BUSD']);

const SYMBOL_ALIASES: Record<string, string> = {
  XLM: 'XLM',
  YXLM: 'XLM',
  BTC: 'BTC',
  BTCLN: 'BTC',
  WBTC: 'BTC',
  CBBTC: 'BTC',
  ETH: 'ETH',
  WETH: 'ETH',
  XRP: 'XRP',
  SOL: 'SOL',
  POL: 'POL',
  MATIC: 'POL',
  BNB: 'BNB',
  AVAX: 'AVAX',
  ADA: 'ADA',
  DOT: 'DOT',
  KSM: 'KSM',
  ALGO: 'ALGO',
  APT: 'APT',
  SUI: 'SUI',
  NEAR: 'NEAR',
  HBAR: 'HBAR',
  EGLD: 'EGLD',
  XTZ: 'XTZ',
  TRX: 'TRX',
  LTC: 'LTC',
  DOGE: 'DOGE',
  ATOM: 'ATOM',
  OSMO: 'OSMO',
  TIA: 'TIA',
  SEI: 'SEI',
  INJ: 'INJ',
  EURC: 'EURC',
  USDC: 'USDC',
  USDT: 'USDT',
  PYUSD: 'PYUSD',
};

export function resolveSpotPriceUsd(code: string, prices: Record<string, number>): number | null {
  const upper = (code || '').trim().toUpperCase();
  if (!upper) return null;
  if (typeof prices[upper] === 'number' && Number.isFinite(prices[upper])) {
    return prices[upper];
  }
  const alias = SYMBOL_ALIASES[upper];
  if (alias && typeof prices[alias] === 'number' && Number.isFinite(prices[alias])) {
    return prices[alias];
  }
  if (STABLE_USD_CODES.has(upper)) {
    return 1;
  }
  return null;
}

export function computeHoldingUsd(balanceStr: string, code: string, prices: Record<string, number>): {
  numericBalance: number;
  priceUsd: number | null;
  valueUsd: number | null;
} {
  const numericBalance = Number(balanceStr || 0);
  const priceUsd = resolveSpotPriceUsd(code, prices);
  if (!Number.isFinite(numericBalance) || priceUsd === null) {
    return { numericBalance: Number.isFinite(numericBalance) ? numericBalance : 0, priceUsd, valueUsd: null };
  }
  return {
    numericBalance,
    priceUsd,
    valueUsd: Number((numericBalance * priceUsd).toFixed(2)),
  };
}

export function formatAssetAmount(balanceStr: string, maxDecimals = 7): string {
  const num = Number(balanceStr || 0);
  if (!Number.isFinite(num)) return String(balanceStr || '0');
  if (num === 0) return '0';
  if (Math.abs(num) >= 1000) {
    return num.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }
  if (Math.abs(num) >= 1) {
    return num.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 4 });
  }
  return num.toFixed(maxDecimals).replace(/\.?0+$/, '');
}

export function formatUsdValue(valueUsd: number | null | undefined): string {
  if (valueUsd === null || valueUsd === undefined || !Number.isFinite(valueUsd)) {
    return '—';
  }
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(valueUsd);
}

export function enrichHeldAssets(
  rawHoldings: { code: string; asset?: string; issuer?: string | null; balance: string; authorized?: boolean }[],
  prices: Record<string, number>,
): {
  assetsHeld: HeldAssetItem[];
  nonZeroAssets: HeldAssetItem[];
  totalUsd: number | null;
} {
  const assetsHeld: HeldAssetItem[] = rawHoldings.map((h) => {
    const { priceUsd, valueUsd } = computeHoldingUsd(h.balance, h.code, prices);
    return {
      code: h.code,
      asset: h.asset || h.code,
      issuer: h.issuer ?? null,
      balance: h.balance,
      priceUsd,
      valueUsd,
      authorized: h.authorized,
    };
  });

  const sorted = [...assetsHeld].sort((a, b) => {
    const valDiff = (b.valueUsd ?? -1) - (a.valueUsd ?? -1);
    if (valDiff !== 0) return valDiff;
    return Number(b.balance || 0) - Number(a.balance || 0);
  });

  const nonZeroAssets = sorted.filter((a) => Number(a.balance || 0) > 0);
  const pricedAssets = sorted.filter((a) => a.valueUsd !== null && Number.isFinite(a.valueUsd));
  const totalUsd =
    pricedAssets.length > 0
      ? Number(pricedAssets.reduce((sum, a) => sum + (a.valueUsd || 0), 0).toFixed(2))
      : sorted.length === 0
        ? 0
        : null;

  return { assetsHeld: sorted, nonZeroAssets, totalUsd };
}
