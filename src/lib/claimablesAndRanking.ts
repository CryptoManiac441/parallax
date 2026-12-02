import { resolveSpotPriceUsd } from './masterTable';
import {
  evaluateAuthority,
  type StellarClaimableBalance,
  type StellarPortfolio,
} from './workflowEngine';

export interface AssetClaimableCapability {
  code: string;
  issuer: string | null;
  balance: string;
  limit: string;
  authorized: boolean;
  role: 'issuer' | 'holder';
  canCreateClaimable: boolean;
  reserveRequiredXlm: number;
  blockedReason: string | null;
}

export interface ClaimableCreationAssessment {
  address: string;
  exists: boolean;
  xlmBalance: number;
  subentryCount: number;
  sponsoring: number;
  sponsored: number;
  minimumReserveXlm: number;
  freeXlmHeadroom: number;
  maxNewClaimantsSupported: number;
  signerWeight: number;
  medThreshold: number;
  highThreshold: number;
  hasMediumAuthority: boolean;
  hasHighAuthority: boolean;
  isAssetIssuer: boolean;
  perAssetCapabilities: AssetClaimableCapability[];
}

export interface BatchWalletClaimablesItem {
  address: string;
  exists: boolean;
  portfolio?: StellarPortfolio;
  claimables: StellarClaimableBalance[];
  error?: string;
}

export interface RankedSmartAction {
  id: string;
  walletAddress: string;
  walletName: string;
  actionType:
    | 'claim-balance'
    | 'create-claimable'
    | 'dex-swap'
    | 'direct-payment'
    | 'issuer-governance'
    | 'account-merge';
  title: string;
  assetCode: string;
  assetIssuer: string | null;
  amount: string;
  estimatedUsd: number | null;
  role: 'issuer' | 'signer' | 'holder';
  permitted: boolean;
  authoritySummary: string;
  reason: string;
  claimableId?: string;
}

const MAX_STELLAR_LIMIT = '922337203685.4775807';

export function assessClaimableCreationCapability(
  portfolio: StellarPortfolio | null,
): ClaimableCreationAssessment {
  const address = portfolio?.address || '';
  const exists = Boolean(portfolio?.exists);
  const holdings = portfolio?.holdings || [];
  const issuedAssets = portfolio?.issuedAssets || [];
  const auth = evaluateAuthority(portfolio, address);

  const subentryCount = Number(portfolio?.subentryCount ?? Math.max(0, holdings.filter((h) => h.issuer).length));
  const sponsoring = Number(portfolio?.sponsoring ?? 0);
  const sponsored = Number(portfolio?.sponsored ?? 0);
  const minimumReserveXlm = Number(((2 + subentryCount + sponsoring - sponsored) * 0.5).toFixed(4));

  const xlmHolding = holdings.find((h) => h.code === 'XLM' && !h.issuer);
  const xlmBalance = Number(xlmHolding?.balance || 0);
  const freeXlmHeadroom = Number(Math.max(0, xlmBalance - minimumReserveXlm).toFixed(4));
  const maxNewClaimantsSupported = Math.floor(freeXlmHeadroom / 0.5);

  const perAssetCapabilities: AssetClaimableCapability[] = holdings.map((h) => {
    const isNative = h.code === 'XLM' && !h.issuer;
    const isIssuer =
      Boolean(h.issuer && h.issuer === address) ||
      issuedAssets.some((i) => i.code === h.code && (i.issuer === h.issuer || !i.issuer));
    const authorized = isNative ? true : h.authorized !== false;
    const numBal = Number(h.balance || 0);
    const availableBalance = isNative ? Math.max(0, numBal - minimumReserveXlm - 0.5) : numBal;

    let blockedReason: string | null = null;
    if (!exists) {
      blockedReason = 'Account is unfunded on Stellar mainnet.';
    } else if (!auth.canMedium) {
      blockedReason = `Signer weight (${auth.weight}) is below medium threshold (${auth.thresholds.medium}).`;
    } else if (!authorized) {
      blockedReason = 'Trustline authorization is disabled or frozen by the issuer.';
    } else if (freeXlmHeadroom < 0.5) {
      blockedReason = `Insufficient free XLM reserve (${freeXlmHeadroom.toFixed(2)} XLM free; need 0.50 XLM per claimant).`;
    } else if (availableBalance <= 0) {
      blockedReason = `No spendable ${h.code} balance above reserve requirements.`;
    }

    return {
      code: h.code,
      issuer: h.issuer || null,
      balance: h.balance,
      limit: isNative ? 'Native (no trustline limit)' : h.limit || MAX_STELLAR_LIMIT,
      authorized,
      role: isIssuer ? 'issuer' : 'holder',
      canCreateClaimable: blockedReason === null,
      reserveRequiredXlm: 0.5,
      blockedReason,
    };
  });

  // Also include assets where this wallet is the direct issuer even if not listed in holdings
  for (const iss of issuedAssets) {
    const issuerAddr = iss.issuer || address;
    const alreadyPresent = perAssetCapabilities.some(
      (c) => c.code === iss.code && c.issuer === issuerAddr,
    );
    if (!alreadyPresent) {
      let blockedReason: string | null = null;
      if (!exists) blockedReason = 'Issuer account not funded on Stellar mainnet.';
      else if (!auth.canMedium) blockedReason = `Signer weight (${auth.weight}) < medium threshold (${auth.thresholds.medium}).`;
      else if (freeXlmHeadroom < 0.5) blockedReason = `Need 0.50 XLM free reserve (only ${freeXlmHeadroom.toFixed(2)} XLM free).`;

      perAssetCapabilities.push({
        code: iss.code,
        issuer: issuerAddr,
        balance: iss.amount || '0',
        limit: 'Issuer Supply Authority',
        authorized: true,
        role: 'issuer',
        canCreateClaimable: blockedReason === null,
        reserveRequiredXlm: 0.5,
        blockedReason,
      });
    }
  }

  return {
    address,
    exists,
    xlmBalance,
    subentryCount,
    sponsoring,
    sponsored,
    minimumReserveXlm,
    freeXlmHeadroom,
    maxNewClaimantsSupported,
    signerWeight: auth.weight,
    medThreshold: auth.thresholds.medium,
    highThreshold: auth.thresholds.high,
    hasMediumAuthority: auth.canMedium,
    hasHighAuthority: auth.canHigh,
    isAssetIssuer: issuedAssets.length > 0,
    perAssetCapabilities,
  };
}

export function parseClaimableAssetParts(assetStr: string): { code: string; issuer: string | null } {
  if (!assetStr || assetStr === 'native' || assetStr === 'XLM') {
    return { code: 'XLM', issuer: null };
  }
  const [code, issuer] = assetStr.split(':');
  return { code: code || 'ASSET', issuer: issuer || null };
}

export function rankSmartActions(
  accounts: { name: string; portfolio: StellarPortfolio }[],
  prices: Record<string, number>,
): {
  highestAssetSummary: {
    walletAddress: string;
    walletName: string;
    code: string;
    balance: string;
    estimatedUsd: number | null;
  } | null;
  actions: RankedSmartAction[];
} {
  const actions: RankedSmartAction[] = [];
  let highestAssetSummary: {
    walletAddress: string;
    walletName: string;
    code: string;
    balance: string;
    estimatedUsd: number | null;
  } | null = null;

  for (const { name, portfolio } of accounts) {
    if (!portfolio?.exists || !portfolio.address) continue;
    const addr = portfolio.address;
    const auth = evaluateAuthority(portfolio, addr);
    const cap = assessClaimableCreationCapability(portfolio);

    // 1. Track highest USD asset held
    for (const h of portfolio.holdings || []) {
      const num = Number(h.balance || 0);
      if (num <= 0) continue;
      const unitUsd = resolveSpotPriceUsd(h.code, prices);
      const usd = h.valueUsd ?? (unitUsd !== null ? Number((num * unitUsd).toFixed(2)) : null);
      if (
        !highestAssetSummary ||
        (usd ?? -1) > (highestAssetSummary.estimatedUsd ?? -1)
      ) {
        highestAssetSummary = {
          walletAddress: addr,
          walletName: name,
          code: h.code,
          balance: h.balance,
          estimatedUsd: usd,
        };
      }

      // Rank instant DEX swap / direct payment on top funded holdings
      if (h.code !== 'XLM' && h.authorized !== false) {
        actions.push({
          id: `swap-${addr}-${h.code}-${h.issuer || 'native'}`,
          walletAddress: addr,
          walletName: name,
          actionType: 'dex-swap',
          title: `Swap or Transfer ${h.balance} ${h.code}`,
          assetCode: h.code,
          assetIssuer: h.issuer || null,
          amount: h.balance,
          estimatedUsd: usd,
          role: cap.isAssetIssuer ? 'issuer' : 'signer',
          permitted: auth.canMedium,
          authoritySummary: `Weight ${auth.weight} / Med ${auth.thresholds.medium}`,
          reason: auth.canMedium
            ? 'Authorized holding with active medium-threshold signing weight.'
            : `Blocked: key weight ${auth.weight} below medium threshold ${auth.thresholds.medium}.`,
        });
      }
    }

    // 2. Incoming Claimable Balances (claimable right now vs predicate-locked)
    for (const cb of portfolio.claimables || []) {
      const { code, issuer } = parseClaimableAssetParts(cb.asset);
      const unitUsd = resolveSpotPriceUsd(code, prices);
      const num = Number(cb.amount || 0);
      const usd = cb.valueUsd ?? (unitUsd !== null ? Number((num * unitUsd).toFixed(2)) : null);
      const predicateReady = cb.claimableNow !== false;
      const canSignLow = auth.weight >= auth.thresholds.low;

      actions.push({
        id: `claim-${addr}-${cb.id}`,
        walletAddress: addr,
        walletName: name,
        actionType: 'claim-balance',
        title: `Claim ${cb.amount} ${code}`,
        assetCode: code,
        assetIssuer: issuer,
        amount: cb.amount,
        estimatedUsd: usd,
        role: 'signer',
        permitted: predicateReady && canSignLow,
        authoritySummary: `Weight ${auth.weight} / Low ${auth.thresholds.low}`,
        reason: !predicateReady
          ? 'Time/predicate window not yet satisfied for this claimant.'
          : !canSignLow
            ? `Signer weight ${auth.weight} below low threshold ${auth.thresholds.low}.`
            : 'Claimable immediately via claimClaimableBalance.',
        claimableId: cb.id,
      });
    }

    // 3. Create Claimable Balance capability for top spendable holding
    const bestCreatable = cap.perAssetCapabilities
      .filter((c) => c.canCreateClaimable)
      .sort((a, b) => {
        const usdA = (Number(a.balance || 0) * (resolveSpotPriceUsd(a.code, prices) ?? 0));
        const usdB = (Number(b.balance || 0) * (resolveSpotPriceUsd(b.code, prices) ?? 0));
        return usdB - usdA;
      })[0];

    if (bestCreatable) {
      const unitUsd = resolveSpotPriceUsd(bestCreatable.code, prices);
      const usd = unitUsd !== null ? Number((Number(bestCreatable.balance || 0) * unitUsd).toFixed(2)) : null;
      actions.push({
        id: `create-cb-${addr}-${bestCreatable.code}`,
        walletAddress: addr,
        walletName: name,
        actionType: 'create-claimable',
        title: `Create Claimable Lock (${bestCreatable.code})`,
        assetCode: bestCreatable.code,
        assetIssuer: bestCreatable.issuer,
        amount: bestCreatable.balance,
        estimatedUsd: usd,
        role: bestCreatable.role,
        permitted: true,
        authoritySummary: `${cap.freeXlmHeadroom.toFixed(2)} XLM free reserve (max ${cap.maxNewClaimantsSupported} claimant entries)`,
        reason: `Authorized ${bestCreatable.role} with ${cap.freeXlmHeadroom.toFixed(2)} XLM reserve headroom.`,
      });
    }

    // 4. Issuer Authority SetOptions / TOML governance
    if (portfolio.issuedAssets.length > 0) {
      const topIssued = portfolio.issuedAssets[0];
      actions.push({
        id: `issuer-${addr}-${topIssued.code}`,
        walletAddress: addr,
        walletName: name,
        actionType: 'issuer-governance',
        title: `Issuer Authority (${topIssued.code} · ${topIssued.holders} holders)`,
        assetCode: topIssued.code,
        assetIssuer: topIssued.issuer || addr,
        amount: topIssued.amount,
        estimatedUsd: null,
        role: 'issuer',
        permitted: auth.canHigh,
        authoritySummary: `Weight ${auth.weight} / High ${auth.thresholds.high}`,
        reason: auth.canHigh
          ? 'High-threshold issuer signer authority active (home_domain / flags / clawback / signer weights).'
          : `Requires high threshold (${auth.thresholds.high}); current key carries ${auth.weight}.`,
      });
    }

    // 5. Account Merge sweep if clean subentries & funded XLM
    if (cap.xlmBalance > 1 && cap.subentryCount === 0 && auth.canHigh) {
      const unitUsd = resolveSpotPriceUsd('XLM', prices);
      const usd = unitUsd !== null ? Number((cap.xlmBalance * unitUsd).toFixed(2)) : null;
      actions.push({
        id: `merge-${addr}`,
        walletAddress: addr,
        walletName: name,
        actionType: 'account-merge',
        title: `Sweep ${cap.xlmBalance} XLM via Account Merge`,
        assetCode: 'XLM',
        assetIssuer: null,
        amount: String(cap.xlmBalance),
        estimatedUsd: usd,
        role: 'signer',
        permitted: true,
        authoritySummary: `Weight ${auth.weight} / High ${auth.thresholds.high}`,
        reason: 'Zero trustlines/subentries — full native XLM reserve can be merged cleanly.',
      });
    }
  }

  actions.sort((a, b) => {
    if (a.permitted !== b.permitted) return a.permitted ? -1 : 1;
    const usdDiff = (b.estimatedUsd ?? -1) - (a.estimatedUsd ?? -1);
    if (usdDiff !== 0) return usdDiff;
    const priority = {
      'claim-balance': 5,
      'dex-swap': 4,
      'create-claimable': 3,
      'issuer-governance': 2,
      'account-merge': 1,
      'direct-payment': 1,
    };
    return (priority[b.actionType] || 0) - (priority[a.actionType] || 0);
  });

  return { highestAssetSummary, actions };
}
