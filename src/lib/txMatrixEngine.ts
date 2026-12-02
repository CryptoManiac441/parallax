import { resolveSpotPriceUsd } from './masterTable';
import {
  assessClaimableCreationCapability,
  parseClaimableAssetParts,
} from './claimablesAndRanking';
import type { WalletFileRecord } from './atlasEngine';
import type { StellarPortfolio } from './workflowEngine';
import { deduplicateWallets, getPrimaryWalletAddress } from './walletPolicy';

export type MatrixChainFamily = 'stellar' | 'solana' | 'evm' | 'bitcoin' | 'cosmos' | 'xrpl';

export type MatrixSubcategory =
  | 'asset-issuer'
  | 'signer-ally'
  | 'claim-claimable'
  | 'create-claimable'
  | 'swap-transfer';

export type MatrixOpKind =
  | 'claimClaimableBalance'
  | 'createClaimableBalance'
  | 'payment'
  | 'pathPaymentStrictSend'
  | 'manageSellOffer'
  | 'changeTrust'
  | 'setOptions'
  | 'accountMerge';

export interface MatrixSignerRef {
  walletId: string;
  walletName: string;
  address: string;
  weight: number;
  hasSecret: boolean;
}

export interface MatrixAllyAccountProfile {
  address: string;
  walletIds: string[];
  walletNames: string[];
  isLoadedDirectly: boolean;
  discoveredViaSigner: boolean;
  subcategory: 'asset-issuer' | 'signer-only' | 'multi-sig-ally' | 'holder';
  exists: boolean;
  homeDomain: string | null;
  sequence: string;
  subentryCount: number;
  freeReserveXlm: number;
  maxNewClaimantsSupported: number;
  thresholds: {
    low: number;
    medium: number;
    high: number;
    masterWeight: number;
  };
  /** Loaded keys inside Parallax that carry signing weight on this account */
  authorizedLoadedSigners: MatrixSignerRef[];
  /** External on-chain signers not present in loaded wallets */
  externalSigners: { key: string; weight: number }[];
  combinedLoadedWeight: number;
  canMeetLow: boolean;
  canMeetMedium: boolean;
  canMeetHigh: boolean;
  issuedAssets: { code: string; issuer: string; holders: number; amount: string }[];
  holdings: {
    code: string;
    issuer: string | null;
    balance: string;
    limit: string | null;
    authorized: boolean;
    estimatedUsd: number | null;
  }[];
  claimables: {
    id: string;
    code: string;
    issuer: string | null;
    amount: string;
    estimatedUsd: number | null;
    claimableNow: boolean;
  }[];
  totalUsd: number;
}

export interface SignerToTargetAuthority {
  signerWalletId: string;
  signerWalletName: string;
  signerAddress: string;
  signerHasSecret: boolean;
  targetAddress: string;
  targetName: string;
  targetIsLoaded: boolean;
  targetSubcategory: 'asset-issuer' | 'signer-only' | 'multi-sig-ally' | 'holder';
  weightOnTarget: number;
  lowThreshold: number;
  medThreshold: number;
  highThreshold: number;
  canSignLowAlone: boolean;
  canSignMediumAlone: boolean;
  canSignHighAlone: boolean;
  coSignersLoaded: MatrixSignerRef[];
  issuedAssetsControlled: string[];
  movableAssets: {
    code: string;
    issuer: string | null;
    balance: string;
    estimatedUsd: number | null;
    role: 'issuer' | 'holder';
  }[];
  claimablesControllable: number;
  canCreateClaimableOnTarget: boolean;
  freeReserveXlm: number;
}

export interface PreArrangedTransactionOption {
  id: string;
  chainFamily?: MatrixChainFamily;
  networkId?: string;
  chainBadge?: string;
  subcategory: MatrixSubcategory;
  opKind: MatrixOpKind;
  title: string;
  subtitle: string;
  /** Source Stellar G... or multi-chain account whose sequence/balances/authority govern the transaction */
  sourceAddress: string;
  sourceName: string;
  sourceRoleLabel: string;
  /** Loaded signer wallet(s) whose Ed25519 or secp256k1 signature(s) authorize this transaction */
  signers: MatrixSignerRef[];
  signingMode: 'single-loaded-signer' | 'multi-loaded-cosigners' | 'needs-external-cosigner';
  weightCovered: number;
  thresholdRequired: number;
  thresholdTier: 'low' | 'medium' | 'high';
  executableNow: boolean;
  blockerReason: string | null;
  assetCode: string;
  assetIssuer: string | null;
  availableBalance: string;
  trustlineLimit: string;
  defaultAmount: string;
  defaultDestination: string;
  estimatedUsd: number | null;
  claimableId?: string;
  /** Compatible ally destinations already holding an authorized trustline (or active matching-chain wallet) */
  suggestedAllyDestinations: {
    address: string;
    label: string;
    reason: string;
    hasAuthorizedTrustline: boolean;
  }[];
  priorityScore: number;
}

export interface MultiChainWalletProfile {
  walletId: string;
  walletName: string;
  curve: string;
  primaryAddress: string;
  chainFamily: MatrixChainFamily;
  chainLabel: string;
  addresses: Record<string, string>;
  exists: boolean;
  status: string;
  balances: { code: string; balance: string; networkId: string; estimatedUsd: number | null }[];
  totalUsd: number;
  hasSecret: boolean;
  hdPath?: string;
}

export interface TransactionMatrixSnapshot {
  generatedAt: string;
  loadedWalletCount: number;
  rawWalletRecordCount?: number;
  loadedStellarCount: number;
  allyAccounts: MatrixAllyAccountProfile[];
  issuerAccounts: MatrixAllyAccountProfile[];
  signerAuthorities: SignerToTargetAuthority[];
  multiChainWallets: MultiChainWalletProfile[];
  options: PreArrangedTransactionOption[];
  counts: {
    all: number;
    executableNow: number;
    assetIssuer: number;
    signerAlly: number;
    claimClaimable: number;
    createClaimable: number;
    swapTransfer: number;
  };
}

export interface BuildMatrixAccountInput {
  address: string;
  portfolio: StellarPortfolio;
  discoveredViaSigner?: boolean;
}

export function buildTransactionMatrix({
  wallets,
  accounts,
  prices,
  multiChainWallets = [],
}: {
  wallets: WalletFileRecord[];
  accounts: BuildMatrixAccountInput[];
  prices: Record<string, number>;
  multiChainWallets?: MultiChainWalletProfile[];
}): TransactionMatrixSnapshot {
  const uniqueWallets = deduplicateWallets(wallets);
  // Index every loaded Stellar wallet by address
  const walletsByAddress = new Map<string, WalletFileRecord[]>();
  const loadedStellarWallets: { wallet: WalletFileRecord; address: string }[] = [];

  for (const w of uniqueWallets) {
    const addr = w.addresses?.stellar;
    if (!addr || !/^G[A-Z2-7]{55}$/.test(addr)) continue;
    const arr = walletsByAddress.get(addr) || [];
    arr.push(w);
    walletsByAddress.set(addr, arr);
    loadedStellarWallets.push({ wallet: w, address: addr });
  }

  // Deduplicate live accounts by address
  const accountByAddress = new Map<string, BuildMatrixAccountInput>();
  for (const item of accounts) {
    if (!item?.address || !item.portfolio) continue;
    const existing = accountByAddress.get(item.address);
    if (!existing) {
      accountByAddress.set(item.address, item);
    } else if (existing.discoveredViaSigner && !item.discoveredViaSigner) {
      accountByAddress.set(item.address, item);
    }
  }

  // First pass: map all accounts -> AllyAccountProfile
  const allyAccounts: MatrixAllyAccountProfile[] = [];
  const allyByAddress = new Map<string, MatrixAllyAccountProfile>();

  for (const [address, entry] of accountByAddress.entries()) {
    const pf = entry.portfolio;
    const matchedWallets = walletsByAddress.get(address) || [];
    const isLoadedDirectly = matchedWallets.length > 0;
    const walletIds = matchedWallets.map((w) => w.id);
    const walletNames = matchedWallets.map((w) => w.name);

    const low = Number(pf.thresholds?.low_threshold ?? 0);
    const medium = Number(pf.thresholds?.med_threshold ?? 0);
    const high = Number(pf.thresholds?.high_threshold ?? 0);
    const masterSigner = (pf.signers || []).find((s) => s.key === address);
    const masterWeight = Number(pf.thresholds?.master_weight ?? masterSigner?.weight ?? 0);

    const authorizedLoadedSigners: MatrixSignerRef[] = [];
    const externalSigners: { key: string; weight: number }[] = [];

    // Include signers listed on Horizon account (weight > 0)
    for (const s of pf.signers || []) {
      const weight = Number(s.weight || 0);
      if (weight <= 0) continue;
      const matchingLoaded = walletsByAddress.get(s.key) || [];
      if (matchingLoaded.length > 0) {
        // Prefer the secret-backed wallet record first
        const sorted = [...matchingLoaded].sort(
          (a, b) => Number(Boolean(b.hasSecret || b.secret)) - Number(Boolean(a.hasSecret || a.secret)),
        );
        const chosen = sorted[0];
        authorizedLoadedSigners.push({
          walletId: chosen.id,
          walletName: chosen.name,
          address: s.key,
          weight,
          hasSecret: Boolean(chosen.hasSecret || chosen.secret),
        });
      } else {
        externalSigners.push({ key: s.key, weight });
      }
    }

    // If account doesn't exist on-chain yet, keep self-reference if loaded
    if (!pf.exists && isLoadedDirectly && authorizedLoadedSigners.length === 0) {
      const primary = matchedWallets[0];
      authorizedLoadedSigners.push({
        walletId: primary.id,
        walletName: primary.name,
        address,
        weight: 0,
        hasSecret: Boolean(primary.hasSecret || primary.secret),
      });
    }

    const combinedLoadedWeight = authorizedLoadedSigners.reduce((sum, s) => sum + s.weight, 0);
    const assessment = assessClaimableCreationCapability(pf);

    let totalUsd = 0;
    const holdings = (pf.holdings || []).map((h) => {
      const unit = resolveSpotPriceUsd(h.code, prices);
      const usd = h.valueUsd ?? (unit !== null ? Number((Number(h.balance || 0) * unit).toFixed(2)) : null);
      if (usd !== null && Number.isFinite(usd)) totalUsd += usd;
      return {
        code: h.code,
        issuer: h.issuer || null,
        balance: h.balance,
        limit: h.limit || null,
        authorized: h.authorized !== false,
        estimatedUsd: usd,
      };
    });

    const claimables = (pf.claimables || []).map((cb) => {
      const parts = parseClaimableAssetParts(cb.asset);
      const unit = resolveSpotPriceUsd(parts.code, prices);
      const usd = cb.valueUsd ?? (unit !== null ? Number((Number(cb.amount || 0) * unit).toFixed(2)) : null);
      return {
        id: cb.id,
        code: parts.code,
        issuer: parts.issuer,
        amount: cb.amount,
        estimatedUsd: usd,
        claimableNow: cb.claimableNow !== false,
      };
    });

    const issuedAssets = pf.issuedAssets || [];
    const hasIssuedMeta = matchedWallets.some((w) => w.role === 'issuer' || Boolean(w.assetCode));
    const hasExternalCoSigners = authorizedLoadedSigners.some((s) => s.address !== address);

    const subcategory: MatrixAllyAccountProfile['subcategory'] =
      issuedAssets.length > 0 || hasIssuedMeta
        ? 'asset-issuer'
        : hasExternalCoSigners || (masterWeight === 0 && authorizedLoadedSigners.length > 0)
          ? 'multi-sig-ally'
          : matchedWallets.some((w) => w.role === 'signer') && !pf.exists
            ? 'signer-only'
            : 'holder';

    const profile: MatrixAllyAccountProfile = {
      address,
      walletIds,
      walletNames: walletNames.length ? walletNames : [pf.homeDomain || `${address.slice(0, 6)}…${address.slice(-4)}`],
      isLoadedDirectly,
      discoveredViaSigner: Boolean(entry.discoveredViaSigner),
      subcategory,
      exists: Boolean(pf.exists),
      homeDomain: pf.homeDomain || null,
      sequence: pf.sequence || '0',
      subentryCount: assessment.subentryCount,
      freeReserveXlm: assessment.freeXlmHeadroom,
      maxNewClaimantsSupported: assessment.maxNewClaimantsSupported,
      thresholds: { low, medium, high, masterWeight },
      authorizedLoadedSigners,
      externalSigners,
      combinedLoadedWeight,
      canMeetLow: pf.exists && combinedLoadedWeight >= low,
      canMeetMedium: pf.exists && combinedLoadedWeight >= medium,
      canMeetHigh: pf.exists && combinedLoadedWeight >= high,
      issuedAssets,
      holdings,
      claimables,
      totalUsd: Number(totalUsd.toFixed(2)),
    };

    allyAccounts.push(profile);
    allyByAddress.set(address, profile);
  }

  // Sort allyAccounts: issuers & highest USD first
  allyAccounts.sort((a, b) => {
    const issuedDiff = b.issuedAssets.length - a.issuedAssets.length;
    if (issuedDiff !== 0) return issuedDiff;
    const claimDiff = b.claimables.length - a.claimables.length;
    if (claimDiff !== 0) return claimDiff;
    return b.totalUsd - a.totalUsd;
  });

  const issuerAccounts = allyAccounts.filter((a) => a.subcategory === 'asset-issuer' || a.issuedAssets.length > 0);

  // Helper: pick minimal subset of loaded signers that satisfies `needed` weight
  const selectSignersForThreshold = (
    profile: MatrixAllyAccountProfile,
    needed: number,
  ): {
    signers: MatrixSignerRef[];
    signingMode: PreArrangedTransactionOption['signingMode'];
    weightCovered: number;
    executableNow: boolean;
    blockerReason: string | null;
  } => {
    const secretSigners = profile.authorizedLoadedSigners
      .filter((s) => s.hasSecret && s.weight > 0)
      .sort((a, b) => {
        // Prefer dedicated signer/ally key or exact weight >= needed
        const aEnough = a.weight >= needed ? 1 : 0;
        const bEnough = b.weight >= needed ? 1 : 0;
        if (aEnough !== bEnough) return bEnough - aEnough;
        return b.weight - a.weight;
      });

    if (secretSigners.length === 0) {
      return {
        signers: profile.authorizedLoadedSigners,
        signingMode: 'needs-external-cosigner',
        weightCovered: 0,
        executableNow: false,
        blockerReason: 'No loaded secret key carries signing weight on this account.',
      };
    }

    if (secretSigners[0].weight >= needed) {
      return {
        signers: [secretSigners[0]],
        signingMode: 'single-loaded-signer',
        weightCovered: secretSigners[0].weight,
        executableNow: profile.exists,
        blockerReason: profile.exists ? null : 'Source account is unfunded on Stellar mainnet.',
      };
    }

    const picked: MatrixSignerRef[] = [];
    let acc = 0;
    for (const s of secretSigners) {
      picked.push(s);
      acc += s.weight;
      if (acc >= needed) break;
    }

    if (acc >= needed) {
      return {
        signers: picked,
        signingMode: 'multi-loaded-cosigners',
        weightCovered: acc,
        executableNow: profile.exists,
        blockerReason: profile.exists ? null : 'Source account is unfunded on Stellar mainnet.',
      };
    }

    return {
      signers: picked,
      signingMode: 'needs-external-cosigner',
      weightCovered: acc,
      executableNow: false,
      blockerReason: `Loaded co-signers supply weight ${acc}, below required threshold ${needed}.`,
    };
  };

  // Second pass: build SignerToTargetAuthority mappings for EVERY loaded Stellar wallet
  const signerAuthorities: SignerToTargetAuthority[] = [];
  const seenSignerTarget = new Set<string>();

  for (const { wallet, address: signerAddr } of loadedStellarWallets) {
    for (const target of allyAccounts) {
      if (!target.exists) continue;
      const signerMatch = target.authorizedLoadedSigners.find((s) => s.address === signerAddr);
      if (!signerMatch || signerMatch.weight <= 0) continue;

      const pairKey = `${wallet.id}:${target.address}`;
      if (seenSignerTarget.has(pairKey)) continue;
      seenSignerTarget.add(pairKey);

      const movableAssets: SignerToTargetAuthority['movableAssets'] = target.holdings
        .filter((h) => Number(h.balance || 0) > 0 && h.authorized)
        .map((h) => ({
          code: h.code,
          issuer: h.issuer,
          balance: h.balance,
          estimatedUsd: h.estimatedUsd,
          role:
            h.issuer === target.address || target.issuedAssets.some((ia) => ia.code === h.code)
              ? 'issuer'
              : 'holder',
        }));

      for (const ia of target.issuedAssets) {
        if (!movableAssets.some((m) => m.code === ia.code && m.issuer === (ia.issuer || target.address))) {
          const unit = resolveSpotPriceUsd(ia.code, prices);
          const usd = unit !== null ? Number((Number(ia.amount || 0) * unit).toFixed(2)) : null;
          movableAssets.push({
            code: ia.code,
            issuer: ia.issuer || target.address,
            balance: ia.amount || '0',
            estimatedUsd: usd,
            role: 'issuer',
          });
        }
      }

      signerAuthorities.push({
        signerWalletId: wallet.id,
        signerWalletName: wallet.name,
        signerAddress: signerAddr,
        signerHasSecret: Boolean(wallet.hasSecret || wallet.secret),
        targetAddress: target.address,
        targetName: target.walletNames[0] || target.address,
        targetIsLoaded: target.isLoadedDirectly,
        targetSubcategory: target.subcategory,
        weightOnTarget: signerMatch.weight,
        lowThreshold: target.thresholds.low,
        medThreshold: target.thresholds.medium,
        highThreshold: target.thresholds.high,
        canSignLowAlone: signerMatch.weight >= target.thresholds.low,
        canSignMediumAlone: signerMatch.weight >= target.thresholds.medium,
        canSignHighAlone: signerMatch.weight >= target.thresholds.high,
        coSignersLoaded: target.authorizedLoadedSigners.filter((s) => s.address !== signerAddr),
        issuedAssetsControlled: target.issuedAssets.map((ia) => ia.code),
        movableAssets,
        claimablesControllable: target.claimables.filter((c) => c.claimableNow).length,
        canCreateClaimableOnTarget: target.freeReserveXlm >= 0.5 && target.combinedLoadedWeight >= target.thresholds.medium,
        freeReserveXlm: target.freeReserveXlm,
      });
    }
  }

  // Helper: find all ally destinations for a given asset (and issuer)
  const findAllyDestinations = (
    sourceAddr: string,
    code: string,
    issuer: string | null,
  ): PreArrangedTransactionOption['suggestedAllyDestinations'] => {
    const dests: PreArrangedTransactionOption['suggestedAllyDestinations'] = [];
    for (const ally of allyAccounts) {
      if (!ally.exists || ally.address === sourceAddr) continue;
      if (code === 'XLM' || !issuer) {
        dests.push({
          address: ally.address,
          label: `${ally.walletNames[0]} (${ally.address.slice(0, 6)}…${ally.address.slice(-4)})`,
          reason: 'Active Stellar ally wallet',
          hasAuthorizedTrustline: true,
        });
      } else {
        const trust = ally.holdings.find((h) => h.code === code && h.issuer === issuer);
        if (trust && trust.authorized) {
          dests.push({
            address: ally.address,
            label: `${ally.walletNames[0]} (authorized ${code} trustline · bal ${trust.balance})`,
            reason: `Holds authorized ${code} trustline`,
            hasAuthorizedTrustline: true,
          });
        } else if (ally.address === issuer) {
          dests.push({
            address: ally.address,
            label: `${ally.walletNames[0]} (Asset Issuer for ${code})`,
            reason: `Issuer account for ${code}`,
            hasAuthorizedTrustline: true,
          });
        }
      }
    }
    // Sort trustline-ready allies first
    dests.sort((a, b) => Number(b.hasAuthorizedTrustline) - Number(a.hasAuthorizedTrustline));
    return dests.slice(0, 12);
  };

  // Third pass: generate EVERY pre-arranged transaction option across all subcategories
  const options: PreArrangedTransactionOption[] = [];

  for (const acct of allyAccounts) {
    if (!acct.exists) {
      if (acct.isLoadedDirectly) {
        const selfSigner: MatrixSignerRef[] = acct.authorizedLoadedSigners.length
          ? acct.authorizedLoadedSigners
          : [
              {
                walletId: acct.walletIds[0] || acct.address,
                walletName: sourceName,
                address: acct.address,
                weight: 1,
                hasSecret: true,
              },
            ];
        const otherStellar = allyAccounts
          .filter((a) => a.address !== acct.address)
          .slice(0, 6)
          .map((a) => ({
            address: a.address,
            label: `${a.walletNames[0]} (${a.address.slice(0, 6)}…${a.address.slice(-4)})`,
            reason: a.exists ? 'Active Stellar wallet' : 'Loaded Stellar wallet',
            hasAuthorizedTrustline: a.exists,
          }));
        options.push({
          id: `stellar-activate-${acct.address}`,
          chainFamily: 'stellar',
          networkId: 'stellar',
          chainBadge: 'Stellar Public',
          subcategory: 'swap-transfer',
          opKind: 'payment',
          title: `Stellar Account Activation & Transfer (${sourceName})`,
          subtitle: `Derived Ed25519 key ready · awaiting 1 XLM base reserve on Stellar mainnet`,
          sourceAddress: acct.address,
          sourceName,
          sourceRoleLabel: 'Stellar Ed25519 Key (Unfunded)',
          signers: selfSigner,
          signingMode: 'single-loaded-signer',
          weightCovered: 1,
          thresholdRequired: 1,
          thresholdTier: 'medium',
          executableNow: false,
          blockerReason: 'Unfunded on Stellar Public Network (0 XLM — deposit >= 1 XLM to activate account before XDR signing).',
          assetCode: 'XLM',
          assetIssuer: null,
          availableBalance: '0',
          trustlineLimit: 'Native XLM',
          defaultAmount: '1',
          defaultDestination: otherStellar[0]?.address || acct.address,
          estimatedUsd: 0,
          suggestedAllyDestinations: otherStellar,
          priorityScore: 110,
        });
      }
      continue;
    }
    const sourceName = acct.walletNames[0] || acct.address;
    const isIssuerAcct = acct.issuedAssets.length > 0 || acct.subcategory === 'asset-issuer';
    const hasCrossSigner = acct.authorizedLoadedSigners.some((s) => s.address !== acct.address);
    const sourceRoleLabel = isIssuerAcct
      ? 'Asset Issuer'
      : hasCrossSigner
        ? 'Multi-Sig Ally Account'
        : 'Funded Account';

    // A. Claim Incoming Claimable Balances (Low threshold)
    const lowSig = selectSignersForThreshold(acct, acct.thresholds.low);
    for (const cb of acct.claimables) {
      const canClaim = lowSig.executableNow && cb.claimableNow;
      const blocker = !cb.claimableNow
        ? 'Predicate time/condition lock not yet open for claiming.'
        : lowSig.blockerReason;
      options.push({
        id: `claim-${acct.address}-${cb.id}`,
        subcategory: 'claim-claimable',
        opKind: 'claimClaimableBalance',
        title: `Claim ${cb.amount} ${cb.code} into ${sourceName}`,
        subtitle: `Uses claimClaimableBalance via ${lowSig.signers.map((s) => s.walletName).join(' + ') || 'loaded signer'}`,
        sourceAddress: acct.address,
        sourceName,
        sourceRoleLabel,
        signers: lowSig.signers,
        signingMode: lowSig.signingMode,
        weightCovered: lowSig.weightCovered,
        thresholdRequired: acct.thresholds.low,
        thresholdTier: 'low',
        executableNow: canClaim,
        blockerReason: blocker,
        assetCode: cb.code,
        assetIssuer: cb.issuer,
        availableBalance: cb.amount,
        trustlineLimit: 'Claimable Balance',
        defaultAmount: cb.amount,
        defaultDestination: acct.address,
        estimatedUsd: cb.estimatedUsd,
        claimableId: cb.id,
        suggestedAllyDestinations: [
          {
            address: acct.address,
            label: `${sourceName} (Claimant)`,
            reason: 'Direct claimant account',
            hasAuthorizedTrustline: true,
          },
        ],
        priorityScore: (canClaim ? 1000 : 100) + (cb.estimatedUsd ?? 0),
      });
    }

    const medSig = selectSignersForThreshold(acct, acct.thresholds.medium);
    const highSig = selectSignersForThreshold(acct, acct.thresholds.high);

    // B. Issuer-Specific Mint / Distribute & Claimable Creation Plays
    for (const ia of acct.issuedAssets) {
      const issuerAddr = ia.issuer || acct.address;
      const allyReceivers = findAllyDestinations(acct.address, ia.code, issuerAddr);
      const primaryAlly = allyReceivers[0]?.address || acct.address;
      const canCreateFromIssuer = medSig.executableNow && acct.freeReserveXlm >= 0.5;

      options.push({
        id: `issuer-dist-${acct.address}-${ia.code}`,
        subcategory: 'asset-issuer',
        opKind: 'payment',
        title: `Issue & Distribute ${ia.code} from Issuer ${sourceName}`,
        subtitle: `${ia.holders} active holders · Signer(s): ${medSig.signers.map((s) => `${s.walletName} (w:${s.weight})`).join(' + ') || 'none'}`,
        sourceAddress: acct.address,
        sourceName,
        sourceRoleLabel: 'Asset Issuer',
        signers: medSig.signers,
        signingMode: medSig.signingMode,
        weightCovered: medSig.weightCovered,
        thresholdRequired: acct.thresholds.medium,
        thresholdTier: 'medium',
        executableNow: medSig.executableNow && allyReceivers.length > 0,
        blockerReason:
          medSig.blockerReason ||
          (allyReceivers.length === 0
            ? `No loaded ally account currently holds an authorized ${ia.code} trustline — use Create Claimable Lock instead.`
            : null),
        assetCode: ia.code,
        assetIssuer: issuerAddr,
        availableBalance: ia.amount || 'Issuer Supply',
        trustlineLimit: 'Unlimited (Issuer)',
        defaultAmount: '1',
        defaultDestination: primaryAlly,
        estimatedUsd: resolveSpotPriceUsd(ia.code, prices),
        suggestedAllyDestinations: allyReceivers,
        priorityScore: (medSig.executableNow && allyReceivers.length > 0 ? 750 : 220),
      });

      options.push({
        id: `issuer-claimable-${acct.address}-${ia.code}`,
        subcategory: 'create-claimable',
        opKind: 'createClaimableBalance',
        title: `Issuer Claimable Lock: Mint ${ia.code} Claimable Balance`,
        subtitle: `Issuer ${sourceName} locks new ${ia.code} for any ally/recipient (no prior trustline required!) · ${acct.freeReserveXlm.toFixed(2)} XLM free reserve`,
        sourceAddress: acct.address,
        sourceName,
        sourceRoleLabel: 'Asset Issuer',
        signers: medSig.signers,
        signingMode: medSig.signingMode,
        weightCovered: medSig.weightCovered,
        thresholdRequired: acct.thresholds.medium,
        thresholdTier: 'medium',
        executableNow: canCreateFromIssuer,
        blockerReason:
          medSig.blockerReason ||
          (acct.freeReserveXlm < 0.5
            ? `Insufficient free XLM reserve (${acct.freeReserveXlm.toFixed(2)} XLM; need 0.50 XLM).`
            : null),
        assetCode: ia.code,
        assetIssuer: issuerAddr,
        availableBalance: ia.amount || 'Issuer Supply',
        trustlineLimit: 'Unlimited (Issuer)',
        defaultAmount: '1',
        defaultDestination: primaryAlly,
        estimatedUsd: resolveSpotPriceUsd(ia.code, prices),
        suggestedAllyDestinations: allyReceivers.length
          ? allyReceivers
          : allyAccounts
              .filter((a) => a.exists && a.address !== acct.address)
              .slice(0, 6)
              .map((a) => ({
                address: a.address,
                label: `${a.walletNames[0]} (Can claim after opening trustline)`,
                reason: 'Active Stellar ally wallet',
                hasAuthorizedTrustline: false,
              })),
        priorityScore: (canCreateFromIssuer ? 800 : 180),
      });
    }

    // C. Per-Holding Moves: Signer Ally Transfers, DEX Swaps, & Claimable Balance Creation
    for (const h of acct.holdings) {
      const balNum = Number(h.balance || 0);
      if (balNum <= 0 || !h.authorized) continue;

      const isXlm = h.code === 'XLM' && !h.issuer;
      const spendableXlm = Math.max(0, acct.freeReserveXlm - 0.1);
      const maxSendable = isXlm ? spendableXlm : balNum;
      if (maxSendable <= 0) continue;

      const allies = findAllyDestinations(acct.address, h.code, h.issuer);
      const defaultDest = allies[0]?.address || acct.address;
      const sigListLabel = medSig.signers.map((s) => `${s.walletName} (w:${s.weight})`).join(' + ');

      // C1. Signer-Controlled / Ally Direct Asset Move
      if (hasCrossSigner || isIssuerAcct || !isXlm || maxSendable > 0.5) {
        options.push({
          id: `move-${acct.address}-${h.code}-${h.issuer || 'native'}`,
          subcategory: hasCrossSigner ? 'signer-ally' : 'swap-transfer',
          opKind: 'payment',
          title: hasCrossSigner
            ? `Ally Signer Move: Transfer ${h.code} from ${sourceName}`
            : `Direct Transfer: Send ${h.code} from ${sourceName}`,
          subtitle: `Authorized Signer(s): ${sigListLabel || 'none'} · Balance ${h.balance} ${h.code}`,
          sourceAddress: acct.address,
          sourceName,
          sourceRoleLabel,
          signers: medSig.signers,
          signingMode: medSig.signingMode,
          weightCovered: medSig.weightCovered,
          thresholdRequired: acct.thresholds.medium,
          thresholdTier: 'medium',
          executableNow: medSig.executableNow && (isXlm || allies.length > 0),
          blockerReason:
            medSig.blockerReason ||
            (!isXlm && allies.length === 0
              ? `No ally wallet holds an open ${h.code} trustline — create a Claimable Balance or Swap on DEX instead.`
              : null),
          assetCode: h.code,
          assetIssuer: h.issuer,
          availableBalance: isXlm ? spendableXlm.toFixed(4) : h.balance,
          trustlineLimit: h.limit || (isXlm ? 'Native XLM' : 'Max'),
          defaultAmount: isXlm ? Math.min(1, spendableXlm).toFixed(4) : h.balance,
          defaultDestination: defaultDest,
          estimatedUsd: h.estimatedUsd,
          suggestedAllyDestinations: allies,
          priorityScore: (hasCrossSigner ? 850 : 620) + (h.estimatedUsd ?? 0),
        });
      }

      // C2. Create Claimable Balance from held asset
      const canCreateCb = medSig.executableNow && acct.freeReserveXlm >= 0.5;
      options.push({
        id: `create-cb-${acct.address}-${h.code}-${h.issuer || 'native'}`,
        subcategory: 'create-claimable',
        opKind: 'createClaimableBalance',
        title: `Create ${h.code} Claimable Balance from ${sourceName}`,
        subtitle: `Lock ${h.code} for a claimant wallet · Free reserve ${acct.freeReserveXlm.toFixed(2)} XLM (${acct.maxNewClaimantsSupported} max claimants)`,
        sourceAddress: acct.address,
        sourceName,
        sourceRoleLabel,
        signers: medSig.signers,
        signingMode: medSig.signingMode,
        weightCovered: medSig.weightCovered,
        thresholdRequired: acct.thresholds.medium,
        thresholdTier: 'medium',
        executableNow: canCreateCb,
        blockerReason:
          medSig.blockerReason ||
          (acct.freeReserveXlm < 0.5
            ? `Need 0.50 XLM free reserve (currently ${acct.freeReserveXlm.toFixed(2)} XLM free).`
            : null),
        assetCode: h.code,
        assetIssuer: h.issuer,
        availableBalance: isXlm ? Math.max(0, acct.freeReserveXlm - 0.5).toFixed(4) : h.balance,
        trustlineLimit: h.limit || (isXlm ? 'Native XLM' : 'Max'),
        defaultAmount: isXlm ? Math.min(1, Math.max(0.1, acct.freeReserveXlm - 0.5)).toFixed(4) : h.balance,
        defaultDestination: allies[0]?.address || acct.address,
        estimatedUsd: h.estimatedUsd,
        suggestedAllyDestinations: allies.length
          ? allies
          : allyAccounts
              .filter((a) => a.exists)
              .slice(0, 6)
              .map((a) => ({
                address: a.address,
                label: `${a.walletNames[0]} (${a.address.slice(0, 6)}…${a.address.slice(-4)})`,
                reason: a.address === acct.address ? 'Self-lock escrow' : 'Active ally wallet',
                hasAuthorizedTrustline: true,
              })),
        priorityScore: (canCreateCb ? 700 : 140) + (h.estimatedUsd ?? 0),
      });

      // C3. Instant DEX Swap (Credit Asset -> Native XLM)
      if (!isXlm && h.issuer) {
        options.push({
          id: `dex-swap-${acct.address}-${h.code}-${h.issuer}`,
          subcategory: 'swap-transfer',
          opKind: 'pathPaymentStrictSend',
          title: `DEX Swap: Convert ${h.balance} ${h.code} → XLM (${sourceName})`,
          subtitle: `Atomic strict-send path payment signed by ${sigListLabel || 'loaded signer'}`,
          sourceAddress: acct.address,
          sourceName,
          sourceRoleLabel,
          signers: medSig.signers,
          signingMode: medSig.signingMode,
          weightCovered: medSig.weightCovered,
          thresholdRequired: acct.thresholds.medium,
          thresholdTier: 'medium',
          executableNow: medSig.executableNow,
          blockerReason: medSig.blockerReason,
          assetCode: h.code,
          assetIssuer: h.issuer,
          availableBalance: h.balance,
          trustlineLimit: h.limit || 'Max',
          defaultAmount: h.balance,
          defaultDestination: acct.address,
          estimatedUsd: h.estimatedUsd,
          suggestedAllyDestinations: [
            {
              address: acct.address,
              label: `${sourceName} (Receive XLM)`,
              reason: 'Self DEX settlement',
              hasAuthorizedTrustline: true,
            },
          ],
          priorityScore: (medSig.executableNow ? 660 : 150) + (h.estimatedUsd ?? 0),
        });
      }
    }

    // D. Clean Account Merge sweep if 0 subentries & high threshold covered
    if (acct.subentryCount === 0 && acct.freeReserveXlm > 0.1 && highSig.executableNow) {
      const mergeDestination =
        allyAccounts.find((a) => a.exists && a.address !== acct.address)?.address || acct.address;
      const xlmBal = acct.holdings.find((h) => h.code === 'XLM' && !h.issuer)?.balance || '0';
      const xlmUsd = resolveSpotPriceUsd('XLM', prices);
      options.push({
        id: `merge-${acct.address}`,
        subcategory: hasCrossSigner ? 'signer-ally' : 'swap-transfer',
        opKind: 'accountMerge',
        title: `Sweep ${xlmBal} XLM via Account Merge (${sourceName})`,
        subtitle: `Zero trustlines/subentries — merge full native reserve into an ally wallet`,
        sourceAddress: acct.address,
        sourceName,
        sourceRoleLabel,
        signers: highSig.signers,
        signingMode: highSig.signingMode,
        weightCovered: highSig.weightCovered,
        thresholdRequired: acct.thresholds.high,
        thresholdTier: 'high',
        executableNow: mergeDestination !== acct.address,
        blockerReason:
          mergeDestination === acct.address ? 'Need a second active ally Stellar wallet as merge destination.' : null,
        assetCode: 'XLM',
        assetIssuer: null,
        availableBalance: xlmBal,
        trustlineLimit: 'Full Native Balance',
        defaultAmount: xlmBal,
        defaultDestination: mergeDestination,
        estimatedUsd: xlmUsd !== null ? Number((Number(xlmBal) * xlmUsd).toFixed(2)) : null,
        suggestedAllyDestinations: allyAccounts
          .filter((a) => a.exists && a.address !== acct.address)
          .slice(0, 6)
          .map((a) => ({
            address: a.address,
            label: `${a.walletNames[0]} (${a.address.slice(0, 6)}…${a.address.slice(-4)})`,
            reason: 'Active ally consolidation target',
            hasAuthorizedTrustline: true,
          })),
        priorityScore: 540 + (xlmUsd !== null ? Number(xlmBal) * xlmUsd : 0),
      });
    }
  }

  // Fourth pass: emit pre-arranged multi-chain options for ALL Solana, EVM/Cosmos, Bitcoin & XRPL wallets
  const effectiveMultiChain: MultiChainWalletProfile[] =
    multiChainWallets.length > 0
      ? multiChainWallets
      : uniqueWallets.map((w) => {
          const addrs = w.addresses || {};
          const primary = getPrimaryWalletAddress(addrs);
          const cf: MatrixChainFamily = addrs.stellar
            ? 'stellar'
            : addrs.solana
              ? 'solana'
              : addrs.ethereum
                ? 'evm'
                : addrs.bitcoin
                  ? 'bitcoin'
                  : addrs.xrpl
                    ? 'xrpl'
                    : 'evm';
          return {
            walletId: w.id,
            walletName: w.name,
            curve: w.curve,
            primaryAddress: primary,
            chainFamily: cf,
            chainLabel: cf.toUpperCase(),
            addresses: addrs,
            exists: false,
            status: 'Derived',
            balances: [],
            totalUsd: 0,
            hasSecret: Boolean(w.hasSecret || w.secret),
            hdPath: w.hdPath,
          };
        });

  for (const mc of effectiveMultiChain) {
    if (mc.chainFamily === 'stellar' && !mc.addresses.solana && !mc.addresses.ethereum && !mc.addresses.bitcoin) {
      continue; // Handled directly by Stellar Horizon pass above
    }

    const baseSigner: MatrixSignerRef = {
      walletId: mc.walletId,
      walletName: mc.walletName,
      address: mc.primaryAddress,
      weight: 1,
      hasSecret: mc.hasSecret,
    };

    if (mc.addresses.solana) {
      const solAddr = mc.addresses.solana;
      const solBalEntry = mc.balances.find((b) => b.code === 'SOL' || b.networkId === 'solana');
      const solBal = Number(solBalEntry?.balance || 0);
      const solPeers = effectiveMultiChain
        .filter((o) => o.addresses.solana && o.addresses.solana !== solAddr)
        .map((o) => ({
          address: o.addresses.solana,
          label: `${o.walletName} (${o.addresses.solana.slice(0, 6)}…${o.addresses.solana.slice(-4)})`,
          reason: o.exists ? 'Active Solana mainnet wallet' : 'Loaded Solana wallet',
          hasAuthorizedTrustline: true,
        }));
      const canExec = solBal > 0.00001 && mc.hasSecret;
      options.push({
        id: `solana-move-${solAddr}`,
        chainFamily: 'solana',
        networkId: 'solana',
        chainBadge: 'Solana Mainnet',
        subcategory: 'swap-transfer',
        opKind: 'payment',
        title: `Solana Mainnet Transfer (${mc.walletName})`,
        subtitle: `Ed25519 · ${mc.hdPath || "m/44'/501'/0'/0'"} · ${solBalEntry?.balance || '0'} SOL live RPC balance`,
        sourceAddress: solAddr,
        sourceName: mc.walletName,
        sourceRoleLabel: mc.exists ? 'Solana Funded Wallet' : 'Solana Mainnet Wallet',
        signers: [{ ...baseSigner, address: solAddr }],
        signingMode: 'single-loaded-signer',
        weightCovered: 1,
        thresholdRequired: 1,
        thresholdTier: 'medium',
        executableNow: canExec,
        blockerReason: canExec
          ? null
          : 'Unfunded on Solana Mainnet (0 SOL — requires >= 0.000005 SOL fee + transfer amount before broadcast).',
        assetCode: 'SOL',
        assetIssuer: null,
        availableBalance: solBalEntry?.balance || '0',
        trustlineLimit: 'Native SOL / SPL',
        defaultAmount: solBal > 0.01 ? '0.01' : solBal > 0 ? (solBal * 0.5).toFixed(6) : '0.01',
        defaultDestination: solPeers[0]?.address || solAddr,
        estimatedUsd: solBalEntry?.estimatedUsd ?? 0,
        suggestedAllyDestinations: solPeers,
        priorityScore: (canExec ? 720 : 105) + (solBalEntry?.estimatedUsd ?? 0),
      });
    }

    if (mc.addresses.ethereum) {
      const evmAddr = mc.addresses.ethereum;
      const evmBalances = mc.balances.filter((b) => Number(b.balance || 0) > 0 && b.networkId !== 'injective');
      const primaryBal = evmBalances[0] || mc.balances.find((b) => b.networkId === 'ethereum');
      const evmNum = Number(primaryBal?.balance || 0);
      const evmPeers = effectiveMultiChain
        .filter((o) => o.addresses.ethereum && o.addresses.ethereum !== evmAddr)
        .map((o) => ({
          address: o.addresses.ethereum,
          label: `${o.walletName} (${o.addresses.ethereum.slice(0, 6)}…${o.addresses.ethereum.slice(-4)})`,
          reason: o.exists ? 'Active EVM wallet' : 'Loaded EVM wallet',
          hasAuthorizedTrustline: true,
        }));
      const canExec = evmNum > 0 && mc.hasSecret;
      options.push({
        id: `evm-move-${evmAddr}`,
        chainFamily: 'evm',
        networkId: primaryBal?.networkId || 'ethereum',
        chainBadge: primaryBal?.networkId ? `EVM · ${primaryBal.networkId}` : 'Ethereum & 35+ EVM L1/L2s',
        subcategory: 'swap-transfer',
        opKind: 'payment',
        title: `EVM Multi-Chain Native / ERC-20 Move (${mc.walletName})`,
        subtitle: `secp256k1 EIP-55 (${mc.hdPath || "m/44'/60'/0'/0/0"}) · ${evmBalances.length ? evmBalances.map((b) => `${b.balance} ${b.code} (${b.networkId})`).join(', ') : '0 ETH across queried EVM L1/L2s'}`,
        sourceAddress: evmAddr,
        sourceName: mc.walletName,
        sourceRoleLabel: mc.exists ? 'EVM Funded Wallet' : 'EVM & Cosmos Wallet',
        signers: [{ ...baseSigner, address: evmAddr }],
        signingMode: 'single-loaded-signer',
        weightCovered: 1,
        thresholdRequired: 1,
        thresholdTier: 'medium',
        executableNow: canExec,
        blockerReason: canExec
          ? null
          : 'Unfunded across probed EVM mainnets (0 ETH/gas — fund gas token on target EVM chain to execute).',
        assetCode: primaryBal?.code || 'ETH',
        assetIssuer: null,
        availableBalance: primaryBal?.balance || '0',
        trustlineLimit: 'EIP-1559 Multi-Chain',
        defaultAmount: evmNum > 0.01 ? '0.01' : evmNum > 0 ? (evmNum * 0.5).toFixed(6) : '0.01',
        defaultDestination: evmPeers[0]?.address || evmAddr,
        estimatedUsd: primaryBal?.estimatedUsd ?? 0,
        suggestedAllyDestinations: evmPeers,
        priorityScore: (canExec ? 740 : 104) + (primaryBal?.estimatedUsd ?? 0),
      });

      if (mc.addresses.injective) {
        const injAddr = mc.addresses.injective;
        const injEntry = mc.balances.find((b) => b.networkId === 'injective' || b.code === 'INJ');
        const injBal = Number(injEntry?.balance || 0);
        const canInj = injBal > 0 && mc.hasSecret;
        const injPeers = effectiveMultiChain
          .filter((o) => o.addresses.injective && o.addresses.injective !== injAddr)
          .map((o) => ({
            address: o.addresses.injective,
            label: `${o.walletName} (${o.addresses.injective.slice(0, 8)}…${o.addresses.injective.slice(-4)})`,
            reason: 'Loaded Injective Cosmos wallet',
            hasAuthorizedTrustline: true,
          }));
        options.push({
          id: `cosmos-inj-${injAddr}`,
          chainFamily: 'cosmos',
          networkId: 'injective',
          chainBadge: 'Injective (Cosmos)',
          subcategory: 'swap-transfer',
          opKind: 'payment',
          title: `Injective MsgSend / Staking (${mc.walletName})`,
          subtitle: `Ethermint Coin Type 60 · ${injEntry?.balance || '0'} INJ`,
          sourceAddress: injAddr,
          sourceName: mc.walletName,
          sourceRoleLabel: 'Cosmos / Injective Wallet',
          signers: [{ ...baseSigner, address: injAddr }],
          signingMode: 'single-loaded-signer',
          weightCovered: 1,
          thresholdRequired: 1,
          thresholdTier: 'medium',
          executableNow: canInj,
          blockerReason: canInj ? null : 'Unfunded on Injective Mainnet (0 INJ — deposit INJ before MsgSend/MsgDelegate).',
          assetCode: 'INJ',
          assetIssuer: null,
          availableBalance: injEntry?.balance || '0',
          trustlineLimit: 'Cosmos Bank / Staking',
          defaultAmount: injBal > 0.1 ? '0.1' : '0.1',
          defaultDestination: injPeers[0]?.address || injAddr,
          estimatedUsd: injEntry?.estimatedUsd ?? 0,
          suggestedAllyDestinations: injPeers,
          priorityScore: (canInj ? 680 : 96) + (injEntry?.estimatedUsd ?? 0),
        });
      }
    }

    if (mc.addresses.bitcoin) {
      const btcAddr = mc.addresses.bitcoin;
      const btcEntry = mc.balances.find((b) => b.code === 'BTC' || b.networkId === 'bitcoin');
      const btcBal = Number(btcEntry?.balance || 0);
      const canBtc = btcBal > 0.00002 && mc.hasSecret;
      const btcPeers = effectiveMultiChain
        .filter((o) => o.addresses.bitcoin && o.addresses.bitcoin !== btcAddr)
        .map((o) => ({
          address: o.addresses.bitcoin,
          label: `${o.walletName} (${o.addresses.bitcoin.slice(0, 8)}…${o.addresses.bitcoin.slice(-5)})`,
          reason: o.exists ? 'Active Bitcoin wallet' : 'Loaded Bitcoin SegWit wallet',
          hasAuthorizedTrustline: true,
        }));
      options.push({
        id: `btc-move-${btcAddr}`,
        chainFamily: 'bitcoin',
        networkId: 'bitcoin',
        chainBadge: 'Bitcoin BIP-84',
        subcategory: 'swap-transfer',
        opKind: 'payment',
        title: `Bitcoin SegWit UTXO Transfer (${mc.walletName})`,
        subtitle: `BIP-84 P2WPKH (${mc.hdPath || "m/84'/0'/0'/0/0"}) · ${btcEntry?.balance || '0'} BTC`,
        sourceAddress: btcAddr,
        sourceName: mc.walletName,
        sourceRoleLabel: mc.exists ? 'Bitcoin Funded Wallet' : 'Bitcoin SegWit Wallet',
        signers: [{ ...baseSigner, address: btcAddr }],
        signingMode: 'single-loaded-signer',
        weightCovered: 1,
        thresholdRequired: 1,
        thresholdTier: 'medium',
        executableNow: canBtc,
        blockerReason: canBtc
          ? null
          : 'Unfunded on Bitcoin Mainnet (0 spendable UTXOs on Blockstream — receive BTC first).',
        assetCode: 'BTC',
        assetIssuer: null,
        availableBalance: btcEntry?.balance || '0',
        trustlineLimit: 'UTXO SegWit',
        defaultAmount: btcBal > 0.001 ? '0.001' : '0.001',
        defaultDestination: btcPeers[0]?.address || btcAddr,
        estimatedUsd: btcEntry?.estimatedUsd ?? 0,
        suggestedAllyDestinations: btcPeers,
        priorityScore: (canBtc ? 730 : 103) + (btcEntry?.estimatedUsd ?? 0),
      });
    }
  }

  // Sort options: executableNow first, then priorityScore descending
  options.sort((a, b) => {
    if (a.executableNow !== b.executableNow) return a.executableNow ? -1 : 1;
    return b.priorityScore - a.priorityScore;
  });

  return {
    generatedAt: new Date().toISOString(),
    loadedWalletCount: uniqueWallets.length,
    rawWalletRecordCount: wallets.length,
    loadedStellarCount: loadedStellarWallets.length,
    allyAccounts,
    issuerAccounts,
    signerAuthorities,
    multiChainWallets: effectiveMultiChain,
    options,
    counts: {
      all: options.length,
      executableNow: options.filter((o) => o.executableNow).length,
      assetIssuer: options.filter((o) => o.subcategory === 'asset-issuer').length,
      signerAlly: options.filter((o) => o.subcategory === 'signer-ally').length,
      claimClaimable: options.filter((o) => o.subcategory === 'claim-claimable').length,
      createClaimable: options.filter((o) => o.subcategory === 'create-claimable').length,
      swapTransfer: options.filter((o) => o.subcategory === 'swap-transfer').length,
    },
  };
}
