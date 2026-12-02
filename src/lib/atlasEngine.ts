import { NETWORK_GROUPS, findNetwork, getNetworkGroup } from './networks';
import type { StellarPortfolio } from './workflowEngine';

export interface WalletFileRecord {
  id: string;
  name: string;
  role: 'master' | 'signer' | 'issuer' | 'holder' | 'public';
  curve: 'ed25519' | 'secp256k1';
  secret?: string;
  hasSecret?: boolean;
  hasPhrase?: boolean;
  publicKey?: string;
  hdPath?: string;
  phrase?: string;
  addresses: Record<string, string>;
  verified?: boolean;
  verification?: string;
  funded?: boolean;
  assetCode?: string;
  assetIssuer?: string;
  assetDomain?: string;
  source?: string;
  updated_date?: string;
  toml?: {
    documentation?: { ORG_URL?: string };
    endpoints?: Record<string, string>;
    currencies?: Record<string, string>[];
    accounts?: Record<string, string>[];
  };
  evidence?: { network: string; address: string; found: boolean; detail: string }[];
}

export function buildAtlasData(wallets: WalletFileRecord[], liveByWalletId: Record<string, StellarPortfolio | null>) {
  const clusters = NETWORK_GROUPS.map((g) => ({
    ...g,
    wallets: [] as WalletFileRecord[],
    networks: [] as string[],
  }));
  const clusterMap = new Map(clusters.map((c) => [c.id, c]));

  const stellarRoles = {
    issuers: [] as { wallet: WalletFileRecord; issued: StellarPortfolio['issuedAssets']; domain: string | null }[],
    signers: [] as {
      wallet: WalletFileRecord;
      weight: number | null;
      thresholds: StellarPortfolio['thresholds'];
      signsFor: { account: string; walletId: string; walletName: string; weight: number }[];
    }[],
    holders: [] as { wallet: WalletFileRecord; balance: StellarPortfolio['holdings'] }[],
    anchors: [] as { wallet: WalletFileRecord; domain: string | null; endpoints: Record<string, string> }[],
    sponsors: [] as { wallet: WalletFileRecord; sponsoring: number; sponsored: number }[],
    sponsored: [] as { wallet: WalletFileRecord; sponsor: string | null; sponsored: number }[],
    permissioned: [] as {
      wallet: WalletFileRecord;
      thresholds: StellarPortfolio['thresholds'];
      signers: StellarPortfolio['signers'];
    }[],
  };

  const signerIndexMap = new Map<string, { account: string; walletId: string; walletName: string; weight: number }[]>();

  for (const w of wallets) {
    const seenGroups = new Set<string>();
    for (const [netId, addr] of Object.entries(w.addresses || {})) {
      if (!addr) continue;
      const groupId = getNetworkGroup(netId);
      const netName = findNetwork(netId)?.name || netId;
      const cluster = clusterMap.get(groupId);
      if (cluster) {
        if (!seenGroups.has(groupId)) {
          cluster.wallets.push(w);
          seenGroups.add(groupId);
        }
        if (!cluster.networks.includes(netName)) cluster.networks.push(netName);
      }
    }

    const live = liveByWalletId[w.id] || null;
    const stellarAddr = w.addresses?.stellar;
    const thresholds = live?.thresholds || null;
    const signers = live?.signers || [];
    const selfSigner = signers.find((s) => s.key === stellarAddr);
    const weight = Number(selfSigner?.weight ?? thresholds?.master_weight ?? 0);
    const otherSigners = signers.filter((s) => s.key !== stellarAddr);

    if (!stellarAddr) {
      if (w.role === 'signer') {
        stellarRoles.signers.push({ wallet: w, weight: null, thresholds: null, signsFor: [] });
      }
      continue;
    }

    for (const s of otherSigners) {
      const arr = signerIndexMap.get(s.key) || [];
      arr.push({ account: stellarAddr, walletId: w.id, walletName: w.name, weight: s.weight });
      signerIndexMap.set(s.key, arr);
    }

    const issued = live?.issuedAssets || [];
    const isIssuer = !!w.assetCode || issued.length > 0;
    const domain = live?.homeDomain || w.assetDomain || w.toml?.documentation?.ORG_URL || null;
    const isAnchor = !!(domain && (w.toml?.endpoints?.TRANSFER_SERVER || w.toml?.endpoints?.ANCHOR_QUOTE_SERVER));
    const sponsor = live?.sponsor || null;
    const sponsoring = Number(live?.sponsoring || 0);
    const sponsored = Number(live?.sponsored || 0);
    const isPermissioned = thresholds ? Number(thresholds.master_weight ?? 1) === 0 : false;

    if (isIssuer) stellarRoles.issuers.push({ wallet: w, issued, domain });
    if (isAnchor) stellarRoles.anchors.push({ wallet: w, domain, endpoints: w.toml?.endpoints || {} });
    if (sponsoring > 0) stellarRoles.sponsors.push({ wallet: w, sponsoring, sponsored });
    if (sponsor || sponsored > 0) stellarRoles.sponsored.push({ wallet: w, sponsor, sponsored });
    if (isPermissioned && thresholds) stellarRoles.permissioned.push({ wallet: w, thresholds, signers });

    if (w.role === 'signer' || otherSigners.length > 0) {
      stellarRoles.signers.push({
        wallet: w,
        weight,
        thresholds,
        signsFor: signerIndexMap.get(stellarAddr) || [],
      });
    } else if (!isIssuer) {
      stellarRoles.holders.push({ wallet: w, balance: live?.holdings || [] });
    }
  }

  return {
    clusters: clusters.filter((c) => c.wallets.length > 0),
    stellar: stellarRoles,
    signerMap: Array.from(signerIndexMap.entries()).map(([key, accounts]) => ({ key, accounts })),
    totals: {
      wallets: wallets.length,
      funded: wallets.filter((w) => w.funded).length,
      networks: new Set(wallets.flatMap((w) => Object.keys(w.addresses || {}))).size,
      issuers: stellarRoles.issuers.length,
      signers: stellarRoles.signers.length,
    },
  };
}
