/**
 * Pure server-side NetworkController RPC candidate builder and URL token redactor.
 * Keeps Infura project IDs and QuickNode failover endpoints strictly in server-side env vars.
 */

export const INFURA_NETWORK_SLUGS: Record<string, string> = {
  ethereum: 'mainnet',
  linea: 'linea-mainnet',
  base: 'base-mainnet',
  arbitrum: 'arbitrum-mainnet',
  optimism: 'optimism-mainnet',
  polygon: 'polygon-mainnet',
  bsc: 'bsc-mainnet',
  avalanche: 'avalanche-mainnet',
  megaeth: 'megaeth-mainnet',
  monad: 'monad-mainnet',
  berachain: 'berachain-mainnet',
  soneium: 'soneium-mainnet',
  'sei-evm': 'sei-mainnet',
  hyperevm: 'hyperevm-mainnet',
  palm: 'palm-mainnet',
  celo: 'celo-mainnet',
  blast: 'blast-mainnet',
  scroll: 'scroll-mainnet',
  mantle: 'mantle-mainnet',
  zksync: 'zksync-mainnet',
  opbnb: 'opbnb-mainnet',
};

const ENV_PREFIX_BY_NETWORK: Record<string, string> = {
  ethereum: 'ETH',
  linea: 'LINEA',
  base: 'BASE',
  arbitrum: 'ARBITRUM',
  optimism: 'OPTIMISM',
  polygon: 'POLYGON',
  bsc: 'BSC',
  avalanche: 'AVALANCHE',
  megaeth: 'MEGAETH',
  monad: 'MONAD',
  tempo: 'TEMPO',
  berachain: 'BERACHAIN',
  soneium: 'SONEIUM',
  sei: 'SEI',
  'sei-evm': 'SEI',
  hyperevm: 'HYPEREVM',
  palm: 'PALM',
  zksync: 'ZKSYNC',
};

const CHAIN_HEX_BY_NETWORK: Record<string, string> = {
  ethereum: '0X1',
  linea: '0XE708',
  base: '0X2105',
  arbitrum: '0XA4B1',
  optimism: '0XA',
  polygon: '0X89',
  bsc: '0X38',
  avalanche: '0XA86A',
  zksync: '0X144',
  tempo: '0X1079',
  megaeth: '0X10E6',
  monad: '0X8F',
  'sei-evm': '0X531',
  hyperevm: '0X3E7',
  palm: '0X2A15C308D',
};

const ALT_INFURA_NETWORKS = new Set(['palm', 'hyperevm', 'monad']);

export function parseInfuraProjectIds(env: Record<string, string | undefined>): string[] {
  const rawList = [
    env.INFURA_PROJECT_ID,
    env.INFURA_PROJECT_ID_SECONDARY,
    ...(env.INFURA_PROJECT_IDS ? env.INFURA_PROJECT_IDS.split(/[\s,;]+/) : []),
  ]
    .map((v) => (v || '').trim())
    .filter(Boolean);

  return Array.from(new Set(rawList));
}

function isUsableRpcUrl(raw: string | undefined): raw is string {
  if (!raw) return false;
  const trimmed = raw.trim();
  if (!/^https?:\/\//i.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();
    const hasPath = parsed.pathname && parsed.pathname !== '/';
    if (
      !hasPath &&
      /^(www\.)?(infura\.io|quiknode\.pro|publicnode\.com|megaeth\.com|berachain\.com|soneium\.org|stakely\.io|blastapi\.io|zksync\.io|tempo\.xyz)$/.test(
        host,
      )
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

export function buildEvmRpcCandidates(
  networkId: string,
  env: Record<string, string | undefined>,
  publicFallback: string | null = null,
): string[] {
  const candidates: string[] = [];
  const prefix = ENV_PREFIX_BY_NETWORK[networkId] || networkId.toUpperCase().replace(/[^A-Z0-9]/g, '_');

  const explicitPrimary = (env[`${prefix}_RPC_URL`] || '').trim();
  if (isUsableRpcUrl(explicitPrimary)) {
    candidates.push(explicitPrimary);
  }

  const chainHex = CHAIN_HEX_BY_NETWORK[networkId];
  const explicitChainHexUrl = chainHex ? (env[`CHAIN_${chainHex}_RPC_URL`] || '').trim() : '';
  if (isUsableRpcUrl(explicitChainHexUrl)) {
    candidates.push(explicitChainHexUrl);
  }

  const slug = INFURA_NETWORK_SLUGS[networkId];
  if (slug) {
    const netSpecificInfura = (env[`${prefix}_INFURA_PROJECT_ID`] || '').trim();
    const altInfura = ALT_INFURA_NETWORKS.has(networkId) ? (env.INFURA_ALT_PROJECT_ID || '').trim() : '';
    const sharedIds = parseInfuraProjectIds(env);
    const orderedIds = Array.from(new Set([netSpecificInfura, altInfura, ...sharedIds].filter(Boolean)));
    for (const id of orderedIds) {
      candidates.push(`https://${slug}.infura.io/v3/${id}`);
    }
  }

  const explicitFailover = (env[`${prefix}_RPC_FAILOVER_URL`] || '').trim();
  if (isUsableRpcUrl(explicitFailover)) {
    candidates.push(explicitFailover);
  }

  if (publicFallback && isUsableRpcUrl(publicFallback)) {
    candidates.push(publicFallback.trim());
  }

  return Array.from(new Set(candidates));
}

export function redactRpcUrl(rawUrl: string | null | undefined): string | null {
  if (!rawUrl) return null;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.hostname.endsWith('.infura.io')) {
      const scrubbedPath = parsed.pathname.replace(/\/v3\/[^/]+/, '/v3/[redacted]');
      return `${parsed.protocol}//${parsed.hostname}${scrubbedPath}`;
    }
    if (parsed.hostname.endsWith('.quiknode.pro')) {
      return `${parsed.protocol}//${parsed.hostname}/[redacted]/`;
    }
    if (parsed.search) {
      return `${parsed.protocol}//${parsed.hostname}${parsed.pathname}`;
    }
    return `${parsed.protocol}//${parsed.hostname}${parsed.pathname === '/' ? '' : parsed.pathname}`;
  } catch {
    return '[redacted-rpc]';
  }
}

export const NETWORK_CONTROLLER_EVM_IDS = [
  'ethereum',
  'linea',
  'base',
  'arbitrum',
  'optimism',
  'polygon',
  'bsc',
  'avalanche',
  'zksync',
  'tempo',
  'megaeth',
  'monad',
  'berachain',
  'soneium',
  'sei-evm',
  'hyperevm',
  'palm',
] as const;
