export type CurveType = 'ed25519' | 'secp256k1';

export type NetworkGroup =
  | 'stellar'
  | 'evm'
  | 'evm-l2'
  | 'cosmos'
  | 'substrate'
  | 'utxo'
  | 'ed25519'
  | 'other';

export interface NetworkDef {
  id: string;
  name: string;
  symbol: string;
  family: string;
  curve: CurveType;
  probe: string | null;
  endpoint: string | null;
  explorer: string | null;
  group: NetworkGroup;
  chainId?: number;
  hrp?: string;
  prefix?: number;
  coinType?: number;
  defaultPath?: string;
  custom?: boolean;
}

const evm = (
  id: string,
  name: string,
  symbol: string,
  chainId: number,
  endpoint: string,
  explorer: string,
  group: NetworkGroup = 'evm',
  coinType = 60,
): NetworkDef => ({
  id,
  name,
  symbol,
  family: 'evm',
  curve: 'secp256k1',
  probe: 'evm',
  chainId,
  endpoint,
  explorer,
  group,
  coinType,
  defaultPath: `m/44'/${coinType}'/0'/0/0`,
});

const cosmos = (
  id: string,
  name: string,
  symbol: string,
  hrp: string,
  endpoint: string,
  coinType = 118,
): NetworkDef => ({
  id,
  name,
  symbol,
  family: 'cosmos',
  curve: 'secp256k1',
  probe: 'cosmos',
  hrp,
  endpoint,
  explorer: `https://www.mintscan.io/${id}/address/`,
  group: 'cosmos',
  coinType,
  defaultPath: `m/44'/${coinType}'/0'/0/0`,
});

const substrate = (
  id: string,
  name: string,
  symbol: string,
  prefix: number,
  endpoint: string,
  explorer: string | null,
): NetworkDef => ({
  id,
  name,
  symbol,
  family: 'substrate',
  curve: 'ed25519',
  probe: 'substrate',
  prefix,
  endpoint,
  explorer,
  group: 'substrate',
  coinType: 354,
  defaultPath: `m/44'/354'/0'`,
});

export const NETWORK_REGISTRY: NetworkDef[] = [
  {
    id: 'stellar',
    name: 'Stellar',
    symbol: 'XLM',
    family: 'stellar',
    curve: 'ed25519',
    probe: 'stellar',
    endpoint: 'https://horizon.stellar.org',
    explorer: 'https://stellar.expert/explorer/public/account/',
    group: 'stellar',
    coinType: 148,
    defaultPath: `m/44'/148'/0'`,
  },
  {
    id: 'solana',
    name: 'Solana',
    symbol: 'SOL',
    family: 'solana',
    curve: 'ed25519',
    probe: 'solana',
    endpoint: 'https://api.mainnet-beta.solana.com',
    explorer: 'https://solscan.io/account/',
    group: 'ed25519',
    coinType: 501,
    defaultPath: `m/44'/501'/0'/0'`,
  },
  {
    id: 'near',
    name: 'NEAR Protocol',
    symbol: 'NEAR',
    family: 'near',
    curve: 'ed25519',
    probe: 'near',
    endpoint: 'https://rpc.mainnet.near.org',
    explorer: 'https://nearblocks.io/address/',
    group: 'ed25519',
    coinType: 397,
    defaultPath: `m/44'/397'/0'`,
  },
  {
    id: 'algorand',
    name: 'Algorand',
    symbol: 'ALGO',
    family: 'algorand',
    curve: 'ed25519',
    probe: 'algorand',
    endpoint: 'https://mainnet-api.algonode.cloud',
    explorer: 'https://allo.info/account/',
    group: 'ed25519',
    coinType: 283,
    defaultPath: `m/44'/283'/0'/0'`,
  },
  {
    id: 'aptos',
    name: 'Aptos',
    symbol: 'APT',
    family: 'aptos',
    curve: 'ed25519',
    probe: 'aptos',
    endpoint: 'https://fullnode.mainnet.aptoslabs.com/v1',
    explorer: 'https://explorer.aptoslabs.com/account/',
    group: 'ed25519',
    coinType: 637,
    defaultPath: `m/44'/637'/0'/0'/0'`,
  },
  {
    id: 'sui',
    name: 'Sui',
    symbol: 'SUI',
    family: 'sui',
    curve: 'ed25519',
    probe: 'sui',
    endpoint: 'https://graphql.mainnet.sui.io/graphql',
    explorer: 'https://suivision.xyz/account/',
    group: 'ed25519',
    coinType: 784,
    defaultPath: `m/44'/784'/0'/0'/0'`,
  },
  {
    id: 'hedera',
    name: 'Hedera',
    symbol: 'HBAR',
    family: 'hedera',
    curve: 'ed25519',
    probe: 'hedera',
    endpoint: 'https://mainnet-public.mirrornode.hedera.com/api/v1',
    explorer: 'https://hashscan.io/mainnet/account/',
    group: 'ed25519',
    coinType: 3030,
    defaultPath: `m/44'/3030'/0'/0'`,
  },
  {
    id: 'multiversx',
    name: 'MultiversX',
    symbol: 'EGLD',
    family: 'multiversx',
    curve: 'ed25519',
    probe: 'multiversx',
    endpoint: 'https://api.multiversx.com',
    explorer: 'https://explorer.multiversx.com/accounts/',
    group: 'ed25519',
    coinType: 508,
    defaultPath: `m/44'/508'/0'/0'/0'`,
  },
  {
    id: 'tezos',
    name: 'Tezos',
    symbol: 'XTZ',
    family: 'tezos',
    curve: 'ed25519',
    probe: 'tezos',
    endpoint: 'https://api.tzkt.io/v1',
    explorer: 'https://tzkt.io/',
    group: 'ed25519',
    coinType: 1729,
    defaultPath: `m/44'/1729'/0'/0'`,
  },
  {
    id: 'cardano',
    name: 'Cardano',
    symbol: 'ADA',
    family: 'cardano',
    curve: 'ed25519',
    probe: 'cardano',
    endpoint: 'https://api.koios.rest/api/v1',
    explorer: 'https://cardanoscan.io/address/',
    group: 'ed25519',
    coinType: 1815,
    defaultPath: `m/1852'/1815'/0'/0/0`,
  },
  substrate('polkadot', 'Polkadot', 'DOT', 0, 'https://polkadot-rpc.publicnode.com', 'https://polkadot.subscan.io/account/'),
  substrate('kusama', 'Kusama', 'KSM', 2, 'https://kusama-rpc.publicnode.com', 'https://kusama.subscan.io/account/'),
  substrate('polymesh', 'Polymesh', 'POLYX', 12, 'https://mainnet-rpc.polymesh.network', 'https://polymesh.subscan.io/account/'),
  substrate('substrate', 'Substrate (generic ss58)', 'UNIT', 42, 'https://rpc.polkadot.io', null),

  // EVM Mainnets
  evm('ethereum', 'Ethereum', 'ETH', 1, 'https://ethereum-rpc.publicnode.com', 'https://etherscan.io/address/'),
  evm('bsc', 'BNB Smart Chain', 'BNB', 56, 'https://bsc-rpc.publicnode.com', 'https://bscscan.com/address/'),
  evm('avalanche', 'Avalanche C-Chain', 'AVAX', 43114, 'https://avalanche-c-chain-rpc.publicnode.com', 'https://snowtrace.io/address/', 'evm', 60),
  evm('gnosis', 'Gnosis Chain', 'XDAI', 100, 'https://gnosis-rpc.publicnode.com', 'https://gnosisscan.io/address/'),
  evm('fantom', 'Fantom Opera', 'FTM', 250, 'https://rpcapi.fantom.network', 'https://ftmscan.com/address/'),
  evm('sonic', 'Sonic', 'S', 146, 'https://rpc.soniclabs.com', 'https://sonicscan.org/address/'),
  evm('celo', 'Celo', 'CELO', 42220, 'https://celo-rpc.publicnode.com', 'https://celoscan.io/address/'),
  evm('cronos', 'Cronos', 'CRO', 25, 'https://evm.cronos.org', 'https://cronoscan.com/address/'),
  evm('rootstock', 'Rootstock (RSK)', 'RBTC', 30, 'https://public-node.rsk.co', 'https://explorer.rsk.co/address/'),
  evm('theta', 'Theta', 'TFUEL', 361, 'https://eth-rpc-api.thetatoken.org/rpc', 'https://explorer.thetatoken.org/account/'),
  evm('aurora', 'Aurora', 'ETH', 1313161554, 'https://mainnet.aurora.dev', 'https://explorer.aurora.dev/address/'),
  evm('berachain', 'Berachain', 'BERA', 80094, 'https://rpc.berachain.com', 'https://berascan.com/address/'),
  evm('monad', 'Monad', 'MON', 143, 'https://rpc.monad.xyz', 'https://monadscan.com/address/'),
  evm('megaeth', 'MegaETH', 'ETH', 4326, 'https://mainnet.megaeth.com/rpc', 'https://megaeth.blockscout.com/address/'),
  evm('tempo', 'Tempo', 'USD', 4217, 'https://rpc.tempo.xyz/', 'https://explore.tempo.xyz/address/'),
  evm('hyperevm', 'HyperEVM', 'HYPE', 999, 'https://rpc.hyperliquid.xyz/evm', 'https://hyperevmscan.io/address/'),
  evm('palm', 'Palm (Retired Nov 2026)', 'PALM', 11297108109, 'https://palm-mainnet.public.blastapi.io', 'https://palm.chainlens.com/address/'),

  // EVM Scaling / L2s
  evm('arbitrum', 'Arbitrum One', 'ETH', 42161, 'https://arb1.arbitrum.io/rpc', 'https://arbiscan.io/address/', 'evm-l2'),
  evm('optimism', 'OP Mainnet', 'ETH', 10, 'https://mainnet.optimism.io', 'https://optimistic.etherscan.io/address/', 'evm-l2'),
  evm('base', 'Base', 'ETH', 8453, 'https://mainnet.base.org', 'https://basescan.org/address/', 'evm-l2'),
  evm('linea', 'Linea', 'ETH', 59144, 'https://linea-rpc.publicnode.com', 'https://lineascan.build/address/', 'evm-l2'),
  evm('polygon', 'Polygon PoS', 'POL', 137, 'https://polygon-bor-rpc.publicnode.com', 'https://polygonscan.com/address/', 'evm-l2'),
  evm('zksync', 'zkSync Era', 'ETH', 324, 'https://mainnet.era.zksync.io', 'https://explorer.zksync.io/address/', 'evm-l2'),
  evm('scroll', 'Scroll', 'ETH', 534352, 'https://scroll-rpc.publicnode.com', 'https://scrollscan.com/address/', 'evm-l2'),
  evm('blast', 'Blast', 'ETH', 81457, 'https://81457.rpc.thirdweb.com', 'https://blastscan.io/address/', 'evm-l2'),
  evm('mantle', 'Mantle', 'MNT', 5000, 'https://mantle-rpc.publicnode.com', 'https://explorer.mantle.xyz/address/', 'evm-l2'),
  evm('mode', 'Mode', 'ETH', 34443, 'https://mainnet.mode.network', 'https://explorer.mode.network/address/', 'evm-l2'),
  evm('taiko', 'Taiko', 'ETH', 167000, 'https://rpc.mainnet.taiko.xyz', 'https://taikoscan.io/address/', 'evm-l2'),
  evm('zora', 'Zora', 'ETH', 7777777, 'https://rpc.zora.energy', 'https://explorer.zora.energy/address/', 'evm-l2'),
  evm('soneium', 'Soneium', 'ETH', 1868, 'https://rpc.soneium.org', 'https://soneium.blockscout.com/address/', 'evm-l2'),
  evm('sei-evm', 'Sei EVM', 'SEI', 1329, 'https://evm-rpc.sei-apis.com', 'https://seitrace.com/address/', 'evm-l2'),
  evm('metis', 'Metis Andromeda', 'METIS', 1088, 'https://andromeda.metis.io/?owner=1088', 'https://andromeda-explorer.metis.io/address/', 'evm-l2'),
  evm('boba', 'Boba Network', 'ETH', 288, 'https://mainnet.boba.network', 'https://bobascan.com/address/', 'evm-l2'),
  evm('polygon-zkevm', 'Polygon zkEVM', 'ETH', 1101, 'https://zkevm-rpc.com', 'https://zkevm.polygonscan.com/address/', 'evm-l2'),
  evm('opbnb', 'opBNB', 'BNB', 204, 'https://opbnb-rpc.publicnode.com', 'https://opbnb.bscscan.com/address/', 'evm-l2'),
  evm('immutable', 'Immutable zkEVM', 'IMX', 13371, 'https://rpc.immutable.com', 'https://explorer.immutable.com/address/', 'evm-l2'),

  // UTXO / Bitcoin Family
  {
    id: 'bitcoin',
    name: 'Bitcoin (SegWit + Legacy)',
    symbol: 'BTC',
    family: 'btc',
    curve: 'secp256k1',
    probe: 'utxo',
    prefix: 0,
    endpoint: 'https://blockstream.info/api',
    explorer: 'https://mempool.space/address/',
    group: 'utxo',
    coinType: 0,
    defaultPath: `m/84'/0'/0'/0/0`,
  },
  {
    id: 'litecoin',
    name: 'Litecoin',
    symbol: 'LTC',
    family: 'btc',
    curve: 'secp256k1',
    probe: 'utxo',
    prefix: 48,
    endpoint: 'https://litecoinspace.org/api',
    explorer: 'https://litecoinspace.org/address/',
    group: 'utxo',
    coinType: 2,
    defaultPath: `m/84'/2'/0'/0/0`,
  },
  {
    id: 'dogecoin',
    name: 'Dogecoin',
    symbol: 'DOGE',
    family: 'btc',
    curve: 'secp256k1',
    probe: 'utxo',
    prefix: 30,
    endpoint: 'https://api.blockcypher.com/v1/doge/main',
    explorer: 'https://live.blockcypher.com/doge/address/',
    group: 'utxo',
    coinType: 3,
    defaultPath: `m/44'/3'/0'/0/0`,
  },
  {
    id: 'zcash',
    name: 'Zcash (transparent)',
    symbol: 'ZEC',
    family: 'zcash',
    curve: 'secp256k1',
    probe: null,
    endpoint: null,
    explorer: 'https://mainnet.zcashexplorer.app/address/',
    group: 'utxo',
    coinType: 133,
    defaultPath: `m/44'/133'/0'/0/0`,
  },

  // Other Families
  {
    id: 'xrpl',
    name: 'XRP Ledger',
    symbol: 'XRP',
    family: 'xrpl',
    curve: 'ed25519',
    probe: 'xrpl',
    endpoint: 'https://xrplcluster.com',
    explorer: 'https://livenet.xrpl.org/accounts/',
    group: 'other',
    coinType: 144,
    defaultPath: `m/44'/144'/0'/0/0`,
  },
  {
    id: 'tron',
    name: 'TRON',
    symbol: 'TRX',
    family: 'tron',
    curve: 'secp256k1',
    probe: 'tron',
    endpoint: 'https://api.trongrid.io',
    explorer: 'https://tronscan.org/#/address/',
    group: 'other',
    coinType: 195,
    defaultPath: `m/44'/195'/0'/0/0`,
  },
  {
    id: 'neo',
    name: 'NEO (N3 single-sig)',
    symbol: 'NEO',
    family: 'neo',
    curve: 'secp256k1',
    probe: null,
    endpoint: null,
    explorer: 'https://explorer.neo.org/address/',
    group: 'other',
    coinType: 888,
  },
  {
    id: 'eos',
    name: 'EOS (key form)',
    symbol: 'EOS',
    family: 'eos',
    curve: 'secp256k1',
    probe: null,
    endpoint: null,
    explorer: null,
    group: 'other',
    coinType: 194,
  },

  // Cosmos / IBC (including dedicated SLIP-0044 coin types)
  cosmos('cosmos', 'Cosmos Hub', 'ATOM', 'cosmos', 'https://cosmos-rest.publicnode.com', 118),
  cosmos('thorchain', 'THORChain', 'RUNE', 'thor', 'https://thornode.ninerealms.com', 931),
  cosmos('secret', 'Secret Network', 'SCRT', 'secret', 'https://rest.lavenderfive.com:443/secretnetwork', 529),
  cosmos('kava', 'Kava', 'KAVA', 'kava', 'https://kava-rest.publicnode.com', 459),
  cosmos('terra', 'Terra', 'LUNA', 'terra', 'https://terra-rest.publicnode.com', 330),
  cosmos('agoric', 'Agoric', 'BLD', 'agoric', 'https://main.api.agoric.net', 564),
  cosmos('band', 'Band Protocol', 'BAND', 'band', 'https://laozi1.bandchain.org/api', 494),
  cosmos('regen', 'Regen Network', 'REGEN', 'regen', 'https://regen-rest.publicnode.com', 505),
  cosmos('osmosis', 'Osmosis', 'OSMO', 'osmo', 'https://osmosis-rest.publicnode.com', 118),
  cosmos('celestia', 'Celestia', 'TIA', 'celestia', 'https://celestia-rest.publicnode.com', 118),
  cosmos('juno', 'Juno', 'JUNO', 'juno', 'https://juno-rest.publicnode.com', 118),
  cosmos('akash', 'Akash', 'AKT', 'akash', 'https://akash-rest.publicnode.com', 118),
  cosmos('sei', 'Sei', 'SEI', 'sei', 'https://sei-rest.publicnode.com', 118),
  cosmos('dydx', 'dYdX', 'DYDX', 'dydx', 'https://dydx-rest.publicnode.com', 118),
  cosmos('neutron', 'Neutron', 'NTRN', 'neutron', 'https://rest.lavenderfive.com:443/neutron', 118),
  cosmos('injective', 'Injective', 'INJ', 'inj', 'https://sentry.lcd.injective.network', 60),
  cosmos('dymension', 'Dymension', 'DYM', 'dym', 'https://dymension-api.polkachu.com', 60),
  cosmos('zetachain', 'ZetaChain', 'ZETA', 'zeta', 'https://zetachain-api.polkachu.com', 60),
];

export const NETWORK_GROUPS: { id: NetworkGroup; label: string; note: string }[] = [
  { id: 'stellar', label: 'Stellar', note: 'issuers, signers, sponsors, anchors, pools' },
  { id: 'evm', label: 'EVM mainnets', note: 'one key, every 0x chain' },
  { id: 'evm-l2', label: 'EVM scaling', note: 'rollups and sidechains' },
  { id: 'cosmos', label: 'Cosmos / IBC', note: 'secp256k1 keys with chain-specific coin types & bech32 prefixes' },
  { id: 'substrate', label: 'Substrate / Polkadot', note: 'ss58 network prefixes' },
  { id: 'utxo', label: 'Bitcoin family', note: 'Native SegWit bc1q, Nested SegWit 3…, Legacy 1…' },
  { id: 'ed25519', label: 'Ed25519 chains', note: 'raw, base32, bech32 and strkey forms' },
  { id: 'other', label: 'Other families', note: 'XRPL, TRON, NEO, EOS, Zcash' },
];

export const CUSTOM_NETWORK_KINDS = [
  { id: 'stellar', label: 'Stellar / Horizon', curve: 'ed25519' as CurveType },
  { id: 'evm', label: 'EVM JSON-RPC', curve: 'secp256k1' as CurveType },
  { id: 'cosmos', label: 'Cosmos REST', curve: 'secp256k1' as CurveType },
  { id: 'utxo', label: 'Bitcoin-style API', curve: 'secp256k1' as CurveType },
  { id: 'xrpl', label: 'XRP Ledger (rippled)', curve: 'ed25519' as CurveType },
];

export function findNetwork(id: string): NetworkDef | undefined {
  return NETWORK_REGISTRY.find((n) => n.id === id);
}

export function getNetworkGroup(id: string): NetworkGroup {
  return findNetwork(id)?.group || 'other';
}

export function describeAddressForm(net: NetworkDef): string {
  switch (net.family) {
    case 'stellar':
      return 'G… StrKey (Ed25519 + CRC16)';
    case 'evm':
      return '0x… EIP-55 Keccak-256';
    case 'btc':
      return net.id === 'bitcoin' ? 'bc1q… / 3… / 1… (BIP-84/49/44)' : `${net.symbol} Base58 / Bech32`;
    case 'cosmos':
      return `${net.hrp}1… Bech32 (m/44'/${net.coinType ?? 118}')`;
    case 'substrate':
      return `SS58 prefix ${net.prefix ?? 42}`;
    case 'xrpl':
      return 'r… Base58-XRP';
    case 'tron':
      return 'T… Base58Check (0x41)';
    case 'solana':
      return 'Base58 Ed25519 pubkey';
    case 'near':
      return '64-hex implicit account';
    case 'algorand':
      return '58-char Base32 + SHA512/256';
    case 'aptos':
    case 'sui':
      return '0x… 32-byte hash';
    case 'hedera':
      return '0.0.x / Ed25519 alias';
    case 'multiversx':
      return 'erd1… Bech32';
    case 'tezos':
      return 'tz1… Blake2b-160';
    case 'cardano':
      return 'addr1… Bech32';
    default:
      return 'derived key form';
  }
}

export interface DerivationPreset {
  id: string;
  label: string;
  network: string;
  symbol: string;
  curve: CurveType;
  pathTemplate: string;
  account1Path: string;
  account2Path?: string;
  coinType: number;
  notes: string;
}

export const DERIVATION_PRESETS: DerivationPreset[] = [
  {
    id: 'btc-bip84',
    label: 'Bitcoin (Native SegWit BIP-84)',
    network: 'Bitcoin',
    symbol: 'BTC',
    curve: 'secp256k1',
    pathTemplate: `m/84'/0'/0'/0/{i}`,
    account1Path: `m/84'/0'/0'/0/0`,
    account2Path: `m/84'/0'/1'/0/0`,
    coinType: 0,
    notes: 'bc1q… P2WPKH addresses (matches MetaMask bip122:p2wpkh)',
  },
  {
    id: 'btc-bip49',
    label: 'Bitcoin (Nested SegWit BIP-49)',
    network: 'Bitcoin',
    symbol: 'BTC',
    curve: 'secp256k1',
    pathTemplate: `m/49'/0'/0'/0/{i}`,
    account1Path: `m/49'/0'/0'/0/0`,
    account2Path: `m/49'/0'/1'/0/0`,
    coinType: 0,
    notes: '3… P2SH-P2WPKH addresses',
  },
  {
    id: 'btc-bip44',
    label: 'Bitcoin (Legacy BIP-44)',
    network: 'Bitcoin',
    symbol: 'BTC',
    curve: 'secp256k1',
    pathTemplate: `m/44'/0'/0'/0/{i}`,
    account1Path: `m/44'/0'/0'/0/0`,
    account2Path: `m/44'/0'/1'/0/0`,
    coinType: 0,
    notes: '1… P2PKH addresses',
  },
  {
    id: 'evm',
    label: 'Ethereum & EVM Mainnets (incl. Tempo, zkSync, Avalanche C-Chain)',
    network: 'Ethereum / EVM',
    symbol: 'ETH',
    curve: 'secp256k1',
    pathTemplate: `m/44'/60'/0'/0/{i}`,
    account1Path: `m/44'/60'/0'/0/0`,
    account2Path: `m/44'/60'/0'/0/1`,
    coinType: 60,
    notes: '0x… EIP-55 across Ethereum, Tempo (4217), zkSync Era, Base, Arbitrum, Optimism, Polygon, Linea, BSC, Avalanche C-Chain, MegaETH, Monad, HyperEVM, Sei',
  },
  {
    id: 'stellar',
    label: 'Stellar (XLM / USDC)',
    network: 'Stellar',
    symbol: 'XLM',
    curve: 'ed25519',
    pathTemplate: `m/44'/148'/{i}'`,
    account1Path: `m/44'/148'/0'`,
    account2Path: `m/44'/148'/1'`,
    coinType: 148,
    notes: 'SLIP-0010 Ed25519 · G… public + S… StrKey seed',
  },
  {
    id: 'xrpl',
    label: 'XRPL (Ripple)',
    network: 'XRP Ledger',
    symbol: 'XRP',
    curve: 'secp256k1',
    pathTemplate: `m/44'/144'/0'/0/{i}`,
    account1Path: `m/44'/144'/0'/0/0`,
    account2Path: `m/44'/144'/0'/0/1`,
    coinType: 144,
    notes: 'r… XRPL Base58 address + raw secret key',
  },
  {
    id: 'solana',
    label: 'Solana (Mainnet)',
    network: 'Solana',
    symbol: 'SOL',
    curve: 'ed25519',
    pathTemplate: `m/44'/501'/{i}'/0'`,
    account1Path: `m/44'/501'/0'/0'`,
    account2Path: `m/44'/501'/1'/0'`,
    coinType: 501,
    notes: 'Ed25519 SLIP-0010 Base58 pubkey (matches MetaMask solana:data-account)',
  },
  {
    id: 'tron',
    label: 'TRON (Mainnet)',
    network: 'TRON',
    symbol: 'TRX',
    curve: 'secp256k1',
    pathTemplate: `m/44'/195'/0'/0/{i}`,
    account1Path: `m/44'/195'/0'/0/0`,
    account2Path: `m/44'/195'/0'/0/1`,
    coinType: 195,
    notes: 'T… Base58Check address (matches MetaMask tron:eoa)',
  },
  {
    id: 'cosmos',
    label: 'Cosmos Hub (ATOM)',
    network: 'Cosmos Hub',
    symbol: 'ATOM',
    curve: 'secp256k1',
    pathTemplate: `m/44'/118'/0'/0/{i}`,
    account1Path: `m/44'/118'/0'/0/0`,
    coinType: 118,
    notes: 'cosmos1… Bech32',
  },
  {
    id: 'osmosis',
    label: 'Osmosis (OSMO)',
    network: 'Osmosis',
    symbol: 'OSMO',
    curve: 'secp256k1',
    pathTemplate: `m/44'/118'/0'/0/{i}`,
    account1Path: `m/44'/118'/0'/0/0`,
    coinType: 118,
    notes: 'osmo1… Bech32',
  },
  {
    id: 'celestia',
    label: 'Celestia (TIA)',
    network: 'Celestia',
    symbol: 'TIA',
    curve: 'secp256k1',
    pathTemplate: `m/44'/118'/0'/0/{i}`,
    account1Path: `m/44'/118'/0'/0/0`,
    coinType: 118,
    notes: 'celestia1… Bech32',
  },
  {
    id: 'injective',
    label: 'Injective (INJ · Ethermint)',
    network: 'Injective',
    symbol: 'INJ',
    curve: 'secp256k1',
    pathTemplate: `m/44'/60'/0'/0/{i}`,
    account1Path: `m/44'/60'/0'/0/0`,
    coinType: 60,
    notes: 'inj1… Keccak-256 Ethermint Bech32',
  },
  {
    id: 'thorchain',
    label: 'THORChain (RUNE)',
    network: 'THORChain',
    symbol: 'RUNE',
    curve: 'secp256k1',
    pathTemplate: `m/44'/931'/0'/0/{i}`,
    account1Path: `m/44'/931'/0'/0/0`,
    coinType: 931,
    notes: 'thor1… Bech32',
  },
  {
    id: 'secret',
    label: 'Secret Network (SCRT)',
    network: 'Secret Network',
    symbol: 'SCRT',
    curve: 'secp256k1',
    pathTemplate: `m/44'/529'/0'/0/{i}`,
    account1Path: `m/44'/529'/0'/0/0`,
    coinType: 529,
    notes: 'secret1… Bech32',
  },
  {
    id: 'kava',
    label: 'Kava (KAVA)',
    network: 'Kava',
    symbol: 'KAVA',
    curve: 'secp256k1',
    pathTemplate: `m/44'/459'/0'/0/{i}`,
    account1Path: `m/44'/459'/0'/0/0`,
    coinType: 459,
    notes: 'kava1… Bech32',
  },
  {
    id: 'terra',
    label: 'Terra (LUNA)',
    network: 'Terra',
    symbol: 'LUNA',
    curve: 'secp256k1',
    pathTemplate: `m/44'/330'/0'/0/{i}`,
    account1Path: `m/44'/330'/0'/0/0`,
    coinType: 330,
    notes: 'terra1… Bech32',
  },
  {
    id: 'agoric',
    label: 'Agoric (BLD)',
    network: 'Agoric',
    symbol: 'BLD',
    curve: 'secp256k1',
    pathTemplate: `m/44'/564'/0'/0/{i}`,
    account1Path: `m/44'/564'/0'/0/0`,
    coinType: 564,
    notes: 'agoric1… Bech32',
  },
  {
    id: 'band',
    label: 'Band Protocol (BAND)',
    network: 'Band Protocol',
    symbol: 'BAND',
    curve: 'secp256k1',
    pathTemplate: `m/44'/494'/0'/0/{i}`,
    account1Path: `m/44'/494'/0'/0/0`,
    coinType: 494,
    notes: 'band1… Bech32',
  },
  {
    id: 'regen',
    label: 'Regen Network (REGEN)',
    network: 'Regen Network',
    symbol: 'REGEN',
    curve: 'secp256k1',
    pathTemplate: `m/44'/505'/0'/0/{i}`,
    account1Path: `m/44'/505'/0'/0/0`,
    coinType: 505,
    notes: 'regen1… Bech32',
  },
  {
    id: 'litecoin',
    label: 'Litecoin (LTC)',
    network: 'Litecoin',
    symbol: 'LTC',
    curve: 'secp256k1',
    pathTemplate: `m/84'/2'/0'/0/{i}`,
    account1Path: `m/84'/2'/0'/0/0`,
    coinType: 2,
    notes: 'Coin Type 2 · ltc1q… Native SegWit',
  },
  {
    id: 'dogecoin',
    label: 'Dogecoin (DOGE)',
    network: 'Dogecoin',
    symbol: 'DOGE',
    curve: 'secp256k1',
    pathTemplate: `m/44'/3'/0'/0/{i}`,
    account1Path: `m/44'/3'/0'/0/0`,
    coinType: 3,
    notes: 'Coin Type 3 · D… Base58Check',
  },
  {
    id: 'zcash',
    label: 'Zcash (ZEC transparent)',
    network: 'Zcash',
    symbol: 'ZEC',
    curve: 'secp256k1',
    pathTemplate: `m/44'/133'/0'/0/{i}`,
    account1Path: `m/44'/133'/0'/0/0`,
    coinType: 133,
    notes: 'Coin Type 133 · t1… Base58Check',
  },
  {
    id: 'algorand',
    label: 'Algorand (ALGO)',
    network: 'Algorand',
    symbol: 'ALGO',
    curve: 'ed25519',
    pathTemplate: `m/44'/283'/0'/{i}'`,
    account1Path: `m/44'/283'/0'/0'`,
    coinType: 283,
    notes: 'Coin Type 283 · 58-char Base32',
  },
  {
    id: 'polkadot',
    label: 'Polkadot (DOT)',
    network: 'Polkadot',
    symbol: 'DOT',
    curve: 'ed25519',
    pathTemplate: `m/44'/354'/{i}'`,
    account1Path: `m/44'/354'/0'`,
    coinType: 354,
    notes: 'Coin Type 354 · SS58 prefix 0',
  },
  {
    id: 'kusama',
    label: 'Kusama (KSM)',
    network: 'Kusama',
    symbol: 'KSM',
    curve: 'ed25519',
    pathTemplate: `m/44'/354'/{i}'`,
    account1Path: `m/44'/354'/0'`,
    coinType: 354,
    notes: 'Coin Type 354 · SS58 prefix 2',
  },
  {
    id: 'near',
    label: 'NEAR Protocol (NEAR)',
    network: 'NEAR Protocol',
    symbol: 'NEAR',
    curve: 'ed25519',
    pathTemplate: `m/44'/397'/{i}'`,
    account1Path: `m/44'/397'/0'`,
    coinType: 397,
    notes: 'Coin Type 397 · 64-hex implicit account',
  },
  {
    id: 'aptos',
    label: 'Aptos (APT)',
    network: 'Aptos',
    symbol: 'APT',
    curve: 'ed25519',
    pathTemplate: `m/44'/637'/0'/0'/{i}'`,
    account1Path: `m/44'/637'/0'/0'/0'`,
    coinType: 637,
    notes: 'Coin Type 637 · SHA3-256 auth key',
  },
  {
    id: 'sui',
    label: 'Sui (SUI)',
    network: 'Sui',
    symbol: 'SUI',
    curve: 'ed25519',
    pathTemplate: `m/44'/784'/0'/0'/{i}'`,
    account1Path: `m/44'/784'/0'/0'/0'`,
    coinType: 784,
    notes: 'Coin Type 784 · Blake2b-256 address',
  },
  {
    id: 'hedera',
    label: 'Hedera (HBAR)',
    network: 'Hedera',
    symbol: 'HBAR',
    curve: 'ed25519',
    pathTemplate: `m/44'/3030'/0'/{i}'`,
    account1Path: `m/44'/3030'/0'/0'`,
    coinType: 3030,
    notes: 'Coin Type 3030 · Ed25519 public alias',
  },
  {
    id: 'multiversx',
    label: 'MultiversX (EGLD)',
    network: 'MultiversX',
    symbol: 'EGLD',
    curve: 'ed25519',
    pathTemplate: `m/44'/508'/0'/0'/{i}'`,
    account1Path: `m/44'/508'/0'/0'/0'`,
    coinType: 508,
    notes: 'Coin Type 508 · erd1… Bech32',
  },
  {
    id: 'tezos',
    label: 'Tezos (XTZ)',
    network: 'Tezos',
    symbol: 'XTZ',
    curve: 'ed25519',
    pathTemplate: `m/44'/1729'/{i}'/0'`,
    account1Path: `m/44'/1729'/0'/0'`,
    coinType: 1729,
    notes: 'Coin Type 1729 · tz1… Blake2b-160',
  },
  {
    id: 'cardano',
    label: 'Cardano (ADA Enterprise)',
    network: 'Cardano',
    symbol: 'ADA',
    curve: 'ed25519',
    pathTemplate: `m/1852'/1815'/{i}'/0/0`,
    account1Path: `m/1852'/1815'/0'/0/0`,
    coinType: 1815,
    notes: 'Coin Type 1815 · addr1… Bech32',
  },
  {
    id: 'avalanche-c',
    label: 'Avalanche C-Chain (EVM)',
    network: 'Avalanche C-Chain',
    symbol: 'AVAX',
    curve: 'secp256k1',
    pathTemplate: `m/44'/60'/0'/0/{i}`,
    account1Path: `m/44'/60'/0'/0/0`,
    coinType: 60,
    notes: '0x… C-Chain EIP-55 (Coin Type 60)',
  },
  {
    id: 'avalanche-xp',
    label: 'Avalanche X/P-Chain (Bech32)',
    network: 'Avalanche X/P-Chain',
    symbol: 'AVAX',
    curve: 'secp256k1',
    pathTemplate: `m/44'/9005'/0'/0/{i}`,
    account1Path: `m/44'/9005'/0'/0/0`,
    coinType: 9005,
    notes: 'Coin Type 9005 · X-avax1… / P-avax1… Bech32',
  },
];
