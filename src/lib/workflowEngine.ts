import type { StellarAssetInput, StellarOperationInput } from './xdr';

export interface StellarHolding {
  asset: string;
  code: string;
  issuer: string | null;
  balance: string;
  limit?: string | null;
  sellingLiabilities?: string;
  buyingLiabilities?: string;
  authorized?: boolean;
  valueUsd?: number | null;
  kind?: 'native' | 'wrapped' | 'issued';
}

export interface StellarSigner {
  key: string;
  weight: number;
  type: string;
}

export interface StellarThresholds {
  low_threshold: number;
  med_threshold: number;
  high_threshold: number;
  master_weight?: number;
}

export interface StellarClaimableBalance {
  id: string;
  asset: string;
  amount: string;
  claimableNow?: boolean;
  valueUsd?: number | null;
  claimants: { destination: string; predicate?: Record<string, unknown> }[];
}

export interface StellarPoolPosition {
  id: string;
  type: string;
  feeBp: number;
  role: string;
  reserves: { asset: string; amount: string }[];
}

export interface StellarOffer {
  id: string;
  selling: string;
  buying: string;
  amount: string;
  price: string;
}

export interface StellarPortfolio {
  ok: boolean;
  exists: boolean;
  address?: string;
  sequence?: string;
  homeDomain?: string | null;
  sponsor?: string | null;
  sponsoring?: number;
  sponsored?: number;
  subentryCount?: number;
  holdings: StellarHolding[];
  issuedAssets: { code: string; issuer: string; holders: number; amount: string }[];
  signers: StellarSigner[];
  thresholds: StellarThresholds | null;
  claimables: StellarClaimableBalance[];
  pools: StellarPoolPosition[];
  offers: StellarOffer[];
  history?: {
    id: string;
    at: string;
    type: string;
    success: boolean;
    amount?: string;
    asset?: string;
    from?: string;
    to?: string;
    fee?: string;
    ledger?: number;
    memo?: string;
  }[];
  error?: string;
}

export interface WorkflowAnswers {
  intent: string;
  asset: string;
  speed: string;
  counterparty: string;
}

export interface WorkflowQuestion {
  id: keyof WorkflowAnswers;
  prompt: string;
  options: { id: string; label: string; detail?: string }[];
}

export interface WorkflowRoute {
  id: string;
  title: string;
  summary: string;
  note?: string;
  steps: string[];
  threshold: number;
  op: string;
  blocked: string | null;
  recommended: boolean;
}

export interface BuilderParams {
  assetKey: string;
  destination: string;
  amount: string;
  sendMax: string;
  destAmount: string;
  price: string;
  code: string;
  issuer: string;
  limit: string;
  releaseAt: string;
  reclaimAt: string;
  poolId: string;
  maxAmountA: string;
  maxAmountB: string;
  minPrice: string;
  maxPrice: string;
}

const INTENT_OPTIONS = [
  { id: 'move', label: 'Move value out', detail: 'pay someone, or turn a holding into XLM' },
  { id: 'earn', label: 'Put idle assets to work', detail: 'rest an offer, add to a pool, swap' },
  { id: 'lock', label: 'Lock funds for someone', detail: 'claimable balance, or an escrow you can reclaim' },
  { id: 'reorg', label: 'Reorganise what I hold', detail: 'open a trustline, swap, place or cancel orders' },
];

const SPEED_OPTIONS = [
  { id: 'instant', label: 'Instant', detail: 'settles in one ledger' },
  { id: 'resting', label: 'Resting', detail: 'leaves an order on the book' },
  { id: 'scheduled', label: 'Scheduled', detail: 'claimable at a later time' },
  { id: 'any', label: 'Show me everything', detail: 'no preference' },
];

const COUNTERPARTY_OPTIONS = [
  { id: 'self', label: 'My own account' },
  { id: 'other', label: 'Another Stellar address' },
  { id: 'issuer', label: 'An issuer or anchor' },
  { id: 'unsure', label: 'Not sure yet' },
];

export function extractTopHoldings(portfolio: StellarPortfolio | null) {
  return [...(portfolio?.holdings || []).filter((h) => h.code)]
    .sort((a, b) => (b.valueUsd ?? 0) - (a.valueUsd ?? 0) || Number(b.balance || 0) - Number(a.balance || 0))
    .slice(0, 4)
    .map((h) => ({
      id: h.code === 'XLM' ? 'XLM' : `${h.code}:${h.issuer}`,
      code: h.code,
      issuer: h.issuer || null,
      balance: h.balance,
    }));
}

export function buildWorkflowQuestions(portfolio: StellarPortfolio | null): WorkflowQuestion[] {
  const top = extractTopHoldings(portfolio);
  return [
    { id: 'intent', prompt: 'What should this wallet do next?', options: INTENT_OPTIONS },
    {
      id: 'asset',
      prompt: 'Which asset should it act on?',
      options: top.length
        ? top.map((h) => ({
            id: h.id,
            label: h.code,
            detail: `${h.balance} held${h.issuer ? ` · issuer ${h.issuer}` : ' · native'}`,
          }))
        : [{ id: 'XLM', label: 'XLM', detail: 'this account holds no assets yet' }],
    },
    { id: 'speed', prompt: 'How should it settle?', options: SPEED_OPTIONS },
    { id: 'counterparty', prompt: 'Who is on the other side?', options: COUNTERPARTY_OPTIONS },
  ];
}

export function evaluateAuthority(portfolio: StellarPortfolio | null, address: string) {
  const signers = portfolio?.signers || [];
  const match = signers.find((s) => s.key === address);
  const masterWeight = Number(portfolio?.thresholds?.master_weight ?? match?.weight ?? 0);
  const thresholds = {
    low: Number(portfolio?.thresholds?.low_threshold ?? 0),
    medium: Number(portfolio?.thresholds?.med_threshold ?? 0),
    high: Number(portfolio?.thresholds?.high_threshold ?? 0),
  };
  const weight = Number(match?.weight ?? masterWeight);
  return {
    weight,
    masterWeight,
    thresholds,
    signers,
    canMedium: weight >= thresholds.medium,
    canHigh: weight >= thresholds.high,
    others: signers.filter((s) => s.key !== address && Number(s.weight) > 0),
  };
}

export function parseAssetKey(key?: string): StellarAssetInput {
  if (!key || key === 'XLM') return { type: 'native' };
  const [code, issuer] = String(key).split(':');
  return { type: 'credit', code, issuer };
}

export function findHoldingForAsset(portfolio: StellarPortfolio | null, assetKey?: string) {
  if (!assetKey || assetKey === 'XLM') {
    return (portfolio?.holdings || []).find((h) => h.code === 'XLM');
  }
  const [code, issuer] = String(assetKey).split(':');
  return (portfolio?.holdings || []).find((h) => h.code === code && (!issuer || h.issuer === issuer));
}

const SCORE_MATRIX: Record<string, Record<string, number>> = {
  'instant-swap': { move: 3, earn: 2, reorg: 2, instant: 3, self: 2, any: 1 },
  'resting-offer': { earn: 3, reorg: 3, resting: 3, self: 1, any: 1 },
  'trustline-swap': { reorg: 3, move: 2, issuer: 3, instant: 1 },
  'direct-payment': { move: 3, other: 3, instant: 2, any: 1 },
  claimable: { lock: 3, move: 1, other: 2, scheduled: 2 },
  escrow: { lock: 3, scheduled: 3, other: 1 },
  'pool-liquidity': { earn: 3, reorg: 1, self: 2, any: 1 },
};

function scoreRoute(routeId: string, answers: WorkflowAnswers): number {
  const m = SCORE_MATRIX[routeId] || {};
  return (m[answers.intent] || 0) + (m[answers.speed] || 0) + (m[answers.counterparty] || 0);
}

export function computeSupportedRoutes({
  portfolio,
  address,
  answers,
}: {
  portfolio: StellarPortfolio | null;
  address: string;
  answers: WorkflowAnswers;
}): WorkflowRoute[] {
  const auth = evaluateAuthority(portfolio, address);
  const exists = !!portfolio?.exists;
  const assetKey = answers.asset || 'XLM';
  const parsed = parseAssetKey(assetKey);
  const holding = findHoldingForAsset(portfolio, assetKey);
  const balance = holding?.balance ?? '0';
  const threshold = auth.thresholds.medium;

  const weightBlock =
    auth.weight >= threshold
      ? null
      : `this key carries weight ${auth.weight}; the ledger needs ${threshold}${
          auth.others.length ? ` — ${auth.others.length} other signer(s) must also sign` : ''
        }`;
  const unfundedBlock = exists ? null : 'this account has no ledger entry yet — fund it before it can sign anything';

  const codeLabel = parsed.type === 'native' ? 'XLM' : parsed.type === 'credit' ? parsed.code : 'LP';

  const routes: Omit<WorkflowRoute, 'recommended'>[] = [
    {
      id: 'instant-swap',
      title: 'Instant DEX swap',
      summary:
        'One strict-send path payment that crosses the Stellar DEX and settles in a single ledger — no resting order, no partial fill.',
      steps: [
        'pathPaymentStrictSend',
        `send ${codeLabel}`,
        'destination = your own account',
        'dest asset = XLM',
        "path hops taken from Horizon's strict-send quote",
      ],
      threshold,
      op: 'convert',
      blocked:
        unfundedBlock ||
        weightBlock ||
        (parsed.type === 'native' ? 'pick an issued asset — XLM has nothing to swap into' : null) ||
        (Number(balance) <= 0 ? `this account holds no ${codeLabel} to swap` : null),
    },
    {
      id: 'resting-offer',
      title: 'Resting sell offer',
      summary:
        'Place a sell offer on the order book. Whatever fills does so at your price; the remainder stays open until you cancel it.',
      steps: [
        'manageSellOffer',
        `selling ${codeLabel}`,
        'buying XLM',
        'amount and price are yours to set',
        'offer id 0 creates a new order',
      ],
      threshold,
      op: 'offer',
      blocked:
        unfundedBlock ||
        weightBlock ||
        (parsed.type === 'native' ? 'pick an issued asset to sell against XLM' : null) ||
        (Number(balance) <= 0 ? `this account holds no ${codeLabel} to sell` : null),
    },
    {
      id: 'trustline-swap',
      title: 'Trustline, then swap',
      summary:
        'Two operations in one envelope: open the trustline the account is missing, then buy the asset with XLM. Nothing is signed twice.',
      steps: [
        'changeTrust — open a trustline for the asset',
        'pathPaymentStrictSend — XLM → that asset, to yourself',
        'both operations ride in the same transaction',
      ],
      threshold,
      op: 'trustline',
      blocked:
        unfundedBlock ||
        weightBlock ||
        (parsed.type === 'native' ? 'pick the issued asset you want to receive' : null) ||
        (holding ? `this account already holds a trustline for ${codeLabel} — the instant swap does the same job in one operation` : null),
    },
    {
      id: 'direct-payment',
      title: 'Direct payment',
      summary: 'A plain payment of an asset you already hold. The recipient needs a trustline for anything that is not XLM.',
      steps: ['payment', `asset = ${codeLabel}`, 'amount = your choice', 'destination = any G address'],
      threshold,
      op: 'payment',
      blocked: unfundedBlock || weightBlock || (Number(balance) <= 0 ? 'this account holds none of the chosen asset' : null),
    },
    {
      id: 'claimable',
      title: 'Claimable balance',
      summary:
        'Locks an amount that only the named claimant can take. It sits on the ledger until claimed, and never expires on its own.',
      steps: [
        'createClaimableBalance',
        'claimant = the recipient, unconditional predicate',
        'asset and amount come from your balance',
        'the claimant claims with claimClaimableBalance',
      ],
      threshold,
      op: 'claimable',
      blocked: unfundedBlock || weightBlock || (Number(balance) <= 0 ? 'this account holds none of the chosen asset' : null),
    },
    {
      id: 'escrow',
      title: 'Escrow you can reclaim',
      summary:
        'A claimable balance with two time predicates: the recipient can only claim after the release time, and you can take it back until the reclaim time.',
      steps: [
        'createClaimableBalance',
        'claimant 1 = recipient · predicate NOT(before release time)',
        'claimant 2 = you · predicate before reclaim time',
        'whoever moves first inside their window wins',
      ],
      threshold,
      op: 'escrow',
      blocked: unfundedBlock || weightBlock || (Number(balance) <= 0 ? 'this account holds none of the chosen asset' : null),
    },
    {
      id: 'pool-liquidity',
      title: 'Add liquidity to a pool',
      summary:
        "Stellar liquidity pools supply liquidity — they do not lend. There is no borrowing primitive on the ledger, so the route a pool genuinely supports is a deposit that earns the pool's trading fee.",
      note: 'Pools are automated market makers: you deposit both assets and receive pool shares. Borrowing against them is not something Stellar offers.',
      steps: [
        'changeTrust — trustline for the pool shares',
        'liquidityPoolDeposit — both reserves in ratio',
        'pool shares track your slice of the reserves',
      ],
      threshold,
      op: 'pool',
      blocked:
        unfundedBlock ||
        weightBlock ||
        (portfolio?.pools?.length
          ? null
          : 'this account holds no pool position yet — the ledger only lets you deposit into a pool that exists, and none is attached to this address'),
    },
  ];

  return routes
    .map((r) => ({ ...r, recommended: scoreRoute(r.id, answers) >= 3 }))
    .sort((a, b) => Number(b.recommended) - Number(a.recommended));
}

export function getInitialBuilderParams(
  _routeId: string,
  {
    portfolio,
    address,
    answers,
  }: { portfolio: StellarPortfolio | null; address: string; answers: WorkflowAnswers },
): BuilderParams {
  const assetKey = answers.asset || 'XLM';
  const parsed = parseAssetKey(assetKey);
  const holding = findHoldingForAsset(portfolio, assetKey);
  const pool = portfolio?.pools?.[0];
  const nowPlus1h = new Date(Date.now() + 3600_000).toISOString().slice(0, 16);
  const nowPlus24h = new Date(Date.now() + 86400_000).toISOString().slice(0, 16);

  return {
    assetKey,
    destination: address || '',
    amount: holding?.balance && holding.code !== 'XLM' ? String(holding.balance) : '1',
    sendMax: holding?.balance ? String(holding.balance) : '1',
    destAmount: '0.1',
    price: '1',
    code: parsed.type === 'credit' ? parsed.code : 'USDC',
    issuer: parsed.type === 'credit' ? parsed.issuer : 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
    limit: '',
    releaseAt: nowPlus1h,
    reclaimAt: nowPlus24h,
    poolId: pool?.id || '',
    maxAmountA: '10',
    maxAmountB: '10',
    minPrice: '0.0000001',
    maxPrice: '10000000',
  };
}

const toEpoch = (dt: string) => (dt ? Math.floor(new Date(dt).getTime() / 1000) : Math.floor(Date.now() / 1000) + 3600);

export function buildOperationsForRoute(
  routeId: string,
  params: BuilderParams,
  context: { address: string },
): StellarOperationInput[] {
  const asset = parseAssetKey(params.assetKey);
  const native: StellarAssetInput = { type: 'native' };
  const selfAddr = context.address;

  switch (routeId) {
    case 'instant-swap':
      return [
        {
          type: 'pathPaymentStrictSend',
          sendAsset: asset,
          sendMax: params.sendMax || '1',
          destination: params.destination || selfAddr,
          destAsset: native,
          destAmount: params.destAmount || '0.1',
          path: [],
        },
      ];
    case 'resting-offer':
      return [
        {
          type: 'manageSellOffer',
          selling: asset,
          buying: native,
          amount: params.amount || '1',
          price: params.price || '1',
          offerId: 0,
        },
      ];
    case 'trustline-swap':
      return [
        {
          type: 'changeTrust',
          asset: { type: 'credit', code: params.code || 'USDC', issuer: params.issuer },
          limit: params.limit || undefined,
        },
        {
          type: 'pathPaymentStrictSend',
          sendAsset: native,
          sendMax: params.sendMax || '10',
          destination: params.destination || selfAddr,
          destAsset: { type: 'credit', code: params.code || 'USDC', issuer: params.issuer },
          destAmount: params.destAmount || '1',
          path: [],
        },
      ];
    case 'direct-payment':
      return [
        {
          type: 'payment',
          destination: params.destination || selfAddr,
          asset,
          amount: params.amount || '1',
        },
      ];
    case 'claimable':
      return [
        {
          type: 'createClaimableBalance',
          asset,
          amount: params.amount || '1',
          claimants: [{ destination: params.destination || selfAddr, predicate: { type: 'unconditional' } }],
        },
      ];
    case 'escrow':
      return [
        {
          type: 'createClaimableBalance',
          asset,
          amount: params.amount || '1',
          claimants: [
            {
              destination: params.destination || selfAddr,
              predicate: { type: 'not', predicate: { type: 'beforeAbsoluteTime', epoch: toEpoch(params.releaseAt) } },
            },
            {
              destination: selfAddr,
              predicate: { type: 'beforeAbsoluteTime', epoch: toEpoch(params.reclaimAt) },
            },
          ],
        },
      ];
    case 'pool-liquidity':
      return [
        {
          type: 'changeTrust',
          asset: { type: 'poolShare', poolId: params.poolId },
          limit: params.limit || undefined,
        },
        {
          type: 'liquidityPoolDeposit',
          poolId: params.poolId,
          maxAmountA: params.maxAmountA || '1',
          maxAmountB: params.maxAmountB || '1',
          minPrice: params.minPrice || '0.0000001',
          maxPrice: params.maxPrice || '10000000',
        },
      ];
    default:
      return [];
  }
}

export function formatOperationSummary(op: StellarOperationInput): string {
  switch (op.type) {
    case 'payment':
      return `pay ${op.amount} ${op.asset.type === 'native' ? 'XLM' : op.asset.type === 'credit' ? op.asset.code : 'LP'} → ${op.destination.slice(0, 8)}…`;
    case 'pathPaymentStrictSend':
      return `swap ${op.sendMax} ${op.sendAsset.type === 'native' ? 'XLM' : op.sendAsset.type === 'credit' ? op.sendAsset.code : 'LP'} → min ${op.destAmount} ${op.destAsset.type === 'native' ? 'XLM' : op.destAsset.type === 'credit' ? op.destAsset.code : 'LP'}`;
    case 'manageSellOffer':
      return `sell ${op.amount} ${op.selling.type === 'native' ? 'XLM' : op.selling.type === 'credit' ? op.selling.code : 'LP'} @ ${op.price}`;
    case 'changeTrust':
      return `trustline ${op.asset.type === 'credit' ? `${op.asset.code}:${op.asset.issuer.slice(0, 6)}…` : op.asset.type === 'poolShare' ? `pool ${op.asset.poolId.slice(0, 8)}…` : 'native'}${op.limit === '0' ? ' (close)' : ''}`;
    case 'createClaimableBalance':
      return `lock ${op.amount} ${op.asset.type === 'native' ? 'XLM' : op.asset.type === 'credit' ? op.asset.code : 'LP'} for ${op.claimants.length} claimant(s)`;
    case 'claimClaimableBalance':
      return `claim balance ${op.balanceId.slice(0, 12)}…`;
    case 'liquidityPoolDeposit':
      return `deposit up to ${op.maxAmountA} / ${op.maxAmountB} into pool ${op.poolId.slice(0, 8)}…`;
    case 'accountMerge':
      return `merge account into ${op.destination.slice(0, 8)}…`;
    case 'setOptions':
      return `set options${op.homeDomain ? ` · domain ${op.homeDomain}` : ''}${op.signer ? ` · signer ${op.signer.key.slice(0, 6)}…` : ''}`;
    default:
      return op.type;
  }
}

export interface StagedTxTemplate {
  id: string;
  chainModel: 'bitcoin' | 'evm' | 'xrpl' | 'stellar';
  templateName: string;
  summary: string;
  humanReadableImpact: string;
  fields: Record<string, string | number | string[]>;
  selfHealSuggestions?: { label: string; patch: Record<string, string | number> }[];
}

/**
 * Self-healing diagnostics for preflight or broadcast errors across Bitcoin, EVM, XRPL, Stellar
 */
export function diagnoseAndSelfHeal(
  errorMsg: string,
  currentFields: Record<string, string | number | string[]>,
): { diagnosis: string; healLabel: string; patch: Record<string, string | number> } | null {
  const lower = errorMsg.toLowerCase();
  if (lower.includes('tx_bad_seq') || lower.includes('nonce too low') || lower.includes('tefpast_seq')) {
    const seq = Number(currentFields.sequence ?? currentFields.nonce ?? 0);
    return {
      diagnosis: 'Account sequence / nonce is behind the live ledger state.',
      healLabel: 'Sync sequence/nonce (+1) & re-stage',
      patch: currentFields.nonce !== undefined ? { nonce: seq + 1 } : { sequence: seq + 1 },
    };
  }
  if (lower.includes('insufficient_fee') || lower.includes('underpriced') || lower.includes('fee')) {
    const fee = Number(currentFields.fee ?? currentFields.maxFeePerGas ?? currentFields.feeRateSatVb ?? 100);
    const bumped = Math.max(fee + 1, Math.ceil(fee * 1.25));
    return {
      diagnosis: 'Network fee or gas bid is below current mempool threshold.',
      healLabel: `Bump fee by 25% (${bumped}) & re-stage`,
      patch:
        currentFields.maxFeePerGas !== undefined
          ? { maxFeePerGas: bumped }
          : currentFields.feeRateSatVb !== undefined
            ? { feeRateSatVb: bumped }
            : { fee: bumped },
    };
  }
  if (lower.includes('op_no_trust') || lower.includes('no_line')) {
    return {
      diagnosis: 'Destination or source account lacks an open trustline for this issued asset.',
      healLabel: 'Switch to ChangeTrust / TrustSet template',
      patch: { actionType: 'changeTrust', limit: '1000000' },
    };
  }
  if (lower.includes('underfunded') || lower.includes('dust')) {
    const amt = Number(currentFields.amount ?? 0);
    const adjusted = Math.max(0, Number((amt * 0.95).toFixed(6)));
    return {
      diagnosis: 'Output amount leaves insufficient balance for base reserve or miner/ledger fee.',
      healLabel: `Adjust output to ${adjusted} leaving fee buffer`,
      patch: { amount: String(adjusted) },
    };
  }
  return null;
}
