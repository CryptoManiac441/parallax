import { sha256, sha512_256 } from '@noble/hashes/sha2.js';
import { base32nopad, base58, base58xrp, bech32, bech32m, createBase58check } from '@scure/base';
import { isValidStellarAddress, decodeStrKey } from './crypto';

const base58check = createBase58check(sha256);

export type ChainFamily =
  | 'stellar'
  | 'bitcoin'
  | 'evm'
  | 'xrpl'
  | 'solana'
  | 'tron'
  | 'algorand'
  | 'cardano'
  | 'unknown';

export interface AddressDetectionResult {
  address: string;
  valid: boolean;
  family: ChainFamily;
  networkId: string;
  networkLabel: string;
  format: string;
  checksumVerified: boolean;
  reason?: string;
}

export interface ParsedTransferIntent {
  amount: string;
  requestedAsset: string;
  requestedFamily: ChainFamily;
  destination: string;
}

export interface StellarTrustlineMatch {
  code: string;
  issuer: string | null;
  balance: string;
  authorized: boolean;
}

export interface LiveAccountDiagnostic {
  family: ChainFamily;
  exists: boolean;
  nativeBalance?: string;
  nativeSymbol?: string;
  homeDomain?: string | null;
  sequence?: string | number;
  utxoCount?: number;
  feeEstimate?: string;
  matchingHoldings?: StellarTrustlineMatch[];
  allHoldings?: StellarTrustlineMatch[];
  error?: string | null;
}

export interface WizardResolutionOption {
  id: string;
  recommended: boolean;
  title: string;
  summary: string;
  actionType: 'stage-stellar' | 'stage-bitcoin' | 'stage-evm' | 'stage-xrpl' | 'fix-destination' | 'load-signer';
  chainModel: 'stellar' | 'bitcoin' | 'evm' | 'xrpl';
  assetCode: string;
  assetIssuer?: string | null;
  canBroadcastLive: boolean;
  steps: string[];
}

export interface TransferWizardEvaluation {
  verdict: 'ready' | 'mismatch' | 'invalid-address' | 'incomplete';
  headline: string;
  explanation: string;
  blockers: string[];
  options: WizardResolutionOption[];
}

const ASSET_ALIASES: Record<string, { asset: string; family: ChainFamily }> = {
  btc: { asset: 'BTC', family: 'bitcoin' },
  bitcoin: { asset: 'BTC', family: 'bitcoin' },
  sats: { asset: 'BTC', family: 'bitcoin' },
  satoshi: { asset: 'BTC', family: 'bitcoin' },
  satoshis: { asset: 'BTC', family: 'bitcoin' },
  xlm: { asset: 'XLM', family: 'stellar' },
  stellar: { asset: 'XLM', family: 'stellar' },
  lumens: { asset: 'XLM', family: 'stellar' },
  eth: { asset: 'ETH', family: 'evm' },
  ethereum: { asset: 'ETH', family: 'evm' },
  ether: { asset: 'ETH', family: 'evm' },
  usdc: { asset: 'USDC', family: 'unknown' },
  xrp: { asset: 'XRP', family: 'xrpl' },
  ripple: { asset: 'XRP', family: 'xrpl' },
  xrpl: { asset: 'XRP', family: 'xrpl' },
  sol: { asset: 'SOL', family: 'solana' },
  solana: { asset: 'SOL', family: 'solana' },
  trx: { asset: 'TRX', family: 'tron' },
  tron: { asset: 'TRX', family: 'tron' },
  ada: { asset: 'ADA', family: 'cardano' },
  cardano: { asset: 'ADA', family: 'cardano' },
  algo: { asset: 'ALGO', family: 'algorand' },
  algorand: { asset: 'ALGO', family: 'algorand' },
};

export function normalizeRequestedAsset(rawAsset: string, preferredFamily?: ChainFamily): {
  asset: string;
  family: ChainFamily;
} {
  const key = rawAsset.trim().toLowerCase();
  if (!key) {
    return { asset: 'BTC', family: preferredFamily || 'bitcoin' };
  }
  const hit = ASSET_ALIASES[key];
  if (hit) {
    if (hit.family === 'unknown' && preferredFamily && preferredFamily !== 'unknown') {
      return { asset: hit.asset, family: preferredFamily };
    }
    return hit;
  }
  return {
    asset: rawAsset.trim().toUpperCase(),
    family: preferredFamily && preferredFamily !== 'unknown' ? preferredFamily : 'unknown',
  };
}

export function detectAddressNetwork(rawAddress: string): AddressDetectionResult {
  const address = rawAddress.trim();
  if (!address) {
    return {
      address: '',
      valid: false,
      family: 'unknown',
      networkId: 'unknown',
      networkLabel: 'No destination provided',
      format: 'Empty',
      checksumVerified: false,
      reason: 'Enter a recipient address to identify its network and format.',
    };
  }

  // 1. Stellar G... (Ed25519 public key) & M... (muxed account)
  if (/^G[A-Z2-7]{55}$/i.test(address)) {
    const upper = address.toUpperCase();
    const valid = isValidStellarAddress(upper);
    return {
      address: upper,
      valid,
      family: 'stellar',
      networkId: 'stellar',
      networkLabel: 'Stellar Public Network',
      format: 'Stellar StrKey Ed25519 (G...)',
      checksumVerified: valid,
      reason: valid ? undefined : 'Stellar G... address failed CRC16-XMODEM checksum verification.',
    };
  }
  if (/^M[A-Z2-7]{68}$/i.test(address)) {
    const decoded = decodeStrKey(address.toUpperCase());
    const valid = Boolean(decoded && decoded.version === 12 << 3);
    return {
      address: address.toUpperCase(),
      valid,
      family: 'stellar',
      networkId: 'stellar',
      networkLabel: 'Stellar Public Network',
      format: 'Stellar Muxed Account (M...)',
      checksumVerified: valid,
      reason: valid ? undefined : 'Stellar M... muxed address failed StrKey checksum.',
    };
  }

  // 2. Bitcoin Bech32 / Bech32m (bc1q... / bc1p...)
  if (/^bc1[a-z0-9]{11,87}$/i.test(address)) {
    const lower = address.toLowerCase();
    try {
      const dec = lower.startsWith('bc1p') ? bech32m.decode(lower as `${string}1${string}`) : bech32.decode(lower as `${string}1${string}`);
      if (dec.prefix === 'bc' && dec.words.length > 0) {
        const witnessVer = dec.words[0];
        return {
          address: lower,
          valid: true,
          family: 'bitcoin',
          networkId: 'bitcoin',
          networkLabel: 'Bitcoin Mainnet',
          format: witnessVer === 0 ? 'Bech32 Native SegWit (bc1q...)' : `Bech32m Taproot v${witnessVer} (bc1p...)`,
          checksumVerified: true,
        };
      }
    } catch {
      return {
        address,
        valid: false,
        family: 'bitcoin',
        networkId: 'bitcoin',
        networkLabel: 'Bitcoin Mainnet',
        format: 'Malformed Bech32 address',
        checksumVerified: false,
        reason: 'Address looks like Bitcoin Bech32 (bc1...) but failed Bech32/Bech32m checksum.',
      };
    }
  }

  // 3. Bitcoin Legacy (1...) / Nested SegWit (3...)
  if (/^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(address)) {
    try {
      const payload = base58check.decode(address);
      if (payload.length === 21 && (payload[0] === 0x00 || payload[0] === 0x05)) {
        return {
          address,
          valid: true,
          family: 'bitcoin',
          networkId: 'bitcoin',
          networkLabel: 'Bitcoin Mainnet',
          format: payload[0] === 0x00 ? 'Base58Check Legacy P2PKH (1...)' : 'Base58Check P2SH (3...)',
          checksumVerified: true,
        };
      }
    } catch {
      return {
        address,
        valid: false,
        family: 'bitcoin',
        networkId: 'bitcoin',
        networkLabel: 'Bitcoin Mainnet',
        format: 'Malformed Base58Check address',
        checksumVerified: false,
        reason: 'Address starts with 1 or 3 but failed Bitcoin Base58Check double-SHA256 checksum.',
      };
    }
  }

  // 4. EVM 0x...
  if (/^0x[0-9a-fA-F]{40}$/.test(address)) {
    return {
      address,
      valid: true,
      family: 'evm',
      networkId: 'ethereum',
      networkLabel: 'EVM Mainnet (Ethereum / L2s)',
      format: '20-byte Hex Address (0x...)',
      checksumVerified: false,
    };
  }

  // 5. XRPL r...
  if (/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(address)) {
    try {
      const raw = base58xrp.decode(address);
      if (raw.length === 25 && raw[0] === 0x00) {
        const body = raw.subarray(0, 21);
        const cksum = sha256(sha256(body)).subarray(0, 4);
        const valid = cksum.every((b, idx) => b === raw[21 + idx]);
        return {
          address,
          valid,
          family: 'xrpl',
          networkId: 'xrpl',
          networkLabel: 'XRP Ledger Mainnet',
          format: 'XRPL Classic Account (r...)',
          checksumVerified: valid,
          reason: valid ? undefined : 'XRPL r... address failed double-SHA256 checksum.',
        };
      }
    } catch {
      // fall through
    }
  }

  // 6. TRON T...
  if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(address)) {
    try {
      const raw = base58check.decode(address);
      if (raw.length === 21 && raw[0] === 0x41) {
        return {
          address,
          valid: true,
          family: 'tron',
          networkId: 'tron',
          networkLabel: 'TRON Mainnet',
          format: 'TRON Base58Check (T...)',
          checksumVerified: true,
        };
      }
    } catch {
      // fall through
    }
  }

  // 7. Algorand 58-char Base32
  if (/^[A-Z2-7]{58}$/.test(address)) {
    try {
      const raw = base32nopad.decode(address);
      if (raw.length === 36) {
        const pub = raw.subarray(0, 32);
        const expected = sha512_256(pub).subarray(28, 32);
        const valid = expected.every((b, idx) => b === raw[32 + idx]);
        return {
          address,
          valid,
          family: 'algorand',
          networkId: 'algorand',
          networkLabel: 'Algorand Mainnet',
          format: 'Algorand Base32 (SHA-512/256 checksum)',
          checksumVerified: valid,
          reason: valid ? undefined : 'Algorand address failed SHA-512/256 checksum.',
        };
      }
    } catch {
      // fall through
    }
  }

  // 8. Cardano Bech32 addr1...
  if (/^addr1[a-z0-9]{20,110}$/.test(address)) {
    return {
      address,
      valid: true,
      family: 'cardano',
      networkId: 'cardano',
      networkLabel: 'Cardano Mainnet',
      format: 'Cardano Bech32 (addr1...)',
      checksumVerified: false,
    };
  }

  // 9. Solana Base58 32-byte public key
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(address)) {
    try {
      const raw = base58.decode(address);
      if (raw.length === 32) {
        return {
          address,
          valid: true,
          family: 'solana',
          networkId: 'solana',
          networkLabel: 'Solana Mainnet',
          format: 'Solana Base58 Ed25519',
          checksumVerified: false,
        };
      }
    } catch {
      // fall through
    }
  }

  return {
    address,
    valid: false,
    family: 'unknown',
    networkId: 'unknown',
    networkLabel: 'Unrecognized Network',
    format: 'Unknown format',
    checksumVerified: false,
    reason: 'Does not match Stellar (G…), Bitcoin (bc1…/1…/3…), EVM (0x…), XRPL (r…), or Solana formats.',
  };
}

export function parseTransferIntent(rawText: string): ParsedTransferIntent {
  const text = rawText.trim();
  const amountMatch = text.match(/\b(\d+(?:\.\d+)?)\b/);
  const amount = amountMatch ? amountMatch[1] : '1';

  const addrPatterns = [
    /\bG[A-Z2-7]{55}\b/i,
    /\bM[A-Z2-7]{68}\b/i,
    /\bbc1[a-z0-9]{11,87}\b/i,
    /\b0x[0-9a-fA-F]{40}\b/,
    /\br[1-9A-HJ-NP-Za-km-z]{24,34}\b/,
    /\b[13][1-9A-HJ-NP-Za-km-z]{25,34}\b/,
    /\bT[1-9A-HJ-NP-Za-km-z]{33}\b/,
    /\baddr1[a-z0-9]{20,110}\b/,
    /\b[A-Z2-7]{58}\b/,
    /\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/,
  ];

  let destination = '';
  for (const re of addrPatterns) {
    const match = text.match(re);
    if (match) {
      destination = match[0];
      break;
    }
  }

  let requestedAsset = 'BTC';
  let requestedFamily: ChainFamily = 'unknown';

  const lowerWords = text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  for (const w of lowerWords) {
    if (ASSET_ALIASES[w]) {
      requestedAsset = ASSET_ALIASES[w].asset;
      requestedFamily = ASSET_ALIASES[w].family;
      break;
    }
  }

  if (requestedFamily === 'unknown' && destination) {
    const det = detectAddressNetwork(destination);
    if (det.valid) {
      requestedFamily = det.family;
      if (requestedAsset === 'BTC' && det.family === 'stellar' && !/\b(btc|bitcoin)\b/i.test(text)) {
        requestedAsset = 'XLM';
      } else if (requestedAsset === 'BTC' && det.family === 'evm' && !/\b(btc|bitcoin)\b/i.test(text)) {
        requestedAsset = 'ETH';
      } else if (requestedAsset === 'BTC' && det.family === 'xrpl' && !/\b(btc|bitcoin)\b/i.test(text)) {
        requestedAsset = 'XRP';
      }
    }
  }

  return {
    amount,
    requestedAsset,
    requestedFamily,
    destination,
  };
}

export function evaluateTransferPlan({
  requestedAsset,
  requestedFamily,
  amount,
  detected,
  liveAccount,
  hasFundedSigner = false,
}: {
  requestedAsset: string;
  requestedFamily: ChainFamily;
  amount: string;
  detected: AddressDetectionResult;
  liveAccount: LiveAccountDiagnostic | null;
  hasFundedSigner?: boolean;
}): TransferWizardEvaluation {
  const cleanAsset = requestedAsset.trim().toUpperCase() || 'BTC';
  const cleanAmount = amount.trim() || '1';
  const blockers: string[] = [];
  const options: WizardResolutionOption[] = [];

  if (!detected.address) {
    return {
      verdict: 'incomplete',
      headline: 'Enter a destination address to diagnose the transfer',
      explanation: 'Paste the recipient address (and desired asset/amount) so the wizard can inspect its checksum and live ledger state.',
      blockers: ['Missing recipient address'],
      options: [],
    };
  }

  if (!detected.valid) {
    return {
      verdict: 'invalid-address',
      headline: `Invalid ${detected.networkLabel !== 'Unrecognized Network' ? detected.networkLabel : 'destination'} address`,
      explanation: detected.reason || 'The recipient address failed format or checksum verification.',
      blockers: [detected.reason || 'Address checksum/format check failed'],
      options: [
        {
          id: 'fix-destination',
          recommended: true,
          title: 'Correct destination address format',
          summary: 'Verify the full address copy without extra whitespace or missing characters and re-run diagnostics.',
          actionType: 'fix-destination',
          chainModel: requestedFamily === 'bitcoin' ? 'bitcoin' : requestedFamily === 'evm' ? 'evm' : requestedFamily === 'xrpl' ? 'xrpl' : 'stellar',
          assetCode: cleanAsset,
          canBroadcastLive: false,
          steps: [
            'Copy the exact address from the recipient wallet.',
            'Re-run Analyze Transfer to confirm checksum validity.',
          ],
        },
      ],
    };
  }

  // Case A: Cross-chain mismatch (e.g., user asked to send BTC on Bitcoin to a Stellar G... address)
  const isStellarCrossAsset =
    detected.family === 'stellar' &&
    requestedFamily !== 'stellar' &&
    requestedFamily !== 'unknown';

  if (isStellarCrossAsset) {
    blockers.push(
      `Network mismatch: ${cleanAsset} (${requestedFamily.toUpperCase()}) cannot be sent directly on-chain to a ${detected.networkLabel} address (${detected.format}).`,
    );

    const matchingTrustlines = (liveAccount?.matchingHoldings || []).filter(
      (h) => h.code.toUpperCase() === cleanAsset && h.authorized,
    );
    const wrappedVariants = (liveAccount?.allHoldings || []).filter(
      (h) => h.code.toUpperCase().startsWith(cleanAsset) && h.code.toUpperCase() !== cleanAsset && h.authorized,
    );

    if (matchingTrustlines.length > 0) {
      const primaryIssuer = matchingTrustlines[0].issuer;
      options.push({
        id: 'stellar-anchored-asset',
        recommended: true,
        title: `Send ${cleanAmount} ${cleanAsset} as a Stellar-Anchored Asset`,
        summary: `Horizon confirmed ${detected.address.slice(0, 8)}…${detected.address.slice(-6)} already holds ${matchingTrustlines.length} authorized ${cleanAsset} trustline(s)${liveAccount?.homeDomain ? ` (${liveAccount.homeDomain})` : ''}. Stellar Horizon broadcast is supported live once you load a funded Stellar sender secret.`,
        actionType: 'stage-stellar',
        chainModel: 'stellar',
        assetCode: cleanAsset,
        assetIssuer: primaryIssuer,
        canBroadcastLive: true,
        steps: [
          `Select one of the recipient's ${matchingTrustlines.length} authorized ${cleanAsset} issuer(s).`,
          'Load a funded Stellar S… seed (or BIP-39 phrase) holding that issued asset and XLM for fees.',
          'Run Horizon preflight, inspect the signed XDR, and approve submission in the confirmation modal.',
        ],
      });
    } else if (wrappedVariants.length > 0) {
      options.push({
        id: 'stellar-wrapped-variant',
        recommended: true,
        title: `Send ${cleanAmount} ${wrappedVariants[0].code} on Stellar`,
        summary: `Recipient holds an authorized ${wrappedVariants[0].code} trustline on Stellar (issuer ${wrappedVariants[0].issuer || 'unknown'}).`,
        actionType: 'stage-stellar',
        chainModel: 'stellar',
        assetCode: wrappedVariants[0].code,
        assetIssuer: wrappedVariants[0].issuer,
        canBroadcastLive: true,
        steps: [
          `Confirm the recipient expects ${wrappedVariants[0].code} on Stellar.`,
          'Load a funded Stellar signer and run Horizon preflight before approving.',
        ],
      });
    }

    if (requestedFamily === 'bitcoin') {
      options.push({
        id: 'fix-to-native-btc',
        recommended: matchingTrustlines.length === 0,
        title: 'Switch Recipient to a Native Bitcoin Mainnet Address',
        summary: 'If you intend to send Layer-1 Bitcoin (BTC), ask the recipient for a bc1…, 1…, or 3… address. Note: Bitcoin in Parallax currently stages live UTXOs & fees for review and requires an external signer/wallet to broadcast raw BTC transactions.',
        actionType: 'fix-destination',
        chainModel: 'bitcoin',
        assetCode: 'BTC',
        canBroadcastLive: false,
        steps: [
          'Replace the Stellar G… address with a Bitcoin mainnet address (bc1q…, 1…, or 3…).',
          'Query live UTXOs & sat/vB fee estimates via Blockstream.',
          'Export/sign the staged UTXO payload externally (native BTC raw-tx broadcast is not wired in-app).',
        ],
      });
    }

    if (liveAccount?.exists) {
      options.push({
        id: 'stellar-xlm-alt',
        recommended: false,
        title: `Send Native XLM to ${detected.address.slice(0, 6)}… instead`,
        summary: `Recipient Stellar account is active (${liveAccount.nativeBalance || '0'} XLM) and accepts native XLM payments without an issuer trustline.`,
        actionType: 'stage-stellar',
        chainModel: 'stellar',
        assetCode: 'XLM',
        assetIssuer: null,
        canBroadcastLive: true,
        steps: [
          'Load a funded Stellar sender secret key in-tab.',
          'Run Horizon preflight and approve the XLM payment XDR.',
        ],
      });
    }

    return {
      verdict: 'mismatch',
      headline: `Cannot send native ${cleanAsset} (${requestedFamily.toUpperCase()}) to a ${detected.networkLabel} address`,
      explanation:
        matchingTrustlines.length > 0
          ? `${detected.address} is a valid ${detected.format} account on ${detected.networkLabel}, not a ${requestedFamily.toUpperCase()} L1 address. However, live Horizon data shows it already has ${matchingTrustlines.length} authorized ${cleanAsset} trustline(s) ready to receive Stellar-anchored ${cleanAsset}.`
          : `${detected.address} is a valid ${detected.format} account on ${detected.networkLabel}, so a ${requestedFamily.toUpperCase()} Layer-1 transaction cannot target it directly.`,
      blockers,
      options,
    };
  }

  // Case B: Any other cross-family mismatch (e.g. XLM -> 0x..., ETH -> bc1..., BTC -> 0x...)
  if (requestedFamily !== 'unknown' && detected.family !== requestedFamily) {
    blockers.push(
      `Network mismatch: ${cleanAsset} belongs to ${requestedFamily.toUpperCase()}, whereas ${detected.address} is a ${detected.networkLabel} address (${detected.format}).`,
    );
    const matchingChainModel: 'bitcoin' | 'evm' | 'xrpl' | 'stellar' =
      detected.family === 'bitcoin' || detected.family === 'evm' || detected.family === 'xrpl' || detected.family === 'stellar'
        ? detected.family
        : 'evm';

    options.push({
      id: 'align-to-detected-network',
      recommended: true,
      title: `Switch transfer to ${detected.networkLabel}`,
      summary: `Keep the destination address and stage a ${detected.networkLabel} payload, or switch the destination to a ${requestedFamily.toUpperCase()} address.`,
      actionType:
        matchingChainModel === 'stellar'
          ? 'stage-stellar'
          : matchingChainModel === 'bitcoin'
            ? 'stage-bitcoin'
            : matchingChainModel === 'xrpl'
              ? 'stage-xrpl'
              : 'stage-evm',
      chainModel: matchingChainModel,
      assetCode: detected.family === 'stellar' ? 'XLM' : detected.family === 'evm' ? 'ETH' : detected.family === 'xrpl' ? 'XRP' : 'BTC',
      canBroadcastLive: matchingChainModel === 'stellar',
      steps: [
        `Confirm whether the recipient expects funds on ${detected.networkLabel} or ${requestedFamily.toUpperCase()}.`,
        'Stage the transaction for live network preflight before signing.',
      ],
    });

    return {
      verdict: 'mismatch',
      headline: `Asset (${cleanAsset}) and destination (${detected.networkLabel}) are on different blockchains`,
      explanation: `Sending ${cleanAsset} directly to ${detected.address} would fail or risk routing to the wrong chain. Choose a matching destination address or switch to the destination's native network.`,
      blockers,
      options,
    };
  }

  // Case C: Families match (or multi-chain asset like USDC matched to Stellar/EVM)
  if (!hasFundedSigner) {
    blockers.push('No funded private key or S… seed is currently loaded in this browser tab to sign and execute.');
  }

  if (detected.family === 'stellar') {
    if (liveAccount && !liveAccount.exists) {
      blockers.push('Destination Stellar account is not yet funded on mainnet (minimum 1 XLM reserve required; use createAccount instead of payment).');
    }
    const matchingHoldings = (liveAccount?.matchingHoldings || []).filter(
      (h) => h.code.toUpperCase() === cleanAsset && h.authorized,
    );
    if (cleanAsset !== 'XLM' && liveAccount?.exists && matchingHoldings.length === 0) {
      blockers.push(`Destination Stellar account does not have an authorized ${cleanAsset} trustline open yet.`);
    }

    options.push({
      id: 'stage-stellar-direct',
      recommended: true,
      title: `Stage ${cleanAmount} ${cleanAsset} on Stellar Mainnet`,
      summary:
        cleanAsset === 'XLM'
          ? 'Stellar Horizon preflight and live mainnet broadcast are supported directly once your funded Stellar secret is loaded.'
          : `Matched ${matchingHoldings.length} authorized ${cleanAsset} trustline(s) on recipient. Load your funded Stellar key to run preflight and submit live.`,
      actionType: 'stage-stellar',
      chainModel: 'stellar',
      assetCode: cleanAsset,
      assetIssuer: matchingHoldings[0]?.issuer || null,
      canBroadcastLive: true,
      steps: [
        'Load a funded Stellar secret key (S… or mnemonic) in Console/Workflow.',
        'Run Horizon preflight to check sequence, fee, and signer weight.',
        'Inspect the Base64 XDR and explicitly approve Horizon submission.',
      ],
    });

    return {
      verdict: blockers.length === 0 ? 'ready' : 'incomplete',
      headline: `Stellar ${cleanAsset} transfer path verified against Horizon`,
      explanation:
        blockers.length === 0
          ? 'Destination address, trustline state, and signer readiness are aligned for live Horizon preflight.'
          : blockers.join(' '),
      blockers,
      options,
    };
  }

  if (detected.family === 'bitcoin') {
    blockers.push(
      'Native Bitcoin L1 raw transaction signing & broadcast (PSBT / blockstream.info/api/tx) is staging-only in Parallax right now; live UTXO and sat/vB fee syncing is active.',
    );
    options.push({
      id: 'stage-bitcoin-utxo',
      recommended: true,
      title: `Sync Live UTXOs & Stage ${cleanAmount} BTC Preview`,
      summary: `Destination ${detected.address} is a valid ${detected.format} Bitcoin mainnet address. Stage the live UTXO & fee calculation for review or external wallet signing.`,
      actionType: 'stage-bitcoin',
      chainModel: 'bitcoin',
      assetCode: 'BTC',
      canBroadcastLive: false,
      steps: [
        'Enter your funded Bitcoin signer address to pull live UTXOs and sat/vB miner fees from Blockstream.',
        'Stage the UTXO output & change summary in the approval modal.',
        'Sign and broadcast the resulting transaction in an external Bitcoin wallet or hardware signer.',
      ],
    });
    return {
      verdict: 'incomplete',
      headline: `Valid Bitcoin address (${detected.format}) — external signer needed to broadcast`,
      explanation: 'Destination checksum passed. Parallax will sync live UTXOs and fee rates, while final BTC signing/broadcast requires an external signer.',
      blockers,
      options,
    };
  }

  const chainModel: 'evm' | 'xrpl' = detected.family === 'xrpl' ? 'xrpl' : 'evm';
  blockers.push(
    `${detected.networkLabel} currently supports live nonce/gas/sequence syncing and HITL payload staging without in-tab raw transaction broadcast.`,
  );
  options.push({
    id: `stage-${chainModel}`,
    recommended: true,
    title: `Stage ${cleanAmount} ${cleanAsset} on ${detected.networkLabel}`,
    summary: 'Sync live network fee & sequence state into the Multi-Chain Staging panel for human review.',
    actionType: chainModel === 'xrpl' ? 'stage-xrpl' : 'stage-evm',
    chainModel,
    assetCode: cleanAsset,
    canBroadcastLive: false,
    steps: [
      'Sync live RPC/Gas/Ledger state for your sender address.',
      'Review the staged payload in the approval modal.',
    ],
  });

  return {
    verdict: 'incomplete',
    headline: `Destination verified on ${detected.networkLabel} (staging-only broadcast)`,
    explanation: 'Network and address format match. Load live sender state in the staging panel to prepare the payload.',
    blockers,
    options,
  };
}
