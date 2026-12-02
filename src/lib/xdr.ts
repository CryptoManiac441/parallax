import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, decodeStrKey, hexToBytes, signEd25519 } from './crypto';

export type StellarAssetInput =
  | { type: 'native' }
  | { type: 'credit'; code: string; issuer: string }
  | { type: 'poolShare'; poolId: string };

export type ClaimPredicate =
  | { type: 'unconditional' }
  | { type: 'and' | 'or'; predicates: ClaimPredicate[] }
  | { type: 'not'; predicate: ClaimPredicate }
  | { type: 'beforeAbsoluteTime'; epoch: number }
  | { type: 'beforeRelativeTime'; seconds: number };

export type StellarOperationInput =
  | { type: 'createAccount'; destination: string; amount: string }
  | { type: 'payment'; destination: string; asset: StellarAssetInput; amount: string }
  | {
      type: 'pathPaymentStrictSend';
      sendAsset: StellarAssetInput;
      sendMax: string;
      destination: string;
      destAsset: StellarAssetInput;
      destAmount: string;
      path?: StellarAssetInput[];
    }
  | {
      type: 'manageSellOffer';
      selling: StellarAssetInput;
      buying: StellarAssetInput;
      amount: string;
      price: string | number;
      offerId?: number;
    }
  | { type: 'changeTrust'; asset: StellarAssetInput; limit?: string }
  | { type: 'accountMerge'; destination: string }
  | {
      type: 'createClaimableBalance';
      asset: StellarAssetInput;
      amount: string;
      claimants: { destination: string; predicate?: ClaimPredicate }[];
    }
  | { type: 'claimClaimableBalance'; balanceId: string }
  | {
      type: 'setOptions';
      signer?: { key: string; weight: number };
      homeDomain?: string;
      thresholds?: { masterWeight?: number; low?: number; med?: number; high?: number };
    }
  | { type: 'manageData'; name: string; value?: string | null }
  | {
      type: 'liquidityPoolDeposit';
      poolId: string;
      maxAmountA: string;
      maxAmountB: string;
      minPrice?: string | number;
      maxPrice?: string | number;
    };

export interface StellarMemo {
  type: 'text' | 'id' | 'hash' | 'return';
  value: string;
}

const OP_CODES: Record<StellarOperationInput['type'], number> = {
  createAccount: 0,
  payment: 1,
  manageSellOffer: 3,
  setOptions: 5,
  changeTrust: 6,
  accountMerge: 8,
  manageData: 10,
  pathPaymentStrictSend: 13,
  createClaimableBalance: 14,
  claimClaimableBalance: 15,
  liquidityPoolDeposit: 22,
};

export class XdrWriter {
  private buf: number[] = [];

  u32(val: number) {
    const v = val >>> 0;
    this.buf.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
  }

  i64(val: bigint | number | string) {
    const b = BigInt(val);
    const hi = Number((b >> 32n) & 0xffffffffn);
    const lo = Number(b & 0xffffffffn);
    this.u32(hi);
    this.u32(lo);
  }

  u64(val: bigint | number | string) {
    this.i64(val);
  }

  raw(bytes: Uint8Array) {
    for (let i = 0; i < bytes.length; i++) {
      this.buf.push(bytes[i]);
    }
  }

  fixed(bytes: Uint8Array, len: number) {
    for (let i = 0; i < len; i++) {
      this.buf.push(i < bytes.length ? bytes[i] : 0);
    }
  }

  opaque(bytes: Uint8Array) {
    this.u32(bytes.length);
    this.raw(bytes);
    const pad = (4 - (bytes.length % 4)) % 4;
    for (let i = 0; i < pad; i++) this.buf.push(0);
  }

  string(str: string) {
    this.opaque(new TextEncoder().encode(str));
  }

  bytes(): Uint8Array {
    return Uint8Array.from(this.buf);
  }
}

function decodeAccountPayload(address: string): Uint8Array {
  const decoded = decodeStrKey(address);
  if (!decoded || decoded.payload.length !== 32) {
    throw new Error(`Invalid Stellar public address: ${address}`);
  }
  return decoded.payload;
}

function writeMuxedAccount(w: XdrWriter, address: string) {
  w.u32(0); // KEY_TYPE_ED25519
  w.fixed(decodeAccountPayload(address), 32);
}

function writePublicKey(w: XdrWriter, address: string) {
  w.u32(0); // PUBLIC_KEY_TYPE_ED25519
  w.fixed(decodeAccountPayload(address), 32);
}

function writeAsset(w: XdrWriter, asset?: StellarAssetInput) {
  if (!asset || asset.type === 'native') {
    w.u32(0);
    return;
  }
  if (asset.type === 'poolShare') {
    w.u32(3);
    w.fixed(hexToBytes(String(asset.poolId || '').replace(/^0x/, '').padEnd(64, '0')), 32);
    return;
  }
  const codeBytes = new TextEncoder().encode(asset.code);
  if (codeBytes.length <= 4) {
    w.u32(1);
    w.fixed(codeBytes, 4);
  } else {
    w.u32(2);
    w.fixed(codeBytes, 12);
  }
  writePublicKey(w, asset.issuer);
}

function writePrice(w: XdrWriter, price: string | number) {
  const n = Math.max(1, Math.round(Number(price) * 1e7));
  const d = 1e7;
  const gcd = (a: number, b: number): number => (b ? gcd(b, a % b) : a);
  const div = gcd(n, d) || 1;
  w.u32(n / div);
  w.u32(d / div);
}

export function toStroops(amount: string | number): bigint {
  const s = String(amount ?? '0').trim();
  if (!/^\d*(\.\d{0,7})?$/.test(s) || s === '' || s === '.') {
    throw new Error(`Invalid Stellar amount: ${amount}`);
  }
  const [whole, frac = ''] = s.split('.');
  return BigInt(whole || '0') * 10_000_000n + BigInt((frac + '0000000').slice(0, 7));
}

function writePredicate(w: XdrWriter, pred?: ClaimPredicate) {
  const p = pred || { type: 'unconditional' };
  if (p.type === 'and' || p.type === 'or') {
    w.u32(p.type === 'and' ? 1 : 2);
    const list = p.predicates || [];
    w.u32(list.length);
    for (const item of list) writePredicate(w, item);
  } else if (p.type === 'not') {
    w.u32(3);
    writePredicate(w, p.predicate);
  } else if (p.type === 'beforeAbsoluteTime') {
    w.u32(4);
    w.i64(BigInt(p.epoch));
  } else if (p.type === 'beforeRelativeTime') {
    w.u32(5);
    w.i64(BigInt(p.seconds));
  } else {
    w.u32(0);
  }
}

function writeOperation(w: XdrWriter, op: StellarOperationInput) {
  w.u32(0); // no per-op source account
  const code = OP_CODES[op.type];
  if (code === undefined) throw new Error(`Unsupported operation: ${(op as { type: string }).type}`);
  w.u32(code);

  switch (op.type) {
    case 'createAccount':
      writePublicKey(w, op.destination);
      w.i64(toStroops(op.amount));
      break;
    case 'payment':
      writeMuxedAccount(w, op.destination);
      writeAsset(w, op.asset);
      w.i64(toStroops(op.amount));
      break;
    case 'pathPaymentStrictSend': {
      writeAsset(w, op.sendAsset);
      w.i64(toStroops(op.sendMax));
      writeMuxedAccount(w, op.destination);
      writeAsset(w, op.destAsset);
      w.i64(toStroops(op.destAmount));
      const hops = op.path || [];
      w.u32(hops.length);
      for (const h of hops) writeAsset(w, h);
      break;
    }
    case 'manageSellOffer':
      writeAsset(w, op.selling);
      writeAsset(w, op.buying);
      w.i64(toStroops(op.amount));
      writePrice(w, op.price);
      w.i64(op.offerId || 0);
      break;
    case 'changeTrust':
      writeAsset(w, op.asset);
      w.i64(op.limit !== undefined && op.limit !== '' ? toStroops(op.limit) : 9223372036854775807n);
      break;
    case 'accountMerge':
      writeMuxedAccount(w, op.destination);
      break;
    case 'createClaimableBalance':
      writeAsset(w, op.asset);
      w.i64(toStroops(op.amount));
      w.u32(op.claimants.length);
      for (const c of op.claimants) {
        w.u32(0);
        writePublicKey(w, c.destination);
        writePredicate(w, c.predicate);
      }
      break;
    case 'claimClaimableBalance': {
      const clean = String(op.balanceId || '').replace(/^0x/, '');
      const hex64 = clean.length === 72 ? clean.slice(8) : clean;
      w.u32(0);
      w.fixed(hexToBytes(hex64.padEnd(64, '0')), 32);
      break;
    }
    case 'liquidityPoolDeposit':
      w.fixed(hexToBytes(String(op.poolId || '').replace(/^0x/, '').padEnd(64, '0')), 32);
      w.i64(toStroops(op.maxAmountA));
      w.i64(toStroops(op.maxAmountB));
      writePrice(w, op.minPrice ?? 1e-7);
      writePrice(w, op.maxPrice ?? 1e7);
      break;
    case 'setOptions':
      w.u32(0); // inflationDest none
      w.u32(0); // clearFlags none
      w.u32(0); // setFlags none
      if (op.thresholds?.masterWeight !== undefined) {
        w.u32(1);
        w.u32(Number(op.thresholds.masterWeight));
      } else {
        w.u32(0);
      }
      if (op.thresholds?.low !== undefined) {
        w.u32(1);
        w.u32(Number(op.thresholds.low));
      } else {
        w.u32(0);
      }
      if (op.thresholds?.med !== undefined) {
        w.u32(1);
        w.u32(Number(op.thresholds.med));
      } else {
        w.u32(0);
      }
      if (op.thresholds?.high !== undefined) {
        w.u32(1);
        w.u32(Number(op.thresholds.high));
      } else {
        w.u32(0);
      }
      if (op.homeDomain) {
        w.u32(1);
        w.string(String(op.homeDomain).toLowerCase());
      } else {
        w.u32(0);
      }
      if (op.signer?.key) {
        w.u32(1);
        writePublicKey(w, op.signer.key);
        w.u32(Number(op.signer.weight) || 0);
      } else {
        w.u32(0);
      }
      break;
    case 'manageData':
      w.string(op.name || '');
      if (op.value === null || op.value === undefined) {
        w.u32(0);
      } else {
        w.u32(1);
        w.opaque(new TextEncoder().encode(String(op.value)));
      }
      break;
  }
}

function writeMemo(w: XdrWriter, memo?: StellarMemo) {
  if (!memo || !memo.type) {
    w.u32(0);
    return;
  }
  if (memo.type === 'text') {
    const bytes = new TextEncoder().encode(memo.value || '');
    if (bytes.length > 28) throw new Error('Text memo exceeds 28 bytes');
    w.u32(1);
    w.opaque(bytes);
  } else if (memo.type === 'id') {
    w.u32(2);
    w.u64(memo.value);
  } else if (memo.type === 'hash') {
    w.u32(3);
    w.fixed(hexToBytes(String(memo.value).padEnd(64, '0')), 32);
  } else if (memo.type === 'return') {
    w.u32(4);
    w.fixed(hexToBytes(String(memo.value).padEnd(64, '0')), 32);
  } else {
    w.u32(0);
  }
}

export interface BuiltStellarTx {
  txBytes: Uint8Array;
  envelopeType: Uint8Array;
  hash: string;
  signingData: Uint8Array;
  passphrase: string;
}

export function buildTransaction({
  source,
  sequence,
  fee,
  operations,
  memo,
  timeBounds,
  passphrase = 'Public Global Stellar Network ; September 2015',
  legacy = false,
}: {
  source: string;
  sequence: string | number | bigint;
  fee: number;
  operations: StellarOperationInput[];
  memo?: StellarMemo;
  timeBounds?: { min?: number; max?: number };
  passphrase?: string;
  legacy?: boolean;
}): BuiltStellarTx {
  const w = new XdrWriter();
  if (legacy) {
    w.fixed(decodeAccountPayload(source), 32);
  } else {
    writeMuxedAccount(w, source);
  }
  w.u32(fee);
  w.i64(BigInt(sequence) + 1n);

  if (timeBounds && (timeBounds.min || timeBounds.max)) {
    w.u32(1);
    w.u64(timeBounds.min || 0);
    w.u64(timeBounds.max || 0);
  } else {
    w.u32(0);
  }

  writeMemo(w, memo);
  w.u32(operations.length);
  for (const op of operations) writeOperation(w, op);
  w.u32(0); // ext = 0

  const envType = legacy ? 0 : 2;
  const txBytes = w.bytes();
  const envPrefix = new XdrWriter();
  envPrefix.u32(envType); // ENVELOPE_TYPE_TX
  envPrefix.raw(txBytes);

  const networkId = sha256(new TextEncoder().encode(passphrase));
  const payload = new Uint8Array(networkId.length + 4 + txBytes.length);
  payload.set(networkId, 0);
  // ENVELOPE_TYPE_TX (big endian u32 matching envPrefix)
  payload[32] = 0;
  payload[33] = 0;
  payload[34] = 0;
  payload[35] = envType;
  payload.set(txBytes, 36);

  const hashBytes = sha256(payload);
  return {
    txBytes,
    envelopeType: envPrefix.bytes(),
    hash: bytesToHex(hashBytes),
    signingData: payload,
    passphrase,
  };
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function signTransaction(
  built: BuiltStellarTx,
  secretHex: string,
  derivePub: (seed32: Uint8Array) => Uint8Array,
): { xdr: string; hash: string } {
  return signTransactionMulti(built, [secretHex], derivePub);
}

export function signTransactionMulti(
  built: BuiltStellarTx,
  secretHexList: string[],
  derivePub: (seed32: Uint8Array) => Uint8Array,
): { xdr: string; hash: string } {
  const uniqueSecrets = Array.from(new Set(secretHexList.map((s) => s.trim()).filter(Boolean)));
  if (uniqueSecrets.length === 0) {
    throw new Error('At least one signing secret hex is required');
  }
  const hashBytes = hexToBytes(built.hash);
  const w = new XdrWriter();
  w.raw(built.envelopeType);
  w.u32(uniqueSecrets.length);

  for (const secretHex of uniqueSecrets) {
    const secretBytes = hexToBytes(secretHex);
    const sig = signEd25519(secretBytes, hashBytes);
    const pub = derivePub(secretBytes);
    const hint = pub.subarray(28, 32);
    w.fixed(hint, 4);
    w.opaque(sig);
  }

  return {
    xdr: bytesToBase64(w.bytes()),
    hash: built.hash,
  };
}
