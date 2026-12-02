import { ed25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256, sha512, sha512_256 } from '@noble/hashes/sha2.js';
import { keccak_256, sha3_256 } from '@noble/hashes/sha3.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { blake2b } from '@noble/hashes/blake2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { HDKey } from '@scure/bip32';
import { base32nopad, base58, base58xrp, bech32, createBase58check } from '@scure/base';
import { NETWORK_REGISTRY, type CurveType, type DerivationPreset, DERIVATION_PRESETS } from './networks';

const base58check = createBase58check(sha256);

export const RFC_8032_VECTORS = [
  {
    name: 'RFC 8032 · vector 1',
    seed: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
    publicKey: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
  },
  {
    name: 'RFC 8032 · vector 2',
    seed: '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
    publicKey: '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
  },
  {
    name: 'RFC 8032 · vector 3',
    seed: 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
    publicKey: 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
  },
];

export function hexToBytes(hexStr: string): Uint8Array {
  const clean = hexStr.trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]*$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error('Invalid hexadecimal string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((acc, a) => acc + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function crc16Xmodem(data: Uint8Array): number {
  let crc = 0;
  for (let i = 0; i < data.length; i++) {
    let code = (crc >>> 8) & 0xff;
    code ^= data[i] & 0xff;
    code ^= code >>> 4;
    crc = (crc << 8) & 0xffff;
    crc ^= code;
    code = (code << 5) & 0xffff;
    crc ^= code;
    code = (code << 7) & 0xffff;
    crc ^= code;
  }
  return crc;
}

export function encodeStrKey(versionByte: number, payload: Uint8Array): string {
  const body = new Uint8Array(1 + payload.length + 2);
  body[0] = versionByte;
  body.set(payload, 1);
  const crc = crc16Xmodem(body.subarray(0, 1 + payload.length));
  body[1 + payload.length] = crc & 0xff;
  body[2 + payload.length] = (crc >> 8) & 0xff;
  return base32nopad.encode(body);
}

export function decodeStrKey(encoded: string): { version: number; payload: Uint8Array } | null {
  try {
    const clean = encoded.trim().toUpperCase();
    const raw = base32nopad.decode(clean);
    if (raw.length < 4) return null;
    const body = raw.subarray(0, raw.length - 2);
    const expectedCrc = crc16Xmodem(body);
    const actualCrc = raw[raw.length - 2] | (raw[raw.length - 1] << 8);
    if (expectedCrc !== actualCrc) return null;
    return {
      version: raw[0],
      payload: raw.subarray(1, raw.length - 2),
    };
  } catch {
    return null;
  }
}

export function encodeStellarPublicKey(pubkey32: Uint8Array): string {
  return encodeStrKey(6 << 3, pubkey32); // 48 -> 'G'
}

export function encodeStellarSecretSeed(seed32: Uint8Array): string {
  return encodeStrKey(18 << 3, seed32); // 144 -> 'S'
}

export function isValidStellarAddress(addr: string): boolean {
  const d = decodeStrKey(addr);
  return !!d && d.version === 48 && d.payload.length === 32;
}

export function isValidStellarSecret(secret: string): boolean {
  const d = decodeStrKey(secret);
  return !!d && d.version === 144 && d.payload.length === 32;
}

/**
 * MODULE B.1: Raw 32-byte Hex -> Bitcoin Compressed WIF (52-char K or L)
 * Label: "WIF Private Key (Compressed) - Ready for Lobstr"
 */
export function rawHexToCompressedWif(rawHexOrBytes: string | Uint8Array): {
  wif: string;
  valid: boolean;
  label: string;
} {
  const keyBytes = typeof rawHexOrBytes === 'string' ? hexToBytes(rawHexOrBytes) : rawHexOrBytes;
  if (keyBytes.length !== 32) {
    throw new Error('WIF conversion requires a 32-byte secret key');
  }
  // 1. Prepend 0x80 (mainnet) + 2. Append 0x01 (compressed flag)
  const extended = concatBytes(Uint8Array.from([0x80]), keyBytes, Uint8Array.from([0x01]));
  // 3. Double SHA-256 checksum + Base58 encode
  const firstHash = sha256(extended);
  const secondHash = sha256(firstHash);
  const checksum = secondHash.subarray(0, 4);
  const wif = base58.encode(concatBytes(extended, checksum));
  const valid = wif.length === 52 && (wif.startsWith('K') || wif.startsWith('L'));
  return {
    wif,
    valid,
    label: 'WIF Private Key (Compressed) - Ready for Lobstr',
  };
}

export function decodeWifSecret(wif: string): { key: Uint8Array; compressed: boolean } | null {
  try {
    const decoded = base58check.decode(wif.trim());
    if (decoded[0] !== 0x80) return null;
    if (decoded.length === 34 && decoded[33] === 0x01) {
      return { key: decoded.subarray(1, 33), compressed: true };
    }
    if (decoded.length === 33) {
      return { key: decoded.subarray(1, 33), compressed: false };
    }
    return null;
  } catch {
    return null;
  }
}

export function derivePublicKey(secret32: Uint8Array, curve: CurveType): Uint8Array {
  if (curve === 'ed25519') {
    return ed25519.getPublicKey(secret32);
  }
  return secp256k1.getPublicKey(secret32, true);
}

export function signEd25519(secret32: Uint8Array, message: Uint8Array): Uint8Array {
  return ed25519.sign(message, secret32);
}

export function runRfc8032SelfTest() {
  return RFC_8032_VECTORS.map((v) => {
    const derived = bytesToHex(ed25519.getPublicKey(hexToBytes(v.seed)));
    return {
      ...v,
      derived,
      matched: derived === v.publicKey,
    };
  });
}

// EIP-55 Checksummed Ethereum Address from compressed or uncompressed secp256k1 pubkey
export function pubkeyToEvmAddress(pubkey: Uint8Array): string {
  let uncompressed: Uint8Array;
  if (pubkey.length === 65 && pubkey[0] === 0x04) {
    uncompressed = pubkey;
  } else if (pubkey.length === 33) {
    const pt = secp256k1.Point.fromHex(bytesToHex(pubkey));
    uncompressed = pt.toBytes(false);
  } else {
    throw new Error('Invalid secp256k1 public key');
  }
  const hash = keccak_256(uncompressed.subarray(1));
  const rawHex = bytesToHex(hash.subarray(12));
  const checksumHash = bytesToHex(keccak_256(new TextEncoder().encode(rawHex)));
  let out = '0x';
  for (let i = 0; i < rawHex.length; i++) {
    out += parseInt(checksumHash[i], 16) >= 8 ? rawHex[i].toUpperCase() : rawHex[i];
  }
  return out;
}

export function hash160(data: Uint8Array): Uint8Array {
  return ripemd160(sha256(data));
}

export function pubkeyToBtcLegacy(pubkey33: Uint8Array, version = 0x00): string {
  return base58check.encode(concatBytes(Uint8Array.from([version]), hash160(pubkey33)));
}

export function pubkeyToBtcNestedSegwit(pubkey33: Uint8Array): string {
  const keyHash = hash160(pubkey33);
  const redeemScript = concatBytes(Uint8Array.from([0x00, 0x14]), keyHash);
  const scriptHash = hash160(redeemScript);
  return base58check.encode(concatBytes(Uint8Array.from([0x05]), scriptHash));
}

export function pubkeyToBtcBech32(pubkey33: Uint8Array, hrp = 'bc'): string {
  const words = bech32.toWords(hash160(pubkey33));
  return bech32.encode(hrp, [0, ...words]);
}

export function pubkeyToTronAddress(pubkey: Uint8Array): string {
  let uncompressed: Uint8Array;
  if (pubkey.length === 65) {
    uncompressed = pubkey;
  } else {
    const pt = secp256k1.Point.fromHex(bytesToHex(pubkey));
    uncompressed = pt.toBytes(false);
  }
  const hash = keccak_256(uncompressed.subarray(1));
  return base58check.encode(concatBytes(Uint8Array.from([0x41]), hash.subarray(12)));
}

export function pubkeyToAvaxXPAddress(pubkey33: Uint8Array, chain: 'X' | 'P' = 'X'): string {
  const words = bech32.toWords(hash160(pubkey33));
  return `${chain}-${bech32.encode('avax', words)}`;
}

export function pubkeyToCosmosBech32(pubkey33: Uint8Array, hrp: string): string {
  const h = hash160(pubkey33);
  return bech32.encode(hrp, bech32.toWords(h));
}

export function pubkeyToCosmosEthermintBech32(pubkey: Uint8Array, hrp: string): string {
  let uncompressed: Uint8Array;
  if (pubkey.length === 65 && pubkey[0] === 0x04) {
    uncompressed = pubkey;
  } else {
    const pt = secp256k1.Point.fromHex(bytesToHex(pubkey));
    uncompressed = pt.toBytes(false);
  }
  const hash = keccak_256(uncompressed.subarray(1));
  return bech32.encode(hrp, bech32.toWords(hash.subarray(12)));
}

export function pubkeyToXrplAddress(pubkey33Or32: Uint8Array): string {
  // For Ed25519 keys, XRPL prefixes 0xED + 32 bytes; for secp256k1, compressed 33 bytes
  const raw = pubkey33Or32.length === 32 ? concatBytes(Uint8Array.from([0xed]), pubkey33Or32) : pubkey33Or32;
  const payload = concatBytes(Uint8Array.from([0x00]), hash160(raw));
  const cksum = sha256(sha256(payload)).subarray(0, 4);
  return base58xrp.encode(concatBytes(payload, cksum));
}

export function pubkeyToAlgorandAddress(pubkey32: Uint8Array): string {
  const cksum = sha512_256(pubkey32).subarray(28, 32);
  return base32nopad.encode(concatBytes(pubkey32, cksum));
}

export function pubkeyToSs58Address(pubkey32: Uint8Array, prefix = 0): string {
  const ss58Prefix = new TextEncoder().encode('SS58PRE');
  const prefixBytes =
    prefix < 64
      ? Uint8Array.from([prefix])
      : Uint8Array.from([((prefix & 0xfc) >> 2) | 0x40, (prefix >> 8) | ((prefix & 0x03) << 6)]);
  const hash = blake2b(concatBytes(ss58Prefix, prefixBytes, pubkey32), { dkLen: 64 });
  return base58.encode(concatBytes(prefixBytes, pubkey32, hash.subarray(0, 2)));
}

export function pubkeyToAptosAddress(pubkey32: Uint8Array): string {
  return '0x' + bytesToHex(sha3_256(concatBytes(pubkey32, Uint8Array.from([0x00]))));
}

export function pubkeyToSuiAddress(pubkey32: Uint8Array): string {
  return '0x' + bytesToHex(blake2b(concatBytes(Uint8Array.from([0x00]), pubkey32), { dkLen: 32 }));
}

export function pubkeyToMultiversXAddress(pubkey32: Uint8Array): string {
  return bech32.encode('erd', bech32.toWords(pubkey32));
}

export function pubkeyToTezosAddress(pubkey32: Uint8Array): string {
  const h = blake2b(pubkey32, { dkLen: 20 });
  const prefix = Uint8Array.from([6, 161, 159]); // tz1
  return base58check.encode(concatBytes(prefix, h));
}

export function pubkeyToCardanoAddress(pubkey32: Uint8Array): string {
  const h = blake2b(pubkey32, { dkLen: 28 });
  const payload = concatBytes(Uint8Array.from([0x61]), h); // enterprise mainnet address
  return bech32.encode('addr', bech32.toWords(payload), 120);
}

/**
 * Derives canonical SLIP-0044 per-coinType addresses from a BIP-39 64-byte seed.
 * Ensures every chain uses its true coinType path rather than cross-contaminating keys.
 */
export function deriveCanonicalSeedAddresses(seed: Uint8Array): Record<string, string> {
  const out: Record<string, string> = {};
  const root = HDKey.fromMasterSeed(seed);

  const evmChild = root.derive("m/44'/60'/0'/0/0");
  if (evmChild.publicKey) {
    const pk33 = evmChild.publicKey;
    const evmAddr = pubkeyToEvmAddress(pk33);
    for (const net of NETWORK_REGISTRY) {
      if (net.curve === 'secp256k1' && net.family === 'evm') {
        out[net.id] = evmAddr;
      } else if (net.curve === 'secp256k1' && net.family === 'cosmos' && net.coinType === 60 && net.hrp) {
        out[net.id] = pubkeyToCosmosEthermintBech32(pk33, net.hrp);
      }
    }
  }

  const btc84 = root.derive("m/84'/0'/0'/0/0");
  if (btc84.publicKey) out.bitcoin = pubkeyToBtcBech32(btc84.publicKey, 'bc');
  const btc49 = root.derive("m/49'/0'/0'/0/0");
  if (btc49.publicKey) out['bitcoin-nested'] = pubkeyToBtcNestedSegwit(btc49.publicKey);
  const btc44 = root.derive("m/44'/0'/0'/0/0");
  if (btc44.publicKey) out['bitcoin-legacy'] = pubkeyToBtcLegacy(btc44.publicKey, 0x00);

  const ltcChild = root.derive("m/84'/2'/0'/0/0");
  if (ltcChild.publicKey) out.litecoin = pubkeyToBtcBech32(ltcChild.publicKey, 'ltc');
  const dogeChild = root.derive("m/44'/3'/0'/0/0");
  if (dogeChild.publicKey) out.dogecoin = pubkeyToBtcLegacy(dogeChild.publicKey, 30);
  const zecChild = root.derive("m/44'/133'/0'/0/0");
  if (zecChild.publicKey) {
    out.zcash = base58check.encode(concatBytes(Uint8Array.from([0x1c, 0xb8]), hash160(zecChild.publicKey)));
  }
  const xrplChild = root.derive("m/44'/144'/0'/0/0");
  if (xrplChild.publicKey) out.xrpl = pubkeyToXrplAddress(xrplChild.publicKey);
  const tronChild = root.derive("m/44'/195'/0'/0/0");
  if (tronChild.publicKey) out.tron = pubkeyToTronAddress(tronChild.publicKey);

  const cosmosChild = root.derive("m/44'/118'/0'/0/0");
  if (cosmosChild.publicKey) {
    for (const net of NETWORK_REGISTRY) {
      if (net.family === 'cosmos' && net.coinType === 118 && net.hrp) {
        out[net.id] = pubkeyToCosmosBech32(cosmosChild.publicKey, net.hrp);
      }
    }
  }
  for (const [netId, hrp, ct] of [
    ['thorchain', 'thor', 931],
    ['secret', 'secret', 529],
    ['kava', 'kava', 459],
    ['terra', 'terra', 330],
    ['agoric', 'agoric', 564],
    ['band', 'band', 494],
    ['regen', 'regen', 505],
  ] as const) {
    const ch = root.derive(`m/44'/${ct}'/0'/0/0`);
    if (ch.publicKey) out[netId] = pubkeyToCosmosBech32(ch.publicKey, hrp);
  }

  out.stellar = encodeStellarPublicKey(ed25519.getPublicKey(deriveSlip0010Ed25519(seed, "m/44'/148'/0'").key));
  out.solana = base58.encode(ed25519.getPublicKey(deriveSlip0010Ed25519(seed, "m/44'/501'/0'/0'").key));
  out.algorand = pubkeyToAlgorandAddress(ed25519.getPublicKey(deriveSlip0010Ed25519(seed, "m/44'/283'/0'/0'").key));
  const dotPk = ed25519.getPublicKey(deriveSlip0010Ed25519(seed, "m/44'/354'/0'").key);
  out.polkadot = pubkeyToSs58Address(dotPk, 0);
  out.kusama = pubkeyToSs58Address(dotPk, 2);
  out.polymesh = pubkeyToSs58Address(dotPk, 12);
  out.substrate = pubkeyToSs58Address(dotPk, 42);
  out.near = bytesToHex(ed25519.getPublicKey(deriveSlip0010Ed25519(seed, "m/44'/397'/0'").key));
  out.aptos = pubkeyToAptosAddress(ed25519.getPublicKey(deriveSlip0010Ed25519(seed, "m/44'/637'/0'/0'/0'").key));
  out.sui = pubkeyToSuiAddress(ed25519.getPublicKey(deriveSlip0010Ed25519(seed, "m/44'/784'/0'/0'/0'").key));
  out.hedera = `0x${bytesToHex(ed25519.getPublicKey(deriveSlip0010Ed25519(seed, "m/44'/3030'/0'/0'").key))}`;
  out.multiversx = pubkeyToMultiversXAddress(ed25519.getPublicKey(deriveSlip0010Ed25519(seed, "m/44'/508'/0'/0'/0'").key));
  out.tezos = pubkeyToTezosAddress(ed25519.getPublicKey(deriveSlip0010Ed25519(seed, "m/44'/1729'/0'/0'").key));
  out.cardano = pubkeyToCardanoAddress(ed25519.getPublicKey(deriveSlip0010Ed25519(seed, "m/1852'/1815'/0'/0/0").key));

  return out;
}

export function deriveAllAddresses(pubkey: Uint8Array, curve: CurveType): Record<string, string> {
  const out: Record<string, string> = {};
  if (curve === 'ed25519') {
    const pk32 = pubkey.length === 32 ? pubkey : pubkey.subarray(0, 32);
    out.stellar = encodeStellarPublicKey(pk32);
    out.solana = base58.encode(pk32);
    out.near = bytesToHex(pk32);
    out.algorand = pubkeyToAlgorandAddress(pk32);
    out.aptos = pubkeyToAptosAddress(pk32);
    out.sui = pubkeyToSuiAddress(pk32);
    out.hedera = `0x${bytesToHex(pk32)}`;
    out.multiversx = pubkeyToMultiversXAddress(pk32);
    out.tezos = pubkeyToTezosAddress(pk32);
    out.cardano = pubkeyToCardanoAddress(pk32);
    out.polkadot = pubkeyToSs58Address(pk32, 0);
    out.kusama = pubkeyToSs58Address(pk32, 2);
    out.polymesh = pubkeyToSs58Address(pk32, 12);
    out.substrate = pubkeyToSs58Address(pk32, 42);
    out.xrpl = pubkeyToXrplAddress(pk32);
  } else {
    const pk33 = pubkey.length === 33 ? pubkey : secp256k1.Point.fromHex(bytesToHex(pubkey)).toBytes(true);
    const evmAddr = pubkeyToEvmAddress(pk33);
    for (const net of NETWORK_REGISTRY) {
      if (net.curve !== 'secp256k1') continue;
      if (net.family === 'evm') {
        out[net.id] = evmAddr;
      } else if (net.id === 'bitcoin') {
        out.bitcoin = pubkeyToBtcBech32(pk33, 'bc');
        out['bitcoin-nested'] = pubkeyToBtcNestedSegwit(pk33);
        out['bitcoin-legacy'] = pubkeyToBtcLegacy(pk33, 0x00);
      } else if (net.id === 'litecoin') {
        out.litecoin = pubkeyToBtcBech32(pk33, 'ltc');
      } else if (net.id === 'dogecoin') {
        out.dogecoin = pubkeyToBtcLegacy(pk33, 30);
      } else if (net.id === 'tron') {
        out.tron = pubkeyToTronAddress(pk33);
      } else if (net.id === 'zcash') {
        out.zcash = base58check.encode(concatBytes(Uint8Array.from([0x1c, 0xb8]), hash160(pk33)));
      } else if (net.family === 'cosmos' && net.hrp) {
        out[net.id] =
          net.coinType === 60 ? pubkeyToCosmosEthermintBech32(pk33, net.hrp) : pubkeyToCosmosBech32(pk33, net.hrp);
      }
    }
    out.xrpl = pubkeyToXrplAddress(pk33);
  }
  return out;
}

// SLIP-0010 Ed25519 HD Key Derivation (for Stellar, Solana, Near, Algorand, Aptos, Sui, Polkadot, Hedera)
export function deriveSlip0010Ed25519(seed: Uint8Array, path: string): { key: Uint8Array; chainCode: Uint8Array } {
  const encoder = new TextEncoder();
  let I = hmac(sha512, encoder.encode('ed25519 seed'), seed);
  let kL = I.subarray(0, 32);
  let kR = I.subarray(32, 64);

  const segments = path
    .replace(/^m\/?/, '')
    .split('/')
    .filter(Boolean);

  for (const seg of segments) {
    const cleanIdx = parseInt(seg.replace(/['hH]/g, ''), 10);
    if (Number.isNaN(cleanIdx)) continue;
    // SLIP-0010 Ed25519 always uses hardened derivation
    const index = (cleanIdx + 0x80000000) >>> 0;
    const data = new Uint8Array(1 + 32 + 4);
    data[0] = 0x00;
    data.set(kL, 1);
    data[33] = (index >>> 24) & 0xff;
    data[34] = (index >>> 16) & 0xff;
    data[35] = (index >>> 8) & 0xff;
    data[36] = index & 0xff;
    I = hmac(sha512, kR, data);
    kL = I.subarray(0, 32);
    kR = I.subarray(32, 64);
  }
  return { key: Uint8Array.from(kL), chainCode: Uint8Array.from(kR) };
}

export function isValidBip39Mnemonic(phrase: string): boolean {
  const normalized = phrase.trim().toLowerCase().replace(/\s+/g, ' ');
  return validateMnemonic(normalized, wordlist);
}

export function mnemonicToSeedBytes(phrase: string, passphrase = ''): Uint8Array {
  const normalized = phrase.trim().toLowerCase().replace(/\s+/g, ' ');
  return mnemonicToSeedSync(normalized, passphrase);
}

export interface DerivedPathRow {
  index: number;
  displayIndex: string;
  path: string;
  curve: CurveType;
  network: string;
  symbol: string;
  address: string;
  secondaryAddress?: string;
  secretHex: string;
  stellarSecret?: string;
  wifCompressed?: string;
}

/**
 * Derive a single path (BIP-32 secp256k1 or SLIP-0010 ed25519) for any preset or custom path
 */
export function deriveFromSeedAtPath(
  seed: Uint8Array,
  path: string,
  curve: CurveType,
  opts?: { network?: string; symbol?: string; presetId?: string; index?: number; displayIndex?: string },
): DerivedPathRow {
  const cleanPath = path.trim();
  if (curve === 'ed25519') {
    const { key } = deriveSlip0010Ed25519(seed, cleanPath);
    const pub = ed25519.getPublicKey(key);
    const addrs = deriveAllAddresses(pub, 'ed25519');
    const netKey = opts?.presetId || 'stellar';
    const ed25519AddressMap: Record<string, string | undefined> = {
      stellar: addrs.stellar,
      solana: addrs.solana,
      algorand: addrs.algorand,
      polkadot: addrs.polkadot,
      kusama: addrs.kusama,
      polymesh: addrs.polymesh,
      substrate: addrs.substrate,
      near: addrs.near,
      aptos: addrs.aptos,
      sui: addrs.sui,
      hedera: addrs.hedera,
      multiversx: addrs.multiversx,
      tezos: addrs.tezos,
      cardano: addrs.cardano,
      xrpl: addrs.xrpl,
    };
    const address = ed25519AddressMap[netKey] ?? addrs.stellar;

    return {
      index: opts?.index ?? 0,
      displayIndex: opts?.displayIndex ?? String(opts?.index ?? 0),
      path: cleanPath,
      curve: 'ed25519',
      network: opts?.network || 'Stellar',
      symbol: opts?.symbol || 'XLM',
      address,
      secretHex: bytesToHex(key),
      stellarSecret: encodeStellarSecretSeed(key),
    };
  }

  // secp256k1 BIP-32 / BIP-44 / BIP-49 / BIP-84
  const root = HDKey.fromMasterSeed(seed);
  const child = root.derive(cleanPath);
  if (!child.privateKey || !child.publicKey) {
    throw new Error(`Failed to derive secp256k1 key at ${cleanPath}`);
  }
  const secretHex = bytesToHex(child.privateKey);
  const pk33 = child.publicKey;
  const presetId = opts?.presetId || '';

  let address: string;
  let secondaryAddress: string | undefined;
  let wifCompressed: string | undefined;

  if (presetId === 'btc-bip84' || cleanPath.startsWith("m/84'/0'")) {
    address = pubkeyToBtcBech32(pk33, 'bc');
    secondaryAddress = pubkeyToBtcLegacy(pk33, 0x00);
    wifCompressed = rawHexToCompressedWif(child.privateKey).wif;
  } else if (presetId === 'btc-bip49' || cleanPath.startsWith("m/49'/0'")) {
    address = pubkeyToBtcNestedSegwit(pk33);
    wifCompressed = rawHexToCompressedWif(child.privateKey).wif;
  } else if (presetId === 'btc-bip44' || cleanPath.startsWith("m/44'/0'")) {
    address = pubkeyToBtcLegacy(pk33, 0x00);
    wifCompressed = rawHexToCompressedWif(child.privateKey).wif;
  } else if (presetId === 'litecoin' || cleanPath.startsWith("m/84'/2'") || cleanPath.startsWith("m/44'/2'")) {
    address = cleanPath.startsWith("m/84'") ? pubkeyToBtcBech32(pk33, 'ltc') : pubkeyToBtcLegacy(pk33, 48);
  } else if (presetId === 'dogecoin' || cleanPath.startsWith("m/44'/3'")) {
    address = pubkeyToBtcLegacy(pk33, 30);
  } else if (presetId === 'zcash' || cleanPath.startsWith("m/44'/133'")) {
    address = base58check.encode(concatBytes(Uint8Array.from([0x1c, 0xb8]), hash160(pk33)));
  } else if (presetId === 'xrpl' || cleanPath.startsWith("m/44'/144'")) {
    address = pubkeyToXrplAddress(pk33);
  } else if (presetId === 'tron' || cleanPath.startsWith("m/44'/195'")) {
    address = pubkeyToTronAddress(pk33);
  } else if (presetId === 'osmosis') {
    address = pubkeyToCosmosBech32(pk33, 'osmo');
  } else if (presetId === 'celestia') {
    address = pubkeyToCosmosBech32(pk33, 'celestia');
  } else if (presetId === 'juno') {
    address = pubkeyToCosmosBech32(pk33, 'juno');
  } else if (presetId === 'akash') {
    address = pubkeyToCosmosBech32(pk33, 'akash');
  } else if (presetId === 'sei') {
    address = pubkeyToCosmosBech32(pk33, 'sei');
  } else if (presetId === 'dydx') {
    address = pubkeyToCosmosBech32(pk33, 'dydx');
  } else if (presetId === 'neutron') {
    address = pubkeyToCosmosBech32(pk33, 'neutron');
  } else if (presetId === 'injective') {
    address = pubkeyToCosmosEthermintBech32(pk33, 'inj');
  } else if (presetId === 'dymension') {
    address = pubkeyToCosmosEthermintBech32(pk33, 'dym');
  } else if (presetId === 'zetachain') {
    address = pubkeyToCosmosEthermintBech32(pk33, 'zeta');
  } else if (presetId === 'cosmos' || cleanPath.startsWith("m/44'/118'")) {
    address = pubkeyToCosmosBech32(pk33, 'cosmos');
  } else if (presetId === 'avalanche-xp' || cleanPath.startsWith("m/44'/9005'")) {
    address = pubkeyToAvaxXPAddress(pk33, 'X');
    secondaryAddress = pubkeyToAvaxXPAddress(pk33, 'P');
  } else if (presetId === 'thorchain' || cleanPath.startsWith("m/44'/931'")) {
    address = pubkeyToCosmosBech32(pk33, 'thor');
  } else if (presetId === 'secret' || cleanPath.startsWith("m/44'/529'")) {
    address = pubkeyToCosmosBech32(pk33, 'secret');
  } else if (presetId === 'kava' || cleanPath.startsWith("m/44'/459'")) {
    address = pubkeyToCosmosBech32(pk33, 'kava');
  } else if (presetId === 'terra' || cleanPath.startsWith("m/44'/330'")) {
    address = pubkeyToCosmosBech32(pk33, 'terra');
  } else if (presetId === 'agoric' || cleanPath.startsWith("m/44'/564'")) {
    address = pubkeyToCosmosBech32(pk33, 'agoric');
  } else if (presetId === 'band' || cleanPath.startsWith("m/44'/494'")) {
    address = pubkeyToCosmosBech32(pk33, 'band');
  } else if (presetId === 'regen' || cleanPath.startsWith("m/44'/505'")) {
    address = pubkeyToCosmosBech32(pk33, 'regen');
  } else {
    address = pubkeyToEvmAddress(pk33);
  }

  return {
    index: opts?.index ?? 0,
    displayIndex: opts?.displayIndex ?? String(opts?.index ?? 0),
    path: cleanPath,
    curve: 'secp256k1',
    network: opts?.network || 'EVM',
    symbol: opts?.symbol || 'ETH',
    address,
    secondaryAddress,
    secretHex,
    wifCompressed,
  };
}

/**
 * Generates the default multi-chain derivation matrix (Account 1 & Account 2 across all required presets)
 */
export function deriveMultiChainMatrix(phrase: string, passphrase = ''): DerivedPathRow[] {
  const seed = mnemonicToSeedBytes(phrase, passphrase);
  const rows: DerivedPathRow[] = [];

  for (const preset of DERIVATION_PRESETS) {
    rows.push(
      deriveFromSeedAtPath(seed, preset.account1Path, preset.curve, {
        network: preset.network,
        symbol: preset.symbol,
        presetId: preset.id,
        index: 0,
        displayIndex: 'Account 1 (0)',
      }),
    );
    if (preset.account2Path) {
      rows.push(
        deriveFromSeedAtPath(seed, preset.account2Path, preset.curve, {
          network: preset.network,
          symbol: preset.symbol,
          presetId: preset.id,
          index: 1,
          displayIndex: 'Account 2 (1)',
        }),
      );
    }
  }
  return rows;
}

/**
 * Sweeps a derivation preset over a slice of indices.
 * Supports positive indices (0..20000) and negative/hardened offset indices (0..-2000).
 * Negative indices use change=1 on BIP-44/49/84 paths, or unique hardened upper-space (0x7fffffff - |i|)
 * on hardened-only Ed25519 templates so negative indices never collide with positive indices.
 */
export function sweepDerivationRange(
  seed: Uint8Array,
  preset: DerivationPreset,
  startIndex: number,
  endIndex: number,
  maxCount = Number.POSITIVE_INFINITY,
): DerivedPathRow[] {
  const step = startIndex <= endIndex ? 1 : -1;
  const results: DerivedPathRow[] = [];
  let count = 0;

  for (let i = startIndex; step > 0 ? i <= endIndex : i >= endIndex; i += step) {
    if (count >= maxCount) break;
    let path: string;
    let displayIndex: string;
    if (i >= 0) {
      path = preset.pathTemplate.replace('{i}', String(i));
      displayIndex = String(i);
    } else if (preset.pathTemplate.includes('/0/{i}')) {
      const absIdx = Math.abs(i);
      path = preset.pathTemplate.replace('/0/{i}', `/1/${absIdx}`);
      displayIndex = `${i} (change ${absIdx})`;
    } else {
      const hardenedOffset = 0x7fffffff - Math.abs(i);
      path = preset.pathTemplate.replace('{i}', String(hardenedOffset));
      displayIndex = `${i} (hardened ${hardenedOffset}')`;
    }

    results.push(
      deriveFromSeedAtPath(seed, path, preset.curve, {
        network: preset.network,
        symbol: preset.symbol,
        presetId: preset.id,
        index: i,
        displayIndex,
      }),
    );
    count++;
  }
  return results;
}

export interface ParsedSecretRecord {
  curve: CurveType;
  format: string;
  key: Uint8Array;
  secret: string;
  publicKey: Uint8Array;
  publicHex: string;
  addresses: Record<string, string>;
  hdPath?: string;
  source: string;
  status: string;
  note?: string;
}

export interface DetectedInput {
  kind: 'address' | 'secret' | 'mnemonic' | 'unknown';
  label: string;
  curve?: CurveType;
  network?: string;
}

export function detectInput(raw: string): DetectedInput | null {
  const s = raw.trim();
  if (!s) return null;
  if (isValidStellarAddress(s)) {
    return { kind: 'address', label: 'Stellar public key (G… · Ed25519 StrKey)', curve: 'ed25519', network: 'stellar' };
  }
  if (isValidStellarSecret(s)) {
    return { kind: 'secret', label: 'Stellar secret seed (S… · Ed25519 StrKey)', curve: 'ed25519', network: 'stellar' };
  }
  if (/^0x[0-9a-fA-F]{40}$/.test(s)) {
    return { kind: 'address', label: 'EVM public address (0x… · EIP-55)', curve: 'secp256k1', network: 'ethereum' };
  }
  if (/^(bc1|tb1)[a-z0-9]{25,62}$/i.test(s) || /^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$/.test(s)) {
    return { kind: 'address', label: 'Bitcoin address (UTXO)', curve: 'secp256k1', network: 'bitcoin' };
  }
  if (/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(s)) {
    return { kind: 'address', label: 'XRP Ledger address (r…)', curve: 'ed25519', network: 'xrpl' };
  }
  if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(s)) {
    return { kind: 'address', label: 'TRON address (T…)', curve: 'secp256k1', network: 'tron' };
  }
  if (/^erd1[a-z0-9]{58}$/.test(s)) {
    return { kind: 'address', label: 'MultiversX address (erd1…)', curve: 'ed25519', network: 'multiversx' };
  }
  if (/^addr1[a-z0-9]{20,}$/.test(s)) {
    return { kind: 'address', label: 'Cardano address (addr1…)', curve: 'ed25519', network: 'cardano' };
  }
  if (/^(cosmos|osmo|celestia|thor|secret|kava|terra|agoric|band|regen|juno|akash|sei|dydx|inj)1[a-z0-9]{30,}$/.test(s)) {
    return { kind: 'address', label: 'Cosmos / IBC Bech32 address', curve: 'secp256k1', network: 'cosmos' };
  }
  if (decodeWifSecret(s)) {
    return { kind: 'secret', label: 'Bitcoin WIF secret key (secp256k1)', curve: 'secp256k1', network: 'bitcoin' };
  }
  if (/^(0x)?[0-9a-fA-F]{64}$/.test(s)) {
    return { kind: 'secret', label: 'Raw 256-bit secret key (64-hex · derives both Ed25519 & secp256k1)', curve: 'ed25519' };
  }
  if (isValidBip39Mnemonic(s)) {
    return { kind: 'mnemonic', label: `BIP-39 recovery phrase (${s.split(/\s+/).length} words)` };
  }
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s)) {
    return { kind: 'address', label: 'Solana / Base58 public address', curve: 'ed25519', network: 'solana' };
  }
  return { kind: 'unknown', label: 'Unrecognized input format — paste an address, S… seed, 64-hex, WIF, or BIP-39 phrase' };
}

const NON_WALLET_HEX_LINE_RE =
  /\b(jwt\s*secret|encryption\s*key|identifier\s*id|user\s*id|entropy\s*source|database\s*url|supabase|totp|password|metamask\s*key|tx_?hash|transaction_?hash|tx_?id|block_?hash|parent_?hash|state_?root|receipts_?root|logs_?bloom|merkle_?root|claimable_?id|balance_?id|paging_?token|sha256|sha512|checksum|digest|signature|pub_?key|public_?key|contract_?hash|code_?hash|commitment|nullifier)\b|"(?:hash|txHash|txid|transactionHash|blockHash|parentHash|stateRoot|receiptsRoot|claimableBalanceId|balance_id|paging_token|publicKey|pubKey|sha256|digest|signature|id)"\s*:/i;

export interface ExtractedMnemonic {
  label?: string;
  mnemonic: string;
}

export function extractMnemonicsFromText(text: string): ExtractedMnemonic[] {
  if (!text || !text.trim()) return [];
  const out: ExtractedMnemonic[] = [];
  const seen = new Set<string>();
  const lines = text.split(/\r?\n/);
  const matchedLineIndices = new Set<number>();

  const scanCandidateTokens = (tokens: string[], label?: string) => {
    for (const len of [24, 21, 18, 15, 12]) {
      if (tokens.length < len) continue;
      for (let i = 0; i <= tokens.length - len; i++) {
        const slice = tokens.slice(i, i + len).join(' ');
        if (!seen.has(slice) && isValidBip39Mnemonic(slice)) {
          seen.add(slice);
          out.push({ label, mnemonic: slice });
          return true;
        }
      }
    }
    return false;
  };

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const trimmed = lines[lineIdx].trim();
    if (!trimmed) continue;
    let label: string | undefined;
    let candidate = trimmed;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx > 0 && colonIdx < 32) {
      label = trimmed.slice(0, colonIdx).replace(/["']/g, '').trim();
      candidate = trimmed.slice(colonIdx + 1).trim();
    }
    const words = candidate
      .toLowerCase()
      .replace(/[^a-z\s]/g, ' ')
      .split(/\s+/)
      .filter(Boolean);
    if (scanCandidateTokens(words, label)) {
      matchedLineIndices.add(lineIdx);
    }
  }

  // Sliding join across adjacent unwrapped lines to recover mnemonics wrapped across 2-4 lines
  if (lines.length > 1) {
    for (let i = 0; i < lines.length; i++) {
      if (matchedLineIndices.has(i)) continue;
      const chunk: string[] = [];
      for (let j = i; j < Math.min(lines.length, i + 4); j++) {
        if (matchedLineIndices.has(j)) break;
        const t = lines[j].trim();
        if (!t) break;
        const c = t.indexOf(':');
        chunk.push(c > 0 && c < 32 ? t.slice(c + 1) : t);
      }
      if (chunk.length < 2) continue;
      const words = chunk
        .join(' ')
        .toLowerCase()
        .replace(/[^a-z\s]/g, ' ')
        .split(/\s+/)
        .filter(Boolean);
      if (words.length >= 12 && words.length <= 64) {
        scanCandidateTokens(words);
      }
    }
  }

  return out;
}

function buildScopedAddressesForPath(
  pub: Uint8Array,
  curve: CurveType,
  hdPath?: string,
  scope?: 'evm' | 'btc' | 'stellar' | 'solana' | 'tron' | 'xrpl',
): Record<string, string> {
  const all = deriveAllAddresses(pub, curve);
  if (!scope) return all;
  if (scope === 'stellar') return { stellar: all.stellar };
  if (scope === 'solana') return { solana: all.solana };
  if (scope === 'tron') return { tron: all.tron };
  if (scope === 'xrpl') return { xrpl: all.xrpl };
  if (scope === 'btc') {
    if (hdPath?.includes("m/49'")) return { 'bitcoin-nested': all['bitcoin-nested'], bitcoin: all.bitcoin };
    if (hdPath?.includes("m/44'/0'")) return { 'bitcoin-legacy': all['bitcoin-legacy'], bitcoin: all.bitcoin };
    return {
      bitcoin: all.bitcoin,
      'bitcoin-nested': all['bitcoin-nested'],
      'bitcoin-legacy': all['bitcoin-legacy'],
    };
  }
  // EVM coinType 60 scope: all EVM mainnets + Ethermint (inj/dym/zeta), never polluted with BTC coinType 0
  const evmScoped: Record<string, string> = {};
  for (const net of NETWORK_REGISTRY) {
    if (net.curve === 'secp256k1' && (net.family === 'evm' || (net.family === 'cosmos' && net.coinType === 60))) {
      if (all[net.id]) evmScoped[net.id] = all[net.id];
    }
  }
  return evmScoped;
}

export function parseSecretsFromText(
  text: string,
  sourceLabel = 'input',
  options?: { skipMnemonics?: boolean },
): ParsedSecretRecord[] {
  const records: ParsedSecretRecord[] = [];
  const seen = new Set<string>();

  const addRecord = (
    key: Uint8Array,
    curve: CurveType,
    format: string,
    note?: string,
    opts?: { hdPath?: string; scope?: 'evm' | 'btc' | 'stellar' | 'solana' | 'tron' | 'xrpl' },
  ) => {
    const hex = bytesToHex(key);
    const dedupKey = `${curve}:${hex}:${opts?.hdPath || ''}`;
    if (seen.has(dedupKey)) return;
    seen.add(dedupKey);
    const pub = derivePublicKey(key, curve);
    records.push({
      curve,
      format,
      key,
      secret: hex,
      publicKey: pub,
      publicHex: bytesToHex(pub),
      addresses: buildScopedAddressesForPath(pub, curve, opts?.hdPath, opts?.scope),
      hdPath: opts?.hdPath,
      source: sourceLabel,
      status: 'local',
      note,
    });
  };

  // 1. Stellar S... seeds (capture optional "Index N:" prefix on same line)
  for (const m of text.matchAll(/\bS[A-Z2-7]{55}\b/g)) {
    const decoded = decodeStrKey(m[0]);
    if (decoded && decoded.version === 144 && decoded.payload.length === 32) {
      const idx = m.index ?? 0;
      const lineStart = text.lastIndexOf('\n', idx) + 1;
      const linePrefix = text.slice(lineStart, idx);
      const indexMatch = linePrefix.match(/Index\s+(\d+)/i);
      const format = indexMatch ? `Stellar StrKey (Index ${indexMatch[1]})` : 'Stellar StrKey (S…)';
      addRecord(decoded.payload, 'ed25519', format);
    }
  }

  // 2. WIF secrets
  for (const m of text.matchAll(/\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b/g)) {
    const decoded = decodeWifSecret(m[0]);
    if (decoded) {
      addRecord(decoded.key, 'secp256k1', decoded.compressed ? 'WIF (compressed)' : 'WIF (uncompressed)', undefined, {
        scope: 'btc',
      });
    }
  }

  // 2b. Extended private keys (xprv...)
  for (const m of text.matchAll(/\bxprv[1-9A-HJ-NP-Za-km-z]{90,115}\b/g)) {
    try {
      const hd = HDKey.fromExtendedKey(m[0]);
      const child = hd.deriveChild(0).deriveChild(0);
      const priv = child.privateKey || hd.privateKey;
      if (priv) {
        addRecord(priv, 'secp256k1', 'BIP-32 xprv (0/0)');
      }
    } catch {
      // ignore malformed xprv
    }
  }

  // 3. Raw 64-hex secrets (skip non-wallet credential hashes & tag known chain lines)
  for (const m of text.matchAll(/\b(?:0x)?([0-9a-fA-F]{64})\b/g)) {
    const idx = m.index ?? 0;
    const lineStart = text.lastIndexOf('\n', idx) + 1;
    const lineEnd = text.indexOf('\n', idx);
    const fullLine = text.slice(lineStart, lineEnd === -1 ? text.length : lineEnd);
    const linePrefix = text.slice(lineStart, idx);
    if (NON_WALLET_HEX_LINE_RE.test(linePrefix)) continue;

    const rawHex = m[1].toLowerCase();
    const bytes = hexToBytes(rawHex);
    if (/\b(eth|ethereum|evm|btc|bitcoin|tron)\b/i.test(fullLine)) {
      const pathMatch = fullLine.match(/m(?:\/\d+'?){2,6}/);
      addRecord(bytes, 'secp256k1', pathMatch ? `64-hex (${pathMatch[0]})` : '64-hex (secp256k1)', undefined, {
        hdPath: pathMatch?.[0],
      });
    } else if (/\b(sol|solana|stellar|xlm|ed25519)\b/i.test(fullLine)) {
      const pathMatch = fullLine.match(/m(?:\/\d+'?){2,6}/);
      addRecord(bytes, 'ed25519', pathMatch ? `64-hex (${pathMatch[0]})` : '64-hex (ed25519)', undefined, {
        hdPath: pathMatch?.[0],
      });
    } else {
      addRecord(bytes, 'ed25519', '64-hex raw 256-bit');
      addRecord(bytes, 'secp256k1', '64-hex raw 256-bit');
    }
  }

  // 4. Labeled or standalone BIP-39 phrases (derived canonically per coinType without cross-key address leakage)
  if (!options?.skipMnemonics) {
    const mnemonics = extractMnemonicsFromText(text);
    for (const item of mnemonics) {
      const seed = mnemonicToSeedBytes(item.mnemonic);
      const tag = item.label ? `${item.label} · ` : '';
      const stellarChild = deriveSlip0010Ed25519(seed, `m/44'/148'/0'`);
      addRecord(stellarChild.key, 'ed25519', `${tag}BIP-39 -> m/44'/148'/0'`, item.mnemonic, {
        hdPath: `m/44'/148'/0'`,
        scope: 'stellar',
      });
      const solChild = deriveSlip0010Ed25519(seed, `m/44'/501'/0'/0'`);
      addRecord(solChild.key, 'ed25519', `${tag}BIP-39 -> m/44'/501'/0'/0'`, item.mnemonic, {
        hdPath: `m/44'/501'/0'/0'`,
        scope: 'solana',
      });
      const root = HDKey.fromMasterSeed(seed);
      const evmChild = root.derive(`m/44'/60'/0'/0/0`);
      if (evmChild.privateKey) {
        addRecord(evmChild.privateKey, 'secp256k1', `${tag}BIP-39 -> m/44'/60'/0'/0/0`, item.mnemonic, {
          hdPath: `m/44'/60'/0'/0/0`,
          scope: 'evm',
        });
      }
      const btcChild = root.derive(`m/84'/0'/0'/0/0`);
      if (btcChild.privateKey) {
        addRecord(btcChild.privateKey, 'secp256k1', `${tag}BIP-39 -> m/84'/0'/0'/0/0`, item.mnemonic, {
          hdPath: `m/84'/0'/0'/0/0`,
          scope: 'btc',
        });
      }
    }
  }

  return records;
}
