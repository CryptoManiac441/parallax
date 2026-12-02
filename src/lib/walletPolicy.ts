import {
  bytesToHex,
  deriveAllAddresses,
  derivePublicKey,
  hexToBytes,
  isValidBip39Mnemonic,
  parseSecretsFromText,
  type ParsedSecretRecord,
} from './crypto';

export interface SecretWalletCandidate {
  secret?: unknown;
  phrase?: unknown;
  hasSecret?: boolean;
  hasPhrase?: boolean;
  publicKey?: unknown;
  curve?: unknown;
  addresses?: unknown;
}

/**
 * Normalizes and validates raw secret material (S... Stellar seed, WIF, 64-hex secret,
 * or BIP-39 mnemonic phrase) without accepting public-only addresses.
 */
export function resolveSecretRecord(
  secretInput: unknown,
  phraseInput?: unknown,
  preferredCurve?: 'ed25519' | 'secp256k1',
): ParsedSecretRecord | null {
  const rawSecret = typeof secretInput === 'string' ? secretInput.trim() : '';
  if (rawSecret) {
    // Reject public addresses immediately
    if (/^(G[A-Z2-7]{55}|0x[0-9a-fA-F]{40}|bc1[a-z0-9]{20,}|r[1-9A-HJ-NP-Za-km-z]{24,34})$/i.test(rawSecret)) {
      return null;
    }

    // Fast path for raw 64-char hex 32-byte key when curve is known
    const hexClean = rawSecret.replace(/^0x/i, '');
    if (/^[0-9a-fA-F]{64}$/.test(hexClean) && preferredCurve) {
      try {
        const keyBytes = hexToBytes(hexClean);
        const pub = derivePublicKey(keyBytes, preferredCurve);
        return {
          source: 'secret-hex',
          format: preferredCurve === 'ed25519' ? 'Raw 256-bit Ed25519 Seed Hex' : 'Raw 256-bit secp256k1 Key Hex',
          curve: preferredCurve,
          key: keyBytes,
          secret: hexClean.toLowerCase(),
          publicKey: pub,
          publicHex: bytesToHex(pub),
          addresses: deriveAllAddresses(pub, preferredCurve),
          status: 'verified',
        };
      } catch {
        // fall through to parser
      }
    }

    const parsed = parseSecretsFromText(rawSecret, 'wallet-policy');
    if (parsed.length > 0) {
      if (preferredCurve) {
        const match = parsed.find((p) => p.curve === preferredCurve);
        if (match) return match;
      }
      return parsed[0];
    }
  }

  const rawPhrase = typeof phraseInput === 'string' ? phraseInput.trim() : '';
  if (rawPhrase && isValidBip39Mnemonic(rawPhrase)) {
    const parsed = parseSecretsFromText(rawPhrase, 'bip39');
    if (parsed.length > 0) {
      return preferredCurve ? parsed.find((p) => p.curve === preferredCurve) || parsed[0] : parsed[0];
    }
  }

  return null;
}

/**
 * Returns true strictly when a wallet record carries cryptographic secret material (or redacted server attestation)
 * capable of deriving its public addresses. Public-only / watch-only entries return false.
 */
export function hasWalletSecret(wallet: SecretWalletCandidate | null | undefined): boolean {
  if (!wallet || typeof wallet !== 'object') return false;
  if (wallet.hasSecret === true || wallet.hasPhrase === true) {
    const hasAddresses = Boolean(
      wallet.addresses && typeof wallet.addresses === 'object' && Object.keys(wallet.addresses as object).length > 0,
    );
    return hasAddresses || typeof wallet.publicKey === 'string';
  }
  const preferredCurve =
    wallet.curve === 'secp256k1' ? 'secp256k1' : wallet.curve === 'ed25519' ? 'ed25519' : undefined;
  return resolveSecretRecord(wallet.secret, wallet.phrase, preferredCurve) !== null;
}

export function filterSecretBackedWallets<T extends SecretWalletCandidate>(wallets: T[]): T[] {
  return wallets.filter((w) => hasWalletSecret(w));
}

export function getPrimaryWalletAddress(
  addresses: Record<string, string> | undefined | null,
): string {
  if (!addresses || typeof addresses !== 'object') return '';
  return (
    addresses.stellar ||
    addresses.solana ||
    addresses.ethereum ||
    addresses.bitcoin ||
    addresses['bitcoin-nested'] ||
    addresses['bitcoin-legacy'] ||
    addresses.xrpl ||
    addresses.tron ||
    addresses.injective ||
    addresses.litecoin ||
    Object.values(addresses).find((v) => typeof v === 'string' && v.trim().length > 0) ||
    ''
  );
}

/**
 * Deduplicates wallets that share the exact same cryptographic publicKey + curve
 * (e.g., when a key was derived in Console and also batch-uploaded), keeping the
 * richest named/HD-pathed record first without losing secret-backed status.
 */
export function deduplicateWallets<
  T extends SecretWalletCandidate & { id?: string; name?: string; hdPath?: string; addresses?: Record<string, string> },
>(wallets: T[]): T[] {
  const byFingerprint = new Map<string, T>();
  for (const w of wallets) {
    const primaryAddr = getPrimaryWalletAddress(w.addresses);
    const pub = typeof w.publicKey === 'string' ? w.publicKey.toLowerCase() : '';
    const curve = typeof w.curve === 'string' ? w.curve.toLowerCase() : '';
    const fingerprint = pub && curve ? `${curve}:${pub}` : primaryAddr ? `${curve}:${primaryAddr}` : String(w.id || Math.random());

    const existing = byFingerprint.get(fingerprint);
    if (!existing) {
      byFingerprint.set(fingerprint, w);
      continue;
    }

    const score = (item: T) =>
      (item.hdPath ? 4 : 0) +
      (item.name && !item.name.includes('…\n') && !item.name.startsWith('Batch ') ? 2 : 0) +
      (Object.keys(item.addresses || {}).length >= Object.keys(existing.addresses || {}).length ? 1 : 0) +
      (hasWalletSecret(item) ? 8 : 0);

    if (score(w) > score(existing)) {
      byFingerprint.set(fingerprint, w);
    }
  }
  return Array.from(byFingerprint.values());
}

