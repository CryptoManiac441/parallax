import { parseInfuraProjectIds } from './rpcFailover';

export interface ExtractedPublicAddress {
  network: string;
  networkId: string;
  address: string;
  path?: string;
}

export interface DecodedJwtMetadata {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  issuer?: string;
  subject?: string;
  audience?: string[];
  clientId?: string;
  issuedAtIso?: string;
  expiresAtIso?: string;
  isExpired?: boolean;
  preview: string;
}

export interface EncryptedVaultBlob {
  label: string;
  cipherBase64: string;
  saltBase64: string;
  ivRaw: string;
  iterations?: number;
}

export interface VaultDecryptResult {
  ok: boolean;
  plaintext?: string;
  method?: string;
  error?: string;
}

const BIP_PATH_RE = /m(?:\/\d+'?){2,6}/g;

function findNearestPath(text: string, index: number): string | undefined {
  const lineStart = text.lastIndexOf('\n', index) + 1;
  const rawLineEnd = text.indexOf('\n', index);
  const lineEnd = rawLineEnd === -1 ? text.length : rawLineEnd;
  const lineSlice = text.slice(lineStart, lineEnd);
  BIP_PATH_RE.lastIndex = 0;
  const sameLine = BIP_PATH_RE.exec(lineSlice);
  if (sameLine) return sameLine[0];

  const windowStart = Math.max(0, index - 120);
  const windowEnd = Math.min(text.length, index + 120);
  const slice = text.slice(windowStart, windowEnd);
  const relPos = index - windowStart;
  let bestPath: string | undefined;
  let bestDist = Infinity;
  BIP_PATH_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = BIP_PATH_RE.exec(slice)) !== null) {
    const dist = Math.abs(m.index - relPos);
    if (dist < bestDist) {
      bestDist = dist;
      bestPath = m[0];
    }
  }
  return bestPath;
}

export function extractPublicAddressesFromText(text: string): ExtractedPublicAddress[] {
  if (!text || !text.trim()) return [];
  const results: (ExtractedPublicAddress & { _pos: number })[] = [];
  const seen = new Set<string>();

  const pushUnique = (item: ExtractedPublicAddress, pos: number) => {
    const key = `${item.networkId}:${item.address}`;
    if (seen.has(key)) return;
    seen.add(key);
    results.push({ ...item, _pos: pos });
  };

  // 1. EVM 0x... (40 hex)
  for (const m of text.matchAll(/\b0x[a-fA-F0-9]{40}\b/g)) {
    const idx = m.index ?? 0;
    pushUnique(
      {
        network: 'Ethereum / EVM',
        networkId: 'ethereum',
        address: m[0],
        path: findNearestPath(text, idx),
      },
      idx,
    );
  }

  // 2. Bitcoin Bech32 (bc1q... / bc1p...)
  for (const m of text.matchAll(/\bbc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,65}\b/gi)) {
    const idx = m.index ?? 0;
    pushUnique(
      {
        network: 'Bitcoin (SegWit)',
        networkId: 'bitcoin',
        address: m[0],
        path: findNearestPath(text, idx),
      },
      idx,
    );
  }

  // 3. Stellar G...
  for (const m of text.matchAll(/\bG[A-Z2-7]{55}\b/g)) {
    const idx = m.index ?? 0;
    pushUnique(
      {
        network: 'Stellar',
        networkId: 'stellar',
        address: m[0],
        path: findNearestPath(text, idx),
      },
      idx,
    );
  }

  // 4. XRPL r...
  for (const m of text.matchAll(/\br[1-9A-HJ-NP-Za-km-z]{24,34}\b/g)) {
    const idx = m.index ?? 0;
    const path = findNearestPath(text, idx);
    const context = text.slice(Math.max(0, idx - 60), idx + 60).toLowerCase();
    if (path?.includes("144'") || /\b(xrp|xrpl|ripple)\b/.test(context)) {
      pushUnique({ network: 'XRPL', networkId: 'xrpl', address: m[0], path }, idx);
    }
  }

  // 5. Tron T...
  for (const m of text.matchAll(/\bT[1-9A-HJ-NP-Za-km-z]{33}\b/g)) {
    const idx = m.index ?? 0;
    pushUnique(
      {
        network: 'Tron',
        networkId: 'tron',
        address: m[0],
        path: findNearestPath(text, idx),
      },
      idx,
    );
  }

  // 6. Cosmos Bech32 chains
  const cosmosMap: { prefix: string; id: string; name: string }[] = [
    { prefix: 'cosmos1', id: 'cosmos', name: 'Cosmos Hub' },
    { prefix: 'thor1', id: 'thorchain', name: 'THORChain' },
    { prefix: 'secret1', id: 'secret', name: 'Secret Network' },
    { prefix: 'kava1', id: 'kava', name: 'Kava' },
    { prefix: 'terra1', id: 'terra', name: 'Terra' },
    { prefix: 'agoric1', id: 'agoric', name: 'Agoric' },
    { prefix: 'band1', id: 'band', name: 'Band Protocol' },
    { prefix: 'regen1', id: 'regen', name: 'Regen Network' },
    { prefix: 'osmo1', id: 'osmosis', name: 'Osmosis' },
  ];
  for (const c of cosmosMap) {
    const re = new RegExp(`\\b${c.prefix}[a-z0-9]{38,58}\\b`, 'g');
    for (const m of text.matchAll(re)) {
      const idx = m.index ?? 0;
      pushUnique(
        {
          network: c.name,
          networkId: c.id,
          address: m[0],
          path: findNearestPath(text, idx),
        },
        idx,
      );
    }
  }

  // 7. Solana Base58 (32-44 chars, matched when Solana / 501' context appears nearby or on the line)
  for (const m of text.matchAll(/\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/g)) {
    const token = m[0];
    if (token.startsWith('0x') || token.startsWith('T') || token.startsWith('G') || token.startsWith('S')) continue;
    const idx = m.index ?? 0;
    const context = text.slice(Math.max(0, idx - 80), idx + 80).toLowerCase();
    const path = findNearestPath(text, idx);
    if (path?.includes("501'") || /\b(sol|solana)\b/.test(context)) {
      pushUnique(
        {
          network: 'Solana',
          networkId: 'solana',
          address: token,
          path,
        },
        idx,
      );
    }
  }

  results.sort((a, b) => a._pos - b._pos);
  return results.map(({ _pos, ...rest }) => rest);
}

function decodeBase64UrlToText(b64u: string): string {
  const padLen = (4 - (b64u.length % 4)) % 4;
  const b64 = b64u.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(b64, 'base64').toString('utf8');
  }
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

export function inspectJwtTokens(text: string): DecodedJwtMetadata[] {
  if (!text || !text.trim()) return [];
  const out: DecodedJwtMetadata[] = [];
  const seen = new Set<string>();

  for (const m of text.matchAll(/\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*\b/g)) {
    const raw = m[0];
    if (seen.has(raw)) continue;
    seen.add(raw);
    const parts = raw.split('.');
    try {
      const header = JSON.parse(decodeBase64UrlToText(parts[0])) as Record<string, unknown>;
      const payload = JSON.parse(decodeBase64UrlToText(parts[1])) as Record<string, unknown>;
      const expSec = typeof payload.exp === 'number' ? payload.exp : undefined;
      const iatSec = typeof payload.iat === 'number' ? payload.iat : undefined;
      const audRaw = payload.aud;
      const audience = Array.isArray(audRaw)
        ? audRaw.map(String)
        : typeof audRaw === 'string'
          ? [audRaw]
          : undefined;
      out.push({
        header,
        payload,
        issuer: typeof payload.iss === 'string' ? payload.iss : undefined,
        subject: typeof payload.sub === 'string' ? payload.sub : undefined,
        audience,
        clientId: typeof payload.client_id === 'string' ? payload.client_id : undefined,
        issuedAtIso: iatSec ? new Date(iatSec * 1000).toISOString() : undefined,
        expiresAtIso: expSec ? new Date(expSec * 1000).toISOString() : undefined,
        isExpired: expSec ? expSec * 1000 < Date.now() : undefined,
        preview: `${raw.slice(0, 18)}…${raw.slice(-8)}`,
      });
    } catch {
      // Ignore malformed JWT-like tokens
    }
  }
  return out;
}

export function extractEncryptedVaultBlobs(text: string): EncryptedVaultBlob[] {
  if (!text || !text.trim()) return [];
  const blobs: EncryptedVaultBlob[] = [];

  // 1. JSON vault object(s) { data/cipher, salt, iv }
  for (const m of text.matchAll(/\{[^{}]*"(?:data|cipher|Cipher)"[^{}]*"(?:iv|IV)"[^{}]*\}/gi)) {
    try {
      const parsed = JSON.parse(m[0]) as Record<string, unknown>;
      const cipherBase64 = String(parsed.data || parsed.cipher || parsed.Cipher || '').trim();
      const saltBase64 = String(parsed.salt || parsed.Salt || '').trim();
      const ivRaw = String(parsed.iv || parsed.IV || '').trim();
      if (cipherBase64 && ivRaw) {
        blobs.push({ label: 'JSON Vault Payload', cipherBase64, saltBase64, ivRaw });
      }
    } catch {
      // ignore invalid JSON fragments
    }
  }

  // 2. Key-Value text dump: Cipher: ..., PBKDF2 Salt / Salt: ..., PBKDF2 IV / IV: ..., Iterations: ...
  const cipherMatch = text.match(/\bCipher\s*[:=]\s*([A-Za-z0-9+/=]{16,})/i);
  const saltMatch = text.match(/\b(?:PBKDF2\s+)?Salt\s*[:=]\s*([A-Za-z0-9+/=]{8,})/i);
  const ivMatch = text.match(/\b(?:PBKDF2\s+)?IV\s*[:=]\s*([0-9a-fA-F]{24,64}|[A-Za-z0-9+/=]{16,})/i);
  const iterMatch = text.match(/\bIterations\s*[:=]\s*(\d{3,7})\b/i);
  const iterations = iterMatch ? parseInt(iterMatch[1], 10) : undefined;

  if (cipherMatch && ivMatch) {
    const alreadyExists = blobs.some(
      (b) => b.cipherBase64 === cipherMatch[1] && b.ivRaw === ivMatch[1],
    );
    if (!alreadyExists) {
      blobs.push({
        label: 'Encrypted Snap / Vault Dump',
        cipherBase64: cipherMatch[1],
        saltBase64: saltMatch ? saltMatch[1] : '',
        ivRaw: ivMatch[1],
        iterations,
      });
    }
  } else if ((saltMatch || ivMatch) && blobs.length === 0) {
    blobs.push({
      label: 'Snap PBKDF2 Parameters (Cipher needed)',
      cipherBase64: cipherMatch ? cipherMatch[1] : '',
      saltBase64: saltMatch ? saltMatch[1] : '',
      ivRaw: ivMatch ? ivMatch[1] : '',
      iterations,
    });
  }

  return blobs;
}

function base64ToUint8Array(b64: string): Uint8Array {
  const clean = b64.trim();
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(clean, 'base64'));
  }
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function parseIvBytes(ivRaw: string): Uint8Array {
  const clean = ivRaw.trim().replace(/^0x/i, '');
  if (/^[0-9a-fA-F]+$/.test(clean) && clean.length >= 24 && clean.length % 2 === 0) {
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }
  return base64ToUint8Array(ivRaw);
}

function parseDirectAesKey(input: string): Uint8Array | null {
  const clean = input.trim().replace(/^0x/i, '');
  if (/^[0-9a-fA-F]{64}$/.test(clean)) {
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  if (/^[A-Za-z0-9+/]{43}=?$/.test(input.trim())) {
    const decoded = base64ToUint8Array(input.trim());
    if (decoded.length === 32) return decoded;
  }
  return null;
}

function toWebCryptoBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

export async function decryptVaultBlob(params: {
  cipherBase64: string;
  saltBase64: string;
  ivRaw: string;
  passwordOrKey: string;
  iterations?: number;
}): Promise<VaultDecryptResult> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    return { ok: false, error: 'WebCrypto subtle API unavailable in this environment.' };
  }
  const cipherText = params.cipherBase64.trim();
  const ivText = params.ivRaw.trim();
  const secret = params.passwordOrKey;
  if (!cipherText || !ivText || !secret) {
    return { ok: false, error: 'Provide Cipher, IV, and password or 256-bit key.' };
  }

  let cipherBytes: Uint8Array<ArrayBuffer>;
  let ivBytes: Uint8Array<ArrayBuffer>;
  try {
    cipherBytes = toWebCryptoBytes(base64ToUint8Array(cipherText));
    ivBytes = toWebCryptoBytes(parseIvBytes(ivText));
  } catch {
    return { ok: false, error: 'Malformed Base64 cipher or IV bytes.' };
  }

  // 1. Direct 32-byte AES-256 key attempt (if user supplied raw 64-hex or 44-char base64 key)
  const rawKey = parseDirectAesKey(secret);
  if (rawKey) {
    try {
      const aesKey = await subtle.importKey('raw', toWebCryptoBytes(rawKey), { name: 'AES-GCM' }, false, ['decrypt']);
      const plainBuf = await subtle.decrypt({ name: 'AES-GCM', iv: ivBytes }, aesKey, cipherBytes);
      return {
        ok: true,
        plaintext: new TextDecoder().decode(plainBuf),
        method: 'AES-256-GCM (direct 256-bit key)',
      };
    } catch {
      // Fall through to PBKDF2 in case password happened to be 43 base64 chars
    }
  }

  // 2. PBKDF2-SHA256 + AES-256-GCM (MetaMask / Snap / quick-crypto iteration profiles)
  const saltBytes = toWebCryptoBytes(
    params.saltBase64.trim() ? base64ToUint8Array(params.saltBase64.trim()) : new Uint8Array(0),
  );
  const keyMaterial = await subtle.importKey(
    'raw',
    toWebCryptoBytes(new TextEncoder().encode(secret)),
    { name: 'PBKDF2' },
    false,
    ['deriveKey'],
  );

  const iterationCandidates = Array.from(
    new Set(
      [params.iterations, 600000, 10000, 100000, 5000].filter(
        (n): n is number => typeof n === 'number' && Number.isFinite(n) && n > 0,
      ),
    ),
  );

  for (const iterations of iterationCandidates) {
    try {
      const derivedKey = await subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt: saltBytes,
          iterations,
          hash: 'SHA-256',
        },
        keyMaterial,
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt'],
      );
      const plainBuf = await subtle.decrypt({ name: 'AES-GCM', iv: ivBytes }, derivedKey, cipherBytes);
      return {
        ok: true,
        plaintext: new TextDecoder().decode(plainBuf),
        method: `AES-256-GCM + PBKDF2-SHA256 (${iterations.toLocaleString()} iter)`,
      };
    } catch {
      // Try next iteration profile
    }
  }

  return {
    ok: false,
    error: 'Authentication tag mismatch — verify password/key, salt, IV, and cipher bytes.',
  };
}

export function buildInfuraGasApiUrls(
  chainId: number,
  env: Record<string, string | undefined>,
): { urls: string[]; baseUrl: string } {
  const rawBase = (env.INFURA_GAS_API_BASE_URL || '').trim().replace(/^["']|["']$/g, '').trim();
  let baseUrl = 'https://gas.api.infura.io/v3';
  let embeddedId = '';

  if (rawBase && !/^https?:\/\/(www\.)?infura\.io\/?$/i.test(rawBase)) {
    const withProto = /^https?:\/\//i.test(rawBase) ? rawBase : `https://${rawBase}`;
    try {
      const parsed = new URL(withProto);
      if (parsed.hostname.includes('infura.io')) {
        const clean = `${parsed.protocol}//${parsed.host}${parsed.pathname}`.replace(/\/+$/, '');
        const embeddedMatch = clean.match(/^(https?:\/\/gas\.api\.infura\.io\/v3)\/([a-zA-Z0-9_-]{8,})$/i);
        if (embeddedMatch) {
          baseUrl = embeddedMatch[1];
          embeddedId = embeddedMatch[2];
        } else if (/\/v3$/i.test(clean)) {
          baseUrl = clean;
        }
      }
    } catch {
      baseUrl = 'https://gas.api.infura.io/v3';
    }
  }

  const ids = parseInfuraProjectIds(env).map((id) => id.replace(/^["']|["']$/g, '').trim());
  const alt = (env.INFURA_ALT_PROJECT_ID || '').trim().replace(/^["']|["']$/g, '').trim();
  const orderedIds = Array.from(new Set([embeddedId, ...ids, alt].filter((id) => /^[a-zA-Z0-9_-]{8,}$/.test(id))));
  return {
    urls: orderedIds.map((id) => `${baseUrl}/${id}/networks/${chainId}/suggestedGasFees`),
    baseUrl,
  };
}

export function buildInfuraGasApiUrl(
  chainId: number,
  env: Record<string, string | undefined>,
): { url: string | null; baseUrl: string } {
  const { urls, baseUrl } = buildInfuraGasApiUrls(chainId, env);
  return {
    url: urls[0] || null,
    baseUrl,
  };
}

export function detectNonWalletCredentials(text: string): string[] {
  if (!text || !text.trim()) return [];
  const findings: string[] = [];
  if (/\bpostgresql:\/\/|database\s*url\b/i.test(text)) findings.push('Database URL / Password');
  if (/\bsupabase\b/i.test(text)) findings.push('Supabase Credentials');
  if (/\bjwt\s*secret\b/i.test(text)) findings.push('JWT Secret');
  if (/\bencryption\s*key\b/i.test(text)) findings.push('Encryption Key');
  if (/\b(totp|password|passwords\.csv|apple\s*id|icloud\s*password)\b/i.test(text)) {
    findings.push('Account Passwords / TOTP');
  }
  if (/\b(aws\s*iam|administratoraccess|trigger\.dev|tr_dev_)\b/i.test(text)) {
    findings.push('Cloud / API Service Keys');
  }
  if (/\b(INFURA_PROJECT_ID|quiknode\.pro|[A-Z0-9_]+_RPC_URL)\b/.test(text)) {
    findings.push('RPC / Infura / QuickNode Endpoints');
  }
  return findings;
}
