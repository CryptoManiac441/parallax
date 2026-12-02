import {
  extractMnemonicsFromText,
  parseSecretsFromText,
  type ExtractedMnemonic,
  type ParsedSecretRecord,
} from './crypto';
import {
  detectNonWalletCredentials,
  extractEncryptedVaultBlobs,
  extractPublicAddressesFromText,
  inspectJwtTokens,
  type DecodedJwtMetadata,
  type EncryptedVaultBlob,
  type ExtractedPublicAddress,
} from './decipher';

export interface StegoFileArtifact {
  fileName: string;
  sizeBytes: number;
  mimeType: string;
  formatHint: string;
  trailingBytesCount: number;
  secretsFound: number;
  mnemonicsFound: number;
  vaultsFound: number;
  addressesFound: number;
  decodedChars: number;
  previewTruncated: boolean;
}

export interface UploadProgressSnapshot {
  phase: 'scanning' | 'syncing' | 'complete' | 'error';
  lockedIn: boolean;
  originTab: 'key' | 'phrase' | 'decipher' | 'stego' | 'batch';
  fileIndex: number;
  totalFiles: number;
  fileName: string;
  chunkIndex: number;
  totalChunks: number;
  bytesRead: number;
  totalBytes: number;
  totalDecodedChars: number;
  previewChars: number;
  truncatedChars: number;
  isPreviewTruncated: boolean;
  secretsFound: number;
  mnemonicsFound: number;
  addressesFound: number;
  vaultsFound: number;
  nonWalletCredsFound: number;
  walletsSynced: number;
  retryCount: number;
  recentArtifacts: StegoFileArtifact[];
  truncatedFileNames: string[];
  errorMessage?: string;
}

export interface FileScanAggregate {
  fileCount: number;
  totalBytes: number;
  fileNames: string[];
  textSample: string;
  textTruncated: boolean;
  totalDecodedChars: number;
  previewChars: number;
  truncatedChars: number;
  truncatedFileNames: string[];
  secrets: ParsedSecretRecord[];
  mnemonics: ExtractedMnemonic[];
  addresses: ExtractedPublicAddress[];
  jwts: DecodedJwtMetadata[];
  vaultBlobs: EncryptedVaultBlob[];
  nonWalletCreds: string[];
  fileArtifacts: StegoFileArtifact[];
}

export const CHUNK_SIZE = 2 * 1024 * 1024; // 2 MiB chunks
export const CHUNK_OVERLAP = 8 * 1024; // 8 KiB overlap prevents split keys/mnemonics across chunks
export const MAX_TEXTAREA_SAMPLE_CHARS = 250_000;

/**
 * Unthrottled macrotask yield: unlike setTimeout(0), MessageChannel keeps running at full speed
 * even when the user switches browser tabs or minimizes/switches OS windows.
 */
function yieldWithoutBackgroundThrottle(): Promise<void> {
  if (typeof MessageChannel !== 'undefined') {
    return new Promise((resolve) => {
      const ch = new MessageChannel();
      ch.port1.onmessage = () => {
        ch.port1.close();
        ch.port2.close();
        resolve();
      };
      ch.port2.postMessage(undefined);
    });
  }
  return new Promise((resolve) => setTimeout(resolve, 0));
}

/**
 * Extracts readable UTF-8 text plus printable ASCII runs from arbitrary binary files
 * (PNG, JPEG, PDF, SQLite, LevelDB, binary dumps) without rejecting any file format.
 */
export function decodeChunkToScannableText(bytes: Uint8Array): string {
  const decoder = new TextDecoder('utf-8', { fatal: false });
  const utf8 = decoder.decode(bytes);
  let controlCount = 0;
  const sampleLen = Math.min(bytes.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i];
    if (b < 9 || (b > 13 && b < 32) || b === 127) controlCount++;
  }
  if (sampleLen === 0 || controlCount / sampleLen < 0.1) {
    return utf8;
  }

  const runs: string[] = [];
  let current = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) {
      current += String.fromCharCode(b);
    } else {
      if (current.trim().length >= 6) {
        runs.push(current.trim());
      }
      current = '';
    }
  }
  if (current.trim().length >= 6) {
    runs.push(current.trim());
  }
  return runs.join('\n');
}

export function inspectBinaryContainerMetadata(headBytes: Uint8Array, tailBytes: Uint8Array, fileSize: number): {
  formatHint: string;
  trailingBytesCount: number;
} {
  if (
    headBytes.length >= 8 &&
    headBytes[0] === 0x89 &&
    headBytes[1] === 0x50 &&
    headBytes[2] === 0x4e &&
    headBytes[3] === 0x47
  ) {
    const iend = [0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82];
    let trailing = 0;
    for (let i = tailBytes.length - iend.length; i >= 0; i--) {
      let match = true;
      for (let j = 0; j < iend.length; j++) {
        if (tailBytes[i + j] !== iend[j]) {
          match = false;
          break;
        }
      }
      if (match) {
        trailing = tailBytes.length - (i + iend.length);
        break;
      }
    }
    return { formatHint: 'PNG Image', trailingBytesCount: trailing };
  }

  if (headBytes.length >= 3 && headBytes[0] === 0xff && headBytes[1] === 0xd8 && headBytes[2] === 0xff) {
    let trailing = 0;
    for (let i = tailBytes.length - 2; i >= 0; i--) {
      if (tailBytes[i] === 0xff && tailBytes[i + 1] === 0xd9) {
        trailing = tailBytes.length - (i + 2);
        break;
      }
    }
    return { formatHint: 'JPEG Image', trailingBytesCount: trailing };
  }

  if (
    headBytes.length >= 4 &&
    headBytes[0] === 0x25 &&
    headBytes[1] === 0x50 &&
    headBytes[2] === 0x44 &&
    headBytes[3] === 0x46
  ) {
    return { formatHint: 'PDF Document', trailingBytesCount: 0 };
  }

  if (headBytes.length >= 2 && headBytes[0] === 0x50 && headBytes[1] === 0x4b) {
    return { formatHint: 'ZIP / Archive', trailingBytesCount: 0 };
  }

  const firstChar = String.fromCharCode(headBytes[0] || 0).trim();
  if (firstChar === '{' || firstChar === '[') {
    return { formatHint: 'JSON / Keystore', trailingBytesCount: 0 };
  }

  return { formatHint: fileSize > 0 ? 'Arbitrary File' : 'Empty File', trailingBytesCount: 0 };
}

/**
 * Streams and scans any list of Files (any MIME/extension, any size, unlimited count,
 * unlimited extracted keys) using 2 MiB overlapping byte slices, emitting live progress
 * and explicit truncation metadata throughout the upload. Isolated against per-file errors
 * and unthrottled across background browser tabs/windows.
 */
const MAX_PREVIEW_ADDRS = 2000;
const MAX_PREVIEW_VAULTS = 300;
const MAX_PREVIEW_JWTS = 100;
const MAX_PREVIEW_NON_WALLET = 300;
const MAX_PREVIEW_ARTIFACTS = 300;
const MAIN_THREAD_BATCH_SLICE = 40;

async function scanUploadedFilesMainThread(
  fileArr: File[],
  onProgress?: (info: UploadProgressSnapshot) => void,
  onSecretsBatch?: (newSecrets: ParsedSecretRecord[], newMnemonics: ExtractedMnemonic[]) => void,
  originTab: 'key' | 'phrase' | 'decipher' | 'stego' | 'batch' = 'decipher',
): Promise<FileScanAggregate> {
  const totalBytesAll = fileArr.reduce((sum, f) => sum + f.size, 0);
  let bytesReadGlobal = 0;

  const secretMap = new Map<string, ParsedSecretRecord>();
  const mnemonicMap = new Map<string, ExtractedMnemonic>();
  const addressMap = new Map<string, ExtractedPublicAddress>();
  const jwtMap = new Map<string, DecodedJwtMetadata>();
  const vaultMap = new Map<string, EncryptedVaultBlob>();
  const nonWalletSet = new Set<string>();
  const fileArtifacts: StegoFileArtifact[] = [];
  const truncatedFileSet = new Set<string>();
  const fileNames: string[] = [];
  let textSample = '';
  let totalDecodedChars = 0;
  let totalAddressesCount = 0;
  let totalVaultsCount = 0;
  let totalNonWalletCount = 0;

  for (let fi = 0; fi < fileArr.length; fi++) {
    const file = fileArr[fi];
    const relName = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name || `file-${fi + 1}`;
    if (fileNames.length < 1000) {
      fileNames.push(relName);
    }

    let fileSecrets = 0;
    let fileMnemonics = 0;
    let fileVaults = 0;
    let fileAddresses = 0;
    let fileDecodedChars = 0;
    let filePreviewTruncated = false;
    let containerMeta = { formatHint: file.size > 0 ? 'Arbitrary File' : 'Empty File', trailingBytesCount: 0 };

    try {
      const headSlice = new Uint8Array(await file.slice(0, Math.min(file.size, 64)).arrayBuffer());
      const tailSlice = new Uint8Array(
        await file.slice(Math.max(0, file.size - 65536), file.size).arrayBuffer(),
      );
      containerMeta = inspectBinaryContainerMetadata(headSlice, tailSlice, file.size);

      const step = CHUNK_SIZE - CHUNK_OVERLAP;
      const totalChunks = Math.max(1, Math.ceil(file.size / step));

      for (let ci = 0; ci < totalChunks; ci++) {
        const start = ci * step;
        const end = Math.min(file.size, start + CHUNK_SIZE);
        let chunkText = '';

        try {
          const buf = new Uint8Array(await file.slice(start, end).arrayBuffer());
          chunkText = decodeChunkToScannableText(buf);
        } catch {
          chunkText = '';
        }

        const newBatchSecrets: ParsedSecretRecord[] = [];
        const newBatchMnemonics: ExtractedMnemonic[] = [];

        if (chunkText.length > 0) {
          const addedChars =
            ci === 0 ? chunkText.length : Math.max(0, chunkText.length - Math.min(chunkText.length, CHUNK_OVERLAP));
          totalDecodedChars += addedChars;
          fileDecodedChars += addedChars;

          if (textSample.length < MAX_TEXTAREA_SAMPLE_CHARS && chunkText.trim()) {
            const remaining = MAX_TEXTAREA_SAMPLE_CHARS - textSample.length;
            if (chunkText.length > remaining) {
              filePreviewTruncated = true;
              truncatedFileSet.add(relName);
            }
            textSample += (textSample ? '\n' : '') + chunkText.slice(0, remaining);
          } else if (chunkText.trim()) {
            filePreviewTruncated = true;
            truncatedFileSet.add(relName);
          }
        }

        if (chunkText.trim()) {
          const secrets = parseSecretsFromText(chunkText, relName, { skipMnemonics: true });
          for (const s of secrets) {
            const key = `${s.curve}:${s.secret}:${s.hdPath || ''}`;
            if (!secretMap.has(key)) {
              secretMap.set(key, s);
              newBatchSecrets.push(s);
              fileSecrets++;
            }
          }

          const mnemonics = extractMnemonicsFromText(chunkText);
          for (const m of mnemonics) {
            if (!mnemonicMap.has(m.mnemonic)) {
              const entry = {
                label: m.label || relName,
                mnemonic: m.mnemonic,
              };
              mnemonicMap.set(m.mnemonic, entry);
              newBatchMnemonics.push(entry);
              fileMnemonics++;
            }
          }

          const addresses = extractPublicAddressesFromText(chunkText);
          for (const a of addresses) {
            const key = `${a.networkId}:${a.address}`;
            if (!addressMap.has(key)) {
              totalAddressesCount++;
              fileAddresses++;
              if (addressMap.size < MAX_PREVIEW_ADDRS) {
                addressMap.set(key, a);
              }
            }
          }

          const jwts = inspectJwtTokens(chunkText);
          for (const j of jwts) {
            if (jwtMap.size < MAX_PREVIEW_JWTS && !jwtMap.has(j.preview)) {
              jwtMap.set(j.preview, j);
            }
          }

          const vaults = extractEncryptedVaultBlobs(chunkText);
          for (const v of vaults) {
            const key = `${v.cipherBase64}:${v.saltBase64}:${v.ivRaw}`;
            if (!vaultMap.has(key)) {
              totalVaultsCount++;
              fileVaults++;
              if (vaultMap.size < MAX_PREVIEW_VAULTS) {
                vaultMap.set(key, v);
              }
            }
          }

          const nonWallet = detectNonWalletCredentials(chunkText);
          for (const cred of nonWallet) {
            if (!nonWalletSet.has(cred)) {
              totalNonWalletCount++;
              if (nonWalletSet.size < MAX_PREVIEW_NON_WALLET) {
                nonWalletSet.add(cred);
              }
            }
          }
        }

        if (newBatchSecrets.length > 0 || newBatchMnemonics.length > 0) {
          for (let b = 0; b < Math.max(1, newBatchSecrets.length); b += MAIN_THREAD_BATCH_SLICE) {
            onSecretsBatch?.(
              newBatchSecrets.slice(b, b + MAIN_THREAD_BATCH_SLICE),
              b === 0 ? newBatchMnemonics : [],
            );
          }
        }

        const advance = ci === 0 ? end - start : Math.max(0, end - (start + CHUNK_OVERLAP));
        bytesReadGlobal += advance;
        const truncatedChars = Math.max(0, totalDecodedChars - textSample.length);

        onProgress?.({
          phase: 'scanning',
          lockedIn: true,
          originTab,
          fileIndex: fi + 1,
          totalFiles: fileArr.length,
          fileName: relName,
          chunkIndex: ci + 1,
          totalChunks,
          bytesRead: Math.min(totalBytesAll, bytesReadGlobal),
          totalBytes: totalBytesAll,
          totalDecodedChars,
          previewChars: textSample.length,
          truncatedChars,
          isPreviewTruncated: truncatedChars > 0 || truncatedFileSet.size > 0,
          secretsFound: secretMap.size,
          mnemonicsFound: mnemonicMap.size,
          addressesFound: totalAddressesCount,
          vaultsFound: totalVaultsCount,
          nonWalletCredsFound: totalNonWalletCount,
          walletsSynced: 0,
          retryCount: 0,
          recentArtifacts: fileArtifacts.slice(-12),
          truncatedFileNames: Array.from(truncatedFileSet).slice(0, 100),
        });

        if (ci < totalChunks - 1 || fi < fileArr.length - 1) {
          await yieldWithoutBackgroundThrottle();
        }

        if (end >= file.size) break;
      }
    } catch {
      // Isolate any unreadable file so the locked-in batch upload never aborts
      containerMeta = { formatHint: 'Skipped Unreadable Slice', trailingBytesCount: 0 };
      bytesReadGlobal = Math.min(totalBytesAll, bytesReadGlobal + file.size);
    }

    if (fileArtifacts.length < MAX_PREVIEW_ARTIFACTS) {
      fileArtifacts.push({
        fileName: relName,
        sizeBytes: file.size,
        mimeType: file.type || 'application/octet-stream',
        formatHint: containerMeta.formatHint,
        trailingBytesCount: containerMeta.trailingBytesCount,
        secretsFound: fileSecrets,
        mnemonicsFound: fileMnemonics,
        vaultsFound: fileVaults,
        addressesFound: fileAddresses,
        decodedChars: fileDecodedChars,
        previewTruncated: filePreviewTruncated,
      });
    }
  }

  const finalTruncatedChars = Math.max(0, totalDecodedChars - textSample.length);
  const truncatedFileNames = Array.from(truncatedFileSet).slice(0, 100);

  return {
    fileCount: fileArr.length,
    totalBytes: totalBytesAll,
    fileNames,
    textSample,
    textTruncated: finalTruncatedChars > 0 || truncatedFileNames.length > 0,
    totalDecodedChars,
    previewChars: textSample.length,
    truncatedChars: finalTruncatedChars,
    truncatedFileNames,
    secrets: Array.from(secretMap.values()),
    mnemonics: Array.from(mnemonicMap.values()),
    addresses: Array.from(addressMap.values()),
    jwts: Array.from(jwtMap.values()),
    vaultBlobs: Array.from(vaultMap.values()),
    nonWalletCreds: Array.from(nonWalletSet.values()),
    fileArtifacts,
  };
}

/**
 * Streams and scans any list of Files (any MIME/extension, any size, unlimited count,
 * unlimited extracted keys). Offloads decoding & pattern extraction to a dedicated Web Worker
 * when running in a browser so tab switches and React route changes never drop or throttle uploads.
 */
export async function scanUploadedFiles(
  files: FileList | File[],
  onProgress?: (info: UploadProgressSnapshot) => void,
  onSecretsBatch?: (newSecrets: ParsedSecretRecord[], newMnemonics: ExtractedMnemonic[]) => void,
  originTab: 'key' | 'phrase' | 'decipher' | 'stego' | 'batch' = 'decipher',
): Promise<FileScanAggregate> {
  const fileArr = Array.from(files);

  if (typeof Worker !== 'undefined' && typeof window !== 'undefined') {
    let workerStartedProgress = false;
    try {
      return await new Promise<FileScanAggregate>((resolve, reject) => {
        const worker = new Worker(new URL('../workers/scanWorker.ts', import.meta.url), {
          type: 'module',
        });

        const cleanup = () => {
          worker.onmessage = null;
          worker.onerror = null;
          worker.terminate();
        };

        worker.onmessage = (event: MessageEvent) => {
          const msg = event.data as
            | { type: 'batch'; secrets: ParsedSecretRecord[]; mnemonics: ExtractedMnemonic[] }
            | { type: 'progress'; snapshot: UploadProgressSnapshot }
            | { type: 'done'; result: FileScanAggregate }
            | { type: 'error'; message: string };

          if (msg.type === 'batch') {
            workerStartedProgress = true;
            onSecretsBatch?.(msg.secrets, msg.mnemonics);
          } else if (msg.type === 'progress') {
            workerStartedProgress = true;
            onProgress?.(msg.snapshot);
          } else if (msg.type === 'done') {
            cleanup();
            resolve(msg.result);
          } else if (msg.type === 'error') {
            cleanup();
            reject(new Error(msg.message));
          }
        };

        worker.onerror = (err) => {
          cleanup();
          reject(err instanceof ErrorEvent ? new Error(err.message) : new Error('Worker error'));
        };

        worker.postMessage({ files: fileArr, originTab });
      });
    } catch {
      if (!workerStartedProgress) {
        return scanUploadedFilesMainThread(fileArr, onProgress, onSecretsBatch, originTab);
      }
    }
  }

  return scanUploadedFilesMainThread(fileArr, onProgress, onSecretsBatch, originTab);
}
