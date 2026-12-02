import {
  extractMnemonicsFromText,
  parseSecretsFromText,
  type ExtractedMnemonic,
  type ParsedSecretRecord,
} from '../lib/crypto';
import {
  detectNonWalletCredentials,
  extractEncryptedVaultBlobs,
  extractPublicAddressesFromText,
  inspectJwtTokens,
  type DecodedJwtMetadata,
  type EncryptedVaultBlob,
  type ExtractedPublicAddress,
} from '../lib/decipher';
import {
  CHUNK_OVERLAP,
  CHUNK_SIZE,
  MAX_TEXTAREA_SAMPLE_CHARS,
  decodeChunkToScannableText,
  inspectBinaryContainerMetadata,
  type FileScanAggregate,
  type StegoFileArtifact,
  type UploadProgressSnapshot,
} from '../lib/fileScanner';

interface WorkerInputMessage {
  files: File[];
  originTab: 'key' | 'phrase' | 'decipher' | 'stego' | 'batch';
}

const ctx = self as unknown as {
  onmessage: ((event: MessageEvent<WorkerInputMessage>) => void) | null;
  postMessage: (message: unknown) => void;
};

const MAX_PREVIEW_ADDRS = 2000;
const MAX_PREVIEW_VAULTS = 300;
const MAX_PREVIEW_JWTS = 100;
const MAX_PREVIEW_NON_WALLET = 300;
const MAX_PREVIEW_ARTIFACTS = 300;
const WORKER_BATCH_SLICE = 40;

ctx.onmessage = async (event: MessageEvent<WorkerInputMessage>) => {
  const { files, originTab } = event.data;
  const fileArr = Array.from(files || []);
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

  try {
    for (let fi = 0; fi < fileArr.length; fi++) {
      const file = fileArr[fi];
      const relName =
        (file as File & { webkitRelativePath?: string }).webkitRelativePath ||
        file.name ||
        `file-${fi + 1}`;
      if (fileNames.length < 1000) {
        fileNames.push(relName);
      }

      let fileSecrets = 0;
      let fileMnemonics = 0;
      let fileVaults = 0;
      let fileAddresses = 0;
      let fileDecodedChars = 0;
      let filePreviewTruncated = false;
      let containerMeta = {
        formatHint: file.size > 0 ? 'Arbitrary File' : 'Empty File',
        trailingBytesCount: 0,
      };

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
              ci === 0
                ? chunkText.length
                : Math.max(0, chunkText.length - Math.min(chunkText.length, CHUNK_OVERLAP));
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
            for (let b = 0; b < Math.max(1, newBatchSecrets.length); b += WORKER_BATCH_SLICE) {
              ctx.postMessage({
                type: 'batch',
                secrets: newBatchSecrets.slice(b, b + WORKER_BATCH_SLICE),
                mnemonics: b === 0 ? newBatchMnemonics : [],
              });
            }
          }

          const advance = ci === 0 ? end - start : Math.max(0, end - (start + CHUNK_OVERLAP));
          bytesReadGlobal += advance;
          const truncatedChars = Math.max(0, totalDecodedChars - textSample.length);

          const snapshot: UploadProgressSnapshot = {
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
          };
          ctx.postMessage({ type: 'progress', snapshot });

          if (end >= file.size) break;
        }
      } catch {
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

    const result: FileScanAggregate = {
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

    ctx.postMessage({ type: 'done', result });
  } catch (err) {
    ctx.postMessage({
      type: 'error',
      message: err instanceof Error ? err.message : 'Background worker scan failed',
    });
  }
};
