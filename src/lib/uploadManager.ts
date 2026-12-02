import { useSyncExternalStore } from 'react';
import {
  parseSecretsFromText,
  type ExtractedMnemonic,
  type ParsedSecretRecord,
} from './crypto';
import type { WalletFileRecord } from './atlasEngine';
import {
  scanUploadedFiles,
  type FileScanAggregate,
  type UploadProgressSnapshot,
} from './fileScanner';
import { filterSecretBackedWallets } from './walletPolicy';

export type UploadOriginTab = 'key' | 'phrase' | 'decipher' | 'stego' | 'batch';

export interface PersistedUploadJob {
  id: string;
  originTab: UploadOriginTab;
  phase: 'scanning' | 'syncing' | 'complete' | 'error';
  fileCount: number;
  totalBytes: number;
  fileNames: string[];
  secretsFound: number;
  mnemonicsFound: number;
  addressesFound: number;
  walletsSynced: number;
  updatedAt: string;
  errorMessage?: string;
}

export interface UploadManagerState {
  activeLock: boolean;
  report: UploadProgressSnapshot | null;
  resultsByTab: Partial<Record<UploadOriginTab, FileScanAggregate>>;
  liveWallets: WalletFileRecord[];
  recentJobs: PersistedUploadJob[];
  lastSaveNotice: string | null;
  lastCompletedActionUrl: string | null;
  lastRevision: number;
}

const IDB_NAME = 'parallax-jobs';
const IDB_STORE = 'jobs';

// Pending batch retry queue lives strictly in memory so raw secrets never persist to Web Storage
let inMemoryPendingRetryQueue: WalletFileRecord[] = [];

let state: UploadManagerState = {
  activeLock: false,
  report: null,
  resultsByTab: {},
  liveWallets: [],
  recentJobs: [],
  lastSaveNotice: null,
  lastCompletedActionUrl: null,
  lastRevision: 0,
};

const listeners = new Set<() => void>();

function emitChange() {
  state = { ...state, lastRevision: state.lastRevision + 1 };
  for (const fn of listeners) {
    try {
      fn();
    } catch {
      // isolate subscriber errors
    }
  }
}

export function getUploadManagerSnapshot(): UploadManagerState {
  return state;
}

export function subscribeUploadManager(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function useUploadManager(): UploadManagerState {
  return useSyncExternalStore(subscribeUploadManager, getUploadManagerSnapshot, getUploadManagerSnapshot);
}

export function dismissUploadReport() {
  if (state.activeLock) return;
  state = {
    ...state,
    report: null,
    lastRevision: state.lastRevision + 1,
  };
  emitChange();
}

function openJobsDb(): Promise<IDBDatabase | null> {
  if (typeof indexedDB === 'undefined') return Promise.resolve(null);
  return new Promise((resolve) => {
    try {
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE, { keyPath: 'id' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function persistUploadJobMetadata(job: PersistedUploadJob): Promise<void> {
  const safeJob: PersistedUploadJob = {
    id: job.id,
    originTab: job.originTab,
    phase: job.phase,
    fileCount: job.fileCount,
    totalBytes: job.totalBytes,
    fileNames: job.fileNames.slice(0, 25),
    secretsFound: job.secretsFound,
    mnemonicsFound: job.mnemonicsFound,
    addressesFound: job.addressesFound,
    walletsSynced: job.walletsSynced,
    updatedAt: job.updatedAt,
    errorMessage: job.errorMessage,
  };

  const nextJobs = [safeJob, ...state.recentJobs.filter((j) => j.id !== safeJob.id)].slice(0, 12);
  state = { ...state, recentJobs: nextJobs };

  const db = await openJobsDb();
  if (!db) return;
  try {
    const tx = db.transaction(IDB_STORE, 'readwrite');
    tx.objectStore(IDB_STORE).put(safeJob);
    tx.oncomplete = () => db.close();
    tx.onerror = () => db.close();
  } catch {
    db.close();
  }
}

async function hydrateRecentJobsFromIdb(): Promise<void> {
  const db = await openJobsDb();
  if (!db) return;
  try {
    const tx = db.transaction(IDB_STORE, 'readonly');
    const req = tx.objectStore(IDB_STORE).getAll();
    req.onsuccess = () => {
      const items = (Array.isArray(req.result) ? req.result : []) as PersistedUploadJob[];
      items.sort((a, b) => (b.updatedAt || '').localeCompare(a.updatedAt || ''));
      if (items.length > 0) {
        state = { ...state, recentJobs: items.slice(0, 12) };
        emitChange();
      }
      db.close();
    };
    req.onerror = () => db.close();
  } catch {
    db.close();
  }
}

if (typeof window !== 'undefined') {
  void hydrateRecentJobsFromIdb();
  // Clean up any legacy localStorage queue entry if present
  try {
    window.localStorage?.removeItem('parallax.lockedUploadPendingWallets');
  } catch {
    // ignore storage errors
  }
}

export function buildWalletRecordsFromExtracted(
  secrets: ParsedSecretRecord[],
  mnemonics: ExtractedMnemonic[],
  originLabel: string,
): WalletFileRecord[] {
  const payloadWallets: WalletFileRecord[] = [];
  const seen = new Set<string>();

  for (const rec of secrets) {
    if (!rec.secret) continue;
    const primaryAddr = rec.addresses.stellar || rec.addresses.ethereum || Object.values(rec.addresses)[0] || '';
    const dedupKey = `${rec.curve}:${rec.secret}:${rec.hdPath || ''}`;
    if (seen.has(dedupKey)) continue;
    seen.add(dedupKey);
    const pathTag = rec.hdPath ? `-${rec.hdPath.replace(/[^a-zA-Z0-9]/g, '')}` : '';
    payloadWallets.push({
      id: `${rec.curve}-${rec.publicHex.slice(0, 16)}${pathTag}`,
      name: `${rec.format.slice(0, 28)} · ${primaryAddr.slice(0, 10)}…`,
      role: 'holder',
      curve: rec.curve,
      secret: rec.secret,
      publicKey: rec.publicHex,
      hdPath: rec.hdPath,
      addresses: rec.addresses,
      verified: true,
      verification: `${rec.format} · uploaded via ${originLabel}`,
      funded: false,
      source: rec.source || originLabel,
    });
  }

  for (const item of mnemonics) {
    const derived = parseSecretsFromText(item.mnemonic, item.label || originLabel);
    for (const rec of derived) {
      const dedupKey = `${rec.curve}:${rec.secret}:${rec.hdPath || ''}`;
      if (seen.has(dedupKey)) continue;
      seen.add(dedupKey);
      const primaryAddr = rec.addresses.stellar || rec.addresses.ethereum || Object.values(rec.addresses)[0] || '';
      const pathTag = rec.hdPath ? `-${rec.hdPath.replace(/[^a-zA-Z0-9]/g, '')}` : '';
      payloadWallets.push({
        id: `${rec.curve}-${rec.publicHex.slice(0, 16)}${pathTag}`,
        name: `${item.label ? `${item.label.slice(0, 20)} · ` : ''}${rec.format.slice(0, 24)} · ${primaryAddr.slice(0, 8)}…`,
        role: 'holder',
        curve: rec.curve,
        phrase: item.mnemonic,
        secret: rec.secret,
        publicKey: rec.publicHex,
        hdPath: rec.hdPath,
        addresses: rec.addresses,
        verified: true,
        verification: `${rec.format} · uploaded via ${originLabel}`,
        funded: false,
        source: item.label || originLabel,
      });
    }
  }

  return filterSecretBackedWallets(payloadWallets);
}

const MAX_LIVE_PREVIEW_WALLETS = 800;

function redactWalletMemory(w: WalletFileRecord): WalletFileRecord {
  const { secret: _s, phrase: _p, ...rest } = w;
  return {
    ...rest,
    hasSecret: true,
    hasPhrase: Boolean(w.phrase || w.hasPhrase),
  };
}

function mergeLiveWallets(incoming: WalletFileRecord[]): WalletFileRecord[] {
  if (incoming.length === 0) return state.liveWallets;
  const map = new Map<string, WalletFileRecord>();
  for (const w of incoming) {
    map.set(w.id, redactWalletMemory(w));
  }
  for (const existing of state.liveWallets) {
    if (!map.has(existing.id) && map.size < MAX_LIVE_PREVIEW_WALLETS) {
      map.set(existing.id, existing);
    }
  }
  const next = filterSecretBackedWallets(Array.from(map.values())).slice(0, MAX_LIVE_PREVIEW_WALLETS);
  state = { ...state, liveWallets: next };
  return next;
}

async function postBatchSliceResilient(
  slice: WalletFileRecord[],
  onRetry: () => void,
): Promise<{ savedCount: number; failed: WalletFileRecord[]; rejectedCount: number }> {
  const MAX_RETRIES = 6;
  for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
    try {
      const res = await fetch('/api/wallets/batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ wallets: slice }),
      });
      if (res.ok) {
        const json = await res.json();
        return {
          savedCount: Number(json.savedCount || slice.length),
          failed: [],
          rejectedCount: Number(json.rejectedCount || 0),
        };
      }
      if (res.status === 413 && slice.length > 1) {
        const mid = Math.ceil(slice.length / 2);
        const left = await postBatchSliceResilient(slice.slice(0, mid), onRetry);
        const right = await postBatchSliceResilient(slice.slice(mid), onRetry);
        return {
          savedCount: left.savedCount + right.savedCount,
          failed: [...left.failed, ...right.failed],
          rejectedCount: left.rejectedCount + right.rejectedCount,
        };
      }
      if (res.status >= 400 && res.status < 500 && res.status !== 408 && res.status !== 429) {
        return { savedCount: 0, failed: [], rejectedCount: slice.length };
      }
    } catch {
      // Transient disconnect or background wake — keep retrying
    }

    if (attempt < MAX_RETRIES) {
      onRetry();
      const delayMs = Math.min(5000, 350 * Math.pow(2, attempt));
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }
  return { savedCount: 0, failed: slice, rejectedCount: 0 };
}

export async function flushPendingWalletQueue(): Promise<number> {
  if (inMemoryPendingRetryQueue.length === 0) return 0;
  const pending = [...inMemoryPendingRetryQueue];
  let flushed = 0;
  const remaining: WalletFileRecord[] = [];
  for (let i = 0; i < pending.length; i += 80) {
    const slice = pending.slice(i, i + 80);
    const res = await postBatchSliceResilient(slice, () => {});
    flushed += res.savedCount;
    if (res.failed.length > 0) remaining.push(...res.failed);
  }
  inMemoryPendingRetryQueue = remaining;
  return flushed;
}

if (typeof window !== 'undefined') {
  window.addEventListener('online', () => {
    void flushPendingWalletQueue();
  });
}

export async function syncWalletsToSite(
  secrets: ParsedSecretRecord[],
  mnemonics: ExtractedMnemonic[],
  originLabel: UploadOriginTab,
): Promise<number> {
  const payloadWallets = buildWalletRecordsFromExtracted(secrets, mnemonics, originLabel);
  if (payloadWallets.length === 0) return 0;
  mergeLiveWallets(payloadWallets);
  emitChange();

  let savedTotal = 0;
  let retryCount = state.report?.retryCount || 0;
  const failed: WalletFileRecord[] = [];
  const UPLOAD_CHUNK = 80;

  for (let i = 0; i < payloadWallets.length; i += UPLOAD_CHUNK) {
    const slice = payloadWallets.slice(i, i + UPLOAD_CHUNK);
    const res = await postBatchSliceResilient(slice, () => {
      retryCount++;
      if (state.report) {
        state = { ...state, report: { ...state.report, retryCount } };
        emitChange();
      }
    });
    savedTotal += res.savedCount;
    if (res.failed.length > 0) failed.push(...res.failed);
    if (state.report) {
      state = {
        ...state,
        report: {
          ...state.report,
          walletsSynced: savedTotal,
          retryCount,
        },
      };
      emitChange();
    }
  }

  if (failed.length > 0) {
    const map = new Map<string, WalletFileRecord>();
    for (const w of inMemoryPendingRetryQueue) map.set(w.id, w);
    for (const w of failed) map.set(w.id, w);
    inMemoryPendingRetryQueue = Array.from(map.values());
  }

  return savedTotal;
}

let uploadChain: Promise<unknown> = Promise.resolve();

function withWebLock<T>(fn: () => Promise<T>): Promise<T> {
  if (typeof navigator !== 'undefined' && navigator.locks?.request) {
    return navigator.locks.request('parallax-locked-upload', { mode: 'exclusive' }, fn);
  }
  return fn();
}

/**
 * Starts a locked-in background Web Worker upload session completely decoupled from React view lifecycles.
 * Incrementally persists discovered wallet batches to AES-256-GCM storage while scanning so progress is never lost.
 */
export function startLockedUpload(
  files: FileList | File[],
  originTab: UploadOriginTab,
): Promise<FileScanAggregate | null> {
  const fileArr = Array.from(files);
  if (fileArr.length === 0) return Promise.resolve(null);

  const runTask = () =>
    withWebLock(async () => {
      const jobId = `job-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
      const beforeUnloadHandler = (e: BeforeUnloadEvent) => {
        e.preventDefault();
        e.returnValue = '';
      };
      if (typeof window !== 'undefined') {
        window.addEventListener('beforeunload', beforeUnloadHandler);
      }

      const totalBytes = fileArr.reduce((sum, f) => sum + f.size, 0);
      const fileNames = fileArr.slice(0, 50).map((f, idx) => f.name || `file-${idx + 1}`);
      let serverSavedTotal = 0;
      let retryCount = 0;
      let rejectedTotal = 0;
      let lastSecretsSeen = 0;
      let lastMnemonicsSeen = 0;
      let lastAddressesSeen = 0;
      let lastCheckpointAt = 0;

      const queuedIds = new Set<string>();
      const pendingFlushBuffer: WalletFileRecord[] = [];
      let syncQueuePromise: Promise<void> = Promise.resolve();

      const enqueueServerSync = (wallets: WalletFileRecord[], forceFlush = false) => {
        for (const w of wallets) {
          if (!queuedIds.has(w.id)) {
            queuedIds.add(w.id);
            pendingFlushBuffer.push(w);
          }
        }
        const SLICE_SIZE = 50;
        while (pendingFlushBuffer.length >= SLICE_SIZE || (forceFlush && pendingFlushBuffer.length > 0)) {
          const slice = pendingFlushBuffer.splice(0, SLICE_SIZE);
          syncQueuePromise = syncQueuePromise.then(async () => {
            const res = await postBatchSliceResilient(slice, () => {
              retryCount++;
              if (state.report) {
                state = { ...state, report: { ...state.report, retryCount } };
                emitChange();
              }
            });
            serverSavedTotal += res.savedCount;
            rejectedTotal += res.rejectedCount;
            if (res.failed.length > 0) {
              const map = new Map<string, WalletFileRecord>();
              for (const w of inMemoryPendingRetryQueue) map.set(w.id, w);
              for (const w of res.failed) map.set(w.id, w);
              inMemoryPendingRetryQueue = Array.from(map.values());
            }
            if (state.report) {
              state = {
                ...state,
                report: {
                  ...state.report,
                  walletsSynced: serverSavedTotal,
                  retryCount,
                },
              };
              emitChange();
            }
            const now = Date.now();
            if (now - lastCheckpointAt > 2500) {
              lastCheckpointAt = now;
              void persistUploadJobMetadata({
                id: jobId,
                originTab,
                phase: 'scanning',
                fileCount: fileArr.length,
                totalBytes,
                fileNames,
                secretsFound: lastSecretsSeen,
                mnemonicsFound: lastMnemonicsSeen,
                addressesFound: lastAddressesSeen,
                walletsSynced: serverSavedTotal,
                updatedAt: new Date().toISOString(),
              });
            }
          });
        }
      };

      state = {
        ...state,
        activeLock: true,
        lastSaveNotice: null,
        lastCompletedActionUrl: null,
        report: {
          phase: 'scanning',
          lockedIn: true,
          originTab,
          fileIndex: 1,
          totalFiles: fileArr.length,
          fileName: fileNames[0] || 'upload',
          chunkIndex: 1,
          totalChunks: 1,
          bytesRead: 0,
          totalBytes,
          totalDecodedChars: 0,
          previewChars: 0,
          truncatedChars: 0,
          isPreviewTruncated: false,
          secretsFound: 0,
          mnemonicsFound: 0,
          addressesFound: 0,
          vaultsFound: 0,
          nonWalletCredsFound: 0,
          walletsSynced: 0,
          retryCount: 0,
          recentArtifacts: [],
          truncatedFileNames: [],
        },
      };
      void persistUploadJobMetadata({
        id: jobId,
        originTab,
        phase: 'scanning',
        fileCount: fileArr.length,
        totalBytes,
        fileNames,
        secretsFound: 0,
        mnemonicsFound: 0,
        addressesFound: 0,
        walletsSynced: 0,
        updatedAt: new Date().toISOString(),
      });
      emitChange();

      try {
        const result = await scanUploadedFiles(
          fileArr,
          (snapshot) => {
            lastSecretsSeen = snapshot.secretsFound;
            lastMnemonicsSeen = snapshot.mnemonicsFound;
            lastAddressesSeen = snapshot.addressesFound;
            state = {
              ...state,
              activeLock: true,
              report: {
                ...snapshot,
                lockedIn: true,
                originTab,
                walletsSynced: serverSavedTotal,
                retryCount,
              },
            };
            emitChange();
          },
          (batchSecrets, batchMnemonics) => {
            const wallets = buildWalletRecordsFromExtracted(batchSecrets, batchMnemonics, originTab);
            if (wallets.length > 0) {
              mergeLiveWallets(wallets);
              enqueueServerSync(wallets, false);
              emitChange();
            }
          },
          originTab,
        );

        // Flush any remaining wallets from the scan buffer without re-deriving already committed wallets
        const finalDelta = buildWalletRecordsFromExtracted(result.secrets, result.mnemonics, originTab).filter(
          (w) => !queuedIds.has(w.id),
        );
        enqueueServerSync(finalDelta, true);

        state = {
          ...state,
          resultsByTab: {
            ...state.resultsByTab,
            [originTab]: {
              ...result,
              // Keep UI aggregate bounded cleanly if tens of thousands of items were found
              secrets: result.secrets.slice(0, 2000),
            },
          },
          report: {
            phase: 'syncing',
            lockedIn: true,
            originTab,
            fileIndex: result.fileCount,
            totalFiles: result.fileCount,
            fileName: result.fileNames[result.fileNames.length - 1] || 'upload',
            chunkIndex: 1,
            totalChunks: 1,
            bytesRead: result.totalBytes,
            totalBytes: result.totalBytes,
            totalDecodedChars: result.totalDecodedChars,
            previewChars: result.previewChars,
            truncatedChars: result.truncatedChars,
            isPreviewTruncated: result.textTruncated,
            secretsFound: result.secrets.length,
            mnemonicsFound: result.mnemonics.length,
            addressesFound: lastAddressesSeen || result.addresses.length,
            vaultsFound: result.vaultBlobs.length,
            nonWalletCredsFound: result.nonWalletCreds.length,
            walletsSynced: serverSavedTotal,
            retryCount,
            recentArtifacts: result.fileArtifacts.slice(-12),
            truncatedFileNames: result.truncatedFileNames,
          },
        };
        emitChange();

        await syncQueuePromise;

        const notice =
          serverSavedTotal > 0
            ? `Incrementally saved & encrypted ${serverSavedTotal} secret-derived wallet(s) onto the site${rejectedTotal > 0 ? ` (${rejectedTotal} rejected)` : ''} — ready for Claimables, Smart Action Ranking, and transaction staging.`
            : inMemoryPendingRetryQueue.length > 0
              ? `Locked ${inMemoryPendingRetryQueue.length} secret-derived wallet(s) in active retry queue (will flush automatically once server responds).`
              : result.addresses.length > 0
                ? `Scanned ${result.fileCount} file(s): found ${lastAddressesSeen || result.addresses.length} public address(es) for inspection (no secret keys found to save as wallets).`
                : null;

        const nextActionUrl = serverSavedTotal > 0 ? '/workflow?tab=claimables' : null;

        await persistUploadJobMetadata({
          id: jobId,
          originTab,
          phase: 'complete',
          fileCount: result.fileCount,
          totalBytes: result.totalBytes,
          fileNames: result.fileNames,
          secretsFound: result.secrets.length,
          mnemonicsFound: result.mnemonics.length,
          addressesFound: lastAddressesSeen || result.addresses.length,
          walletsSynced: serverSavedTotal,
          updatedAt: new Date().toISOString(),
        });

        state = {
          ...state,
          activeLock: false,
          lastSaveNotice: notice,
          lastCompletedActionUrl: nextActionUrl,
          report: {
            phase: 'complete',
            lockedIn: true,
            originTab,
            fileIndex: result.fileCount,
            totalFiles: result.fileCount,
            fileName: result.fileNames[result.fileNames.length - 1] || 'upload',
            chunkIndex: 1,
            totalChunks: 1,
            bytesRead: result.totalBytes,
            totalBytes: result.totalBytes,
            totalDecodedChars: result.totalDecodedChars,
            previewChars: result.previewChars,
            truncatedChars: result.truncatedChars,
            isPreviewTruncated: result.textTruncated,
            secretsFound: result.secrets.length,
            mnemonicsFound: result.mnemonics.length,
            addressesFound: lastAddressesSeen || result.addresses.length,
            vaultsFound: result.vaultBlobs.length,
            nonWalletCredsFound: result.nonWalletCreds.length,
            walletsSynced: serverSavedTotal,
            retryCount: state.report?.retryCount || retryCount,
            recentArtifacts: result.fileArtifacts.slice(-12),
            truncatedFileNames: result.truncatedFileNames,
          },
        };
        emitChange();
        return result;
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Background scan failed';
        await syncQueuePromise.catch(() => {});
        await persistUploadJobMetadata({
          id: jobId,
          originTab,
          phase: 'error',
          fileCount: fileArr.length,
          totalBytes,
          fileNames,
          secretsFound: state.report?.secretsFound || 0,
          mnemonicsFound: state.report?.mnemonicsFound || 0,
          addressesFound: state.report?.addressesFound || 0,
          walletsSynced: serverSavedTotal,
          updatedAt: new Date().toISOString(),
          errorMessage: msg,
        });
        state = {
          ...state,
          activeLock: false,
          report: state.report ? { ...state.report, phase: 'error', walletsSynced: serverSavedTotal, errorMessage: msg } : null,
        };
        emitChange();
        return null;
      } finally {
        state = { ...state, activeLock: false };
        if (typeof window !== 'undefined') {
          window.removeEventListener('beforeunload', beforeUnloadHandler);
        }
        emitChange();
      }
    });

  const next = uploadChain.then(runTask, runTask);
  uploadChain = next.catch(() => null);
  return next;
}
