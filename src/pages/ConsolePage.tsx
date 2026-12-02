import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  Compass,
  Download,
  ExternalLink,
  FileText,
  FolderOpen,
  Image as ImageIcon,
  KeyRound,
  Loader2,
  Plus,
  Search,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { generateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { Eyebrow, StatusTag } from '../components/Layout';
import type { RevealPayload } from '../components/RevealGateModal';
import type { StagedConfirmation } from '../components/ApproveTxModal';
import { MasterDashboardTable, type DashboardAssetRow } from '../components/MasterDashboardTable';
import { MultiChainTxStaging, type ChainModelType } from '../components/MultiChainTxStaging';
import {
  deriveAllAddresses,
  deriveFromSeedAtPath,
  deriveMultiChainMatrix,
  derivePublicKey,
  detectInput,
  extractMnemonicsFromText,
  hexToBytes,
  isValidBip39Mnemonic,
  mnemonicToSeedBytes,
  parseSecretsFromText,
  rawHexToCompressedWif,
  sweepDerivationRange,
  type DerivedPathRow,
  type ExtractedMnemonic,
  type ParsedSecretRecord,
} from '../lib/crypto';
import {
  CUSTOM_NETWORK_KINDS,
  DERIVATION_PRESETS,
  NETWORK_REGISTRY,
  describeAddressForm,
  type CurveType,
  type NetworkDef,
} from '../lib/networks';
import {
  downloadTextFile,
  formatDerivationExport,
  formatScanReportText,
  type ScanReport,
} from '../lib/textExport';
import type { WalletFileRecord } from '../lib/atlasEngine';
import {
  decryptVaultBlob,
  detectNonWalletCredentials,
  extractEncryptedVaultBlobs,
  extractPublicAddressesFromText,
  inspectJwtTokens,
  type DecodedJwtMetadata,
  type EncryptedVaultBlob,
  type ExtractedPublicAddress,
} from '../lib/decipher';
import { enrichHeldAssets } from '../lib/masterTable';
import { filterSecretBackedWallets, hasWalletSecret } from '../lib/walletPolicy';
import type { FileScanAggregate } from '../lib/fileScanner';
import { LiveUploadReportPanel } from '../components/LiveUploadReportPanel';
import {
  dismissUploadReport,
  startLockedUpload,
  syncWalletsToSite,
  useUploadManager,
} from '../lib/uploadManager';

const DEFAULT_ENDPOINTS: Record<string, string> = {
  stellar: 'https://horizon.stellar.org',
  evm: 'https://ethereum-rpc.publicnode.com',
  cosmos: 'https://cosmos-rest.publicnode.com',
  utxo: 'https://blockstream.info/api',
  xrpl: 'https://xrplcluster.com',
};

interface ConfigStatus {
  infuraPrimary: boolean;
  infuraSecondary: boolean;
  infuraAlt: boolean;
  infuraGasApi: boolean;
  quickNodeFailovers: number;
  encryptionAtRestEnabled: boolean;
  jwtSecretConfigured: boolean;
  databaseConfigured: boolean;
  supabaseConfigured: boolean;
  geminiConfigured?: boolean;
}

export function ConsolePage({
  onReveal,
  onStageTx,
  onNavigate,
}: {
  onReveal: (payload: RevealPayload) => void;
  onStageTx: (staged: StagedConfirmation, onExecute: (simulateOnly: boolean) => Promise<{ ok: boolean; error?: string }>) => void;
  onNavigate: (path: string) => void;
}) {
  const [activeTab, setActiveTab] = useState<'key' | 'phrase' | 'decipher' | 'stego'>('key');
  const [publicInput, setPublicInput] = useState('');
  const [secretInput, setSecretInput] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);

  // Raw Hex -> Compressed WIF quick tool
  const [rawWifHex, setRawWifHex] = useState('8a3c8b0ea67210355e06bc0278297010eb2fae53eb1800ee26731b89ef51e77f');
  const [wifStatus, setWifStatus] = useState<{ valid: boolean; wif: string; label: string } | null>(null);

  // Passphrase / BIP-39 / BIP-44 Derivation Tree
  const [phrase, setPhrase] = useState(
    'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
  );
  const [phrasePassphrase, setPhrasePassphrase] = useState('');
  const [selectedPresetId, setSelectedPresetId] = useState('btc-bip84');
  const [customPath, setCustomPath] = useState("m/84'/0'/0'/0/0");
  const [customCurve, setCustomCurve] = useState<CurveType>('secp256k1');
  const [sweepStart, setSweepStart] = useState('0');
  const [sweepEnd, setSweepEnd] = useState('19');
  const [sweepRows, setSweepRows] = useState<DerivedPathRow[]>([]);
  const [customDerivedRow, setCustomDerivedRow] = useState<DerivedPathRow | null>(null);

  // Decipher & Stego state
  const [decipherText, setDecipherText] = useState('');
  const [vaultCipher, setVaultCipher] = useState('');
  const [vaultSalt, setVaultSalt] = useState('');
  const [vaultIv, setVaultIv] = useState('');
  const [vaultIterations, setVaultIterations] = useState<number | undefined>(undefined);
  const [vaultSecret, setVaultSecret] = useState('');
  const [vaultDecrypting, setVaultDecrypting] = useState(false);
  const [vaultOutcome, setVaultOutcome] = useState<{ ok: boolean; plaintext?: string; method?: string; error?: string } | null>(null);
  const [stegoSummary, setStegoSummary] = useState<string | null>(null);
  const uploadState = useUploadManager();
  const phraseUploadResult: FileScanAggregate | null = uploadState.resultsByTab.phrase || null;
  const decipherUploadResult: FileScanAggregate | null = uploadState.resultsByTab.decipher || null;
  const stegoUploadResult: FileScanAggregate | null = uploadState.resultsByTab.stego || null;

  // Custom networks & wallet folder
  const [customNetworks, setCustomNetworks] = useState<NetworkDef[]>([]);
  const [showAddNetwork, setShowAddNetwork] = useState(false);
  const [newNet, setNewNet] = useState({
    name: '',
    kind: 'stellar',
    endpoint: DEFAULT_ENDPOINTS.stellar,
    symbol: '',
    hrp: '',
    passphrase: '',
  });
  const [wallets, setWallets] = useState<WalletFileRecord[]>([]);
  const [livePrices, setLivePrices] = useState<Record<string, number>>({});
  const [priceSource, setPriceSource] = useState<string>('');
  const [walletLiveRows, setWalletLiveRows] = useState<DashboardAssetRow[]>([]);
  const [liveSyncCursor, setLiveSyncCursor] = useState(0);
  const [liveSyncBusy, setLiveSyncBusy] = useState(false);
  const [walletFolderPage, setWalletFolderPage] = useState(0);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);
  const [configStatus, setConfigStatus] = useState<ConfigStatus | null>(null);
  const [bulkDecipherSaving, setBulkDecipherSaving] = useState(false);
  const liveMapRef = React.useRef<Map<string, any>>(new Map());

  // Multi-chain staging drawer state triggered from Master Table
  const [stagingTarget, setStagingTarget] = useState<{
    model: ChainModelType;
    address: string;
    template?: string;
  } | null>(null);

  const buildWalletRows = (
    wList: WalletFileRecord[],
    liveMap: Map<string, any>,
  ): DashboardAssetRow[] => {
    const rows: DashboardAssetRow[] = [];
    for (const w of wList) {
      const payload = liveMap.get(w.id) || null;
      const stellarAddr = w.addresses?.stellar;
      if (stellarAddr) {
        const st = payload?.chains?.stellar;
        rows.push({
          id: `wallet-${w.id}-stellar`,
          walletId: w.id,
          hasSecret: Boolean(w.secret || w.hasSecret),
          claimablesCount: Number(st?.meta?.claimables || 0),
          chain: 'Stellar (XLM)',
          chainModel: 'stellar',
          publicAddress: stellarAddr,
          balanceLabel: st?.nonZeroAssets?.length
            ? st.nonZeroAssets.map((a: { balance: string; code: string }) => `${a.balance} ${a.code}`).join(' · ')
            : '0 XLM',
          assetsAndPools: st
            ? `${st.meta?.pools || 0} pools · ${st.meta?.claimables || 0} claimables · ${st.meta?.signers || 0} signers`
            : 'Derived · syncing live balance',
          assetsHeld: st?.assetsHeld,
          totalUsd: st?.totalUsd ?? null,
          sourceArtifact: w.name,
          status: st?.status || 'Derived',
          secretHex: w.secret,
          path: w.hdPath || "m/44'/148'/0'",
        });
      }
      if (w.addresses?.bitcoin) {
        const btc = payload?.chains?.bitcoin;
        rows.push({
          id: `wallet-${w.id}-btc`,
          walletId: w.id,
          hasSecret: Boolean(w.curve === 'secp256k1' && (w.secret || w.hasSecret)),
          chain: 'Bitcoin SegWit',
          chainModel: 'bitcoin',
          publicAddress: w.addresses.bitcoin,
          balanceLabel: btc?.nonZeroAssets?.length
            ? btc.nonZeroAssets.map((a: { balance: string; code: string }) => `${a.balance} ${a.code}`).join(' · ')
            : '0 BTC',
          assetsAndPools: String(btc?.meta?.reason || 'BIP-84 P2WPKH'),
          assetsHeld: btc?.assetsHeld,
          totalUsd: btc?.totalUsd ?? null,
          sourceArtifact: w.name,
          status: btc?.status || 'Derived',
          secretHex: w.curve === 'secp256k1' ? w.secret : undefined,
          path: w.hdPath || "m/84'/0'/0'/0/0",
        });
      }
      if (w.addresses?.ethereum) {
        const evm = payload?.chains?.ethereum;
        rows.push({
          id: `wallet-${w.id}-evm`,
          walletId: w.id,
          hasSecret: Boolean(w.curve === 'secp256k1' && (w.secret || w.hasSecret)),
          chain: 'Ethereum / EVM',
          chainModel: 'evm',
          publicAddress: w.addresses.ethereum,
          balanceLabel: evm?.nonZeroAssets?.length
            ? evm.nonZeroAssets.map((a: { balance: string; code: string }) => `${a.balance} ${a.code}`).join(' · ')
            : '0 ETH',
          assetsAndPools: evm
            ? `${evm.meta?.chainsChecked || 5} EVM chains queried`
            : 'Derived · syncing EVM chains',
          assetsHeld: evm?.assetsHeld,
          totalUsd: evm?.totalUsd ?? null,
          sourceArtifact: w.name,
          status: evm?.status || 'Derived',
          secretHex: w.curve === 'secp256k1' ? w.secret : undefined,
          path: w.hdPath || "m/44'/60'/0'/0/0",
        });
      }
    }
    return rows;
  };

  const hydrateWalletLiveRows = async (wList: WalletFileRecord[], maxAutoSync = 18) => {
    const validWallets = filterSecretBackedWallets(wList);
    setWallets(validWallets);
    const liveMap = liveMapRef.current;
    setWalletLiveRows(buildWalletRows(validWallets, liveMap));

    const targetCount = Math.min(validWallets.length, maxAutoSync);
    setLiveSyncBusy(true);
    const BATCH_SIZE = 6;
    try {
      for (let i = 0; i < targetCount; i += BATCH_SIZE) {
        const slice = validWallets.slice(i, Math.min(i + BATCH_SIZE, targetCount));
        await Promise.all(
          slice.map(async (w) => {
            if (liveMap.has(w.id)) return;
            try {
              const r = await fetch('/api/portfolio/wallet-live', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ addresses: w.addresses || {} }),
              });
              const payload = await r.json();
              liveMap.set(w.id, payload);
            } catch {
              liveMap.set(w.id, null);
            }
          }),
        );
        setWalletLiveRows(buildWalletRows(validWallets, liveMap));
      }
      setLiveSyncCursor(targetCount);
    } finally {
      setLiveSyncBusy(false);
    }
  };

  const syncNextWalletBatch = async () => {
    if (liveSyncBusy || liveSyncCursor >= wallets.length) return;
    setLiveSyncBusy(true);
    const liveMap = liveMapRef.current;
    const end = Math.min(wallets.length, liveSyncCursor + 24);
    try {
      for (let i = liveSyncCursor; i < end; i += 6) {
        const slice = wallets.slice(i, Math.min(i + 6, end));
        await Promise.all(
          slice.map(async (w) => {
            try {
              const r = await fetch('/api/portfolio/wallet-live', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ addresses: w.addresses || {} }),
              });
              const payload = await r.json();
              liveMap.set(w.id, payload);
            } catch {
              liveMap.set(w.id, null);
            }
          }),
        );
        setWalletLiveRows(buildWalletRows(wallets, liveMap));
      }
      setLiveSyncCursor(end);
    } finally {
      setLiveSyncBusy(false);
    }
  };

  useEffect(() => {
    Promise.all([
      fetch('/api/wallets'),
      fetch('/api/custom-networks'),
      fetch('/api/config/status'),
      fetch('/api/prices'),
    ])
      .then(async ([wRes, cRes, sRes, pRes]) => {
        const wJson = await wRes.json();
        const cJson = await cRes.json();
        const wList = filterSecretBackedWallets((wJson.items || []) as WalletFileRecord[]);
        setCustomNetworks(cJson.items || []);
        if (sRes.ok) {
          const sJson = (await sRes.json()) as ConfigStatus;
          setConfigStatus(sJson);
        }
        if (pRes.ok) {
          const pJson = (await pRes.json()) as { prices?: Record<string, number>; source?: string };
          if (pJson.prices) setLivePrices(pJson.prices);
          if (pJson.source && pJson.source !== 'Unavailable') setPriceSource(pJson.source);
        }
        await hydrateWalletLiveRows(wList);
      })
      .catch(() => {});
  }, []);

  const detected = useMemo(() => detectInput(publicInput || secretInput), [publicInput, secretInput]);

  // Multi-chain matrix derived automatically when phrase is valid
  const phraseValid = useMemo(() => isValidBip39Mnemonic(phrase), [phrase]);
  const matrixRows = useMemo(() => {
    if (!phraseValid) return [];
    return deriveMultiChainMatrix(phrase, phrasePassphrase);
  }, [phrase, phrasePassphrase, phraseValid]);

  // Master Dashboard Table rows: ALWAYS include uploaded/saved walletLiveRows alongside active scan report or phrase tree
  const dashboardRows: DashboardAssetRow[] = useMemo(() => {
    const out: DashboardAssetRow[] = [];
    const seenKeys = new Set<string>();

    const pushUnique = (row: DashboardAssetRow) => {
      const dedup = `${row.chainModel}:${row.publicAddress}`;
      if (seenKeys.has(dedup)) return;
      seenKeys.add(dedup);
      out.push(row);
    };

    for (const row of walletLiveRows) {
      pushUnique(row);
    }

    if (report) {
      for (const n of report.networks) {
        if (!n.address) continue;
        const model: ChainModelType =
          n.id === 'stellar'
            ? 'stellar'
            : n.id === 'bitcoin' || n.id === 'litecoin' || n.id === 'dogecoin'
              ? 'bitcoin'
              : n.id === 'xrpl'
                ? 'xrpl'
                : 'evm';
        const rawBalances = n.data?.balances?.length
          ? n.data.balances.map((b) => ({ code: b.asset, balance: b.balance }))
          : [{ code: n.symbol, balance: '0' }];
        const enriched = enrichHeldAssets(rawBalances, livePrices);
        const balStr = enriched.nonZeroAssets.length
          ? enriched.nonZeroAssets.map((b) => `${b.balance} ${b.code}`).join(', ')
          : `0 ${n.symbol}`;
        pushUnique({
          id: `scan-${n.id}-${n.address}`,
          chain: n.name,
          chainModel: model,
          publicAddress: n.address,
          balanceLabel: balStr,
          assetsAndPools: n.data?.signers?.length ? `${n.data.signers.length} signer(s)` : n.curve,
          assetsHeld: enriched.assetsHeld,
          totalUsd: enriched.totalUsd,
          sourceArtifact: report.input.kind,
          status: n.verdict === 'approved' ? 'Active' : n.verdict === 'denied' ? 'Unfunded' : n.verdict === 'error' ? 'Error' : 'Derived',
        });
      }
    }

    if (activeTab === 'phrase' && matrixRows.length > 0) {
      const displayRows = sweepRows.length > 0 ? sweepRows : matrixRows;
      for (const r of displayRows) {
        const model: ChainModelType =
          r.symbol === 'BTC' || r.symbol === 'LTC' || r.symbol === 'DOGE'
            ? 'bitcoin'
            : r.symbol === 'XRP'
              ? 'xrpl'
              : r.symbol === 'XLM'
                ? 'stellar'
                : 'evm';
        pushUnique({
          id: `drv-${r.path}-${r.address}`,
          chain: `${r.network} (${r.symbol})`,
          chainModel: model,
          publicAddress: r.address,
          balanceLabel: `Derived ${r.symbol} (run scan to query live balance)`,
          assetsAndPools: `${r.displayIndex} · ${r.curve}`,
          sourceArtifact: r.path,
          status: 'Derived',
          secretHex: r.secretHex,
          stellarSecret: r.stellarSecret,
          wifCompressed: r.wifCompressed,
          path: r.path,
        });
      }
    }

    return out;
  }, [report, activeTab, matrixRows, sweepRows, walletLiveRows, livePrices]);

  const handleRunScan = async () => {
    setScanning(true);
    setScanError(null);
    setSaveNotice(null);
    try {
      const raw = (secretInput || publicInput).trim();
      const parsed = parseSecretsFromText(secretInput || publicInput, 'console');
      let payload: Record<string, unknown> = { customNetworks };

      if (parsed.length > 0) {
        const merged: Record<string, string> = {};
        for (const rec of parsed) {
          Object.assign(merged, rec.addresses);
        }
        payload = { address: raw, addresses: merged, customNetworks };
      } else {
        payload = { address: publicInput.trim(), customNetworks };
      }

      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as ScanReport;
      setReport(data);
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'Network walk failed');
    } finally {
      setScanning(false);
    }
  };

  const hasSecretMaterialForSave = useMemo(() => {
    if (parseSecretsFromText(secretInput, 'console').length > 0) return true;
    if (activeTab === 'phrase' && phraseValid) return true;
    return false;
  }, [secretInput, activeTab, phraseValid]);

  const handleSaveToFolder = async () => {
    const parsedFromSecret = parseSecretsFromText(secretInput, 'console scan');
    const parsedFromPhrase =
      parsedFromSecret.length === 0 && activeTab === 'phrase' && phraseValid
        ? parseSecretsFromText(phrase, 'bip39 phrase')
        : [];
    const primary = parsedFromSecret[0] || parsedFromPhrase[0];
    if (!primary || !primary.secret) {
      setSaveNotice('A secret key or BIP-39 phrase is required — public addresses cannot be saved as wallets.');
      return;
    }

    const primaryAddr = primary.addresses.stellar || primary.addresses.ethereum || Object.values(primary.addresses)[0] || '';
    const record: WalletFileRecord = {
      id: `wallet-${Date.now()}`,
      name: `Derived · ${primaryAddr.slice(0, 10)}…`,
      role: 'holder',
      curve: primary.curve,
      secret: primary.secret,
      publicKey: primary.publicHex,
      addresses: primary.addresses,
      verified: true,
      verification: `${primary.format} · derived in-tab`,
      funded: Boolean(report?.summary.approved),
      source: parsedFromSecret.length > 0 ? 'console secret' : 'bip39 derivation',
    };

    const res = await fetch('/api/wallets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(record),
    });
    if (!res.ok) {
      const errJson = await res.json().catch(() => ({}));
      setSaveNotice(errJson.error || 'Failed to save secret-backed wallet.');
      return;
    }
    const saved = await res.json();
    await hydrateWalletLiveRows([saved, ...wallets.filter((w) => w.id !== saved.id)]);
    setSaveNotice('Saved secret-derived wallet to Wallet Folder — synced across Workflow, Atlas, and Portfolio.');
  };

  useEffect(() => {
    if (uploadState.lastSaveNotice) {
      setSaveNotice(uploadState.lastSaveNotice);
    }
    if (uploadState.report?.phase === 'complete') {
      fetch('/api/wallets')
        .then((r) => (r.ok ? r.json() : null))
        .then((wJson) => {
          if (wJson?.items) {
            void hydrateWalletLiveRows(wJson.items as WalletFileRecord[]);
          }
        })
        .catch(() => {});
    }
  }, [uploadState.report?.phase, uploadState.lastSaveNotice]);

  useEffect(() => {
    if (uploadState.liveWallets.length === 0) return;
    setWallets((prev) => {
      const map = new Map(prev.map((w) => [w.id, w]));
      for (const w of uploadState.liveWallets) {
        if (!map.has(w.id)) map.set(w.id, w);
      }
      const next = Array.from(map.values());
      setWalletLiveRows((prevRows) => {
        const rowMap = new Map(prevRows.map((r) => [r.id, r]));
        for (const r of buildWalletRows(uploadState.liveWallets, new Map())) {
          if (!rowMap.has(r.id)) rowMap.set(r.id, r);
        }
        return Array.from(rowMap.values());
      });
      return next;
    });
  }, [uploadState.liveWallets.length]);

  const uploadSecretsBatchToSite = async (
    secrets: ParsedSecretRecord[],
    mnemonics: ExtractedMnemonic[],
    originLabel: 'key' | 'phrase' | 'decipher' | 'stego',
  ): Promise<number> => {
    const savedTotal = await syncWalletsToSite(secrets, mnemonics, originLabel);
    const wRes = await fetch('/api/wallets');
    if (wRes.ok) {
      const wJson = await wRes.json();
      void hydrateWalletLiveRows((wJson.items || []) as WalletFileRecord[]);
    }
    return savedTotal;
  };

  const handleUnrestrictedUpload = async (
    files: FileList | null,
    targetTab: 'key' | 'phrase' | 'decipher' | 'stego',
  ) => {
    if (!files || files.length === 0) return;
    setSaveNotice(null);
    const result = await startLockedUpload(files, targetTab);
    if (!result) return;

    if (targetTab === 'key') {
      if (result.secrets.length > 0) {
        setSecretInput(
          result.textSample.length > 0 && result.textSample.length <= 4000 && result.secrets.length <= 15
            ? result.textSample
            : result.secrets
                .slice(0, 12)
                .map((s) => `${s.format}: ${s.secret}`)
                .join('\n') +
                (result.secrets.length > 12 ? `\n# ... plus ${result.secrets.length - 12} more secret(s) incrementally saved to Wallet Folder` : ''),
        );
        setPublicInput(result.secrets[0].addresses.stellar || result.secrets[0].addresses.ethereum || '');
      } else {
        setPublicInput(result.addresses[0]?.address || result.textSample.trim().split(/\s+/)[0] || '');
      }
    } else if (targetTab === 'phrase') {
      if (result.mnemonics.length > 0) {
        setPhrase(result.mnemonics[0].mnemonic);
      }
    } else if (targetTab === 'decipher') {
      setDecipherText(result.textSample.slice(0, 25_000));
    } else if (targetTab === 'stego') {
      setStegoSummary(
        `Scanned ${result.fileCount} file(s) (${(result.totalBytes / 1024).toFixed(1)} KB total) — found ${result.secrets.length} secret key(s), ${result.mnemonics.length} BIP-39 phrase(s), and ${result.vaultBlobs.length} vault payload(s).`,
      );
    }
  };

  const handleRunSweep = () => {
    if (!phraseValid) return;
    const preset = DERIVATION_PRESETS.find((p) => p.id === selectedPresetId) || DERIVATION_PRESETS[0];
    const start = Number(sweepStart);
    const end = Number(sweepEnd);
    const clampedStart = Number.isFinite(start) ? Math.max(-2000, Math.min(20000, start)) : 0;
    const clampedEnd = Number.isFinite(end) ? Math.max(-2000, Math.min(20000, end)) : 19;
    const seed = mnemonicToSeedBytes(phrase, phrasePassphrase);
    const rows = sweepDerivationRange(seed, preset, clampedStart, clampedEnd);
    setSweepRows(rows);
  };

  const handleDeriveCustomPath = () => {
    if (!phraseValid || !customPath.trim()) return;
    try {
      const seed = mnemonicToSeedBytes(phrase, phrasePassphrase);
      const row = deriveFromSeedAtPath(seed, customPath.trim(), customCurve, {
        network: customCurve === 'ed25519' ? 'Custom Ed25519' : 'Custom secp256k1',
        symbol: customCurve === 'ed25519' ? 'XLM' : 'ETH',
        presetId: customPath.includes("84'/0'")
          ? 'btc-bip84'
          : customPath.includes("49'/0'")
            ? 'btc-bip49'
            : customPath.includes("44'/0'")
              ? 'btc-bip44'
              : customPath.includes("144'")
                ? 'xrpl'
                : customPath.includes("195'")
                  ? 'tron'
                  : customPath.includes("501'")
                    ? 'solana'
                    : customCurve === 'ed25519'
                      ? 'stellar'
                      : 'evm',
      });
      setCustomDerivedRow(row);
    } catch {
      setCustomDerivedRow(null);
    }
  };

  const handleCheckWif = () => {
    try {
      const res = rawHexToCompressedWif(rawWifHex);
      setWifStatus(res);
    } catch {
      setWifStatus(null);
    }
  };

  const decipherResults = useMemo(() => {
    const map = new Map<string, ParsedSecretRecord>();
    if (decipherText.trim()) {
      for (const r of parseSecretsFromText(decipherText, 'decipher')) map.set(`${r.curve}:${r.secret}`, r);
    }
    if (decipherUploadResult) {
      for (const r of decipherUploadResult.secrets) map.set(`${r.curve}:${r.secret}`, r);
    }
    return Array.from(map.values());
  }, [decipherText, decipherUploadResult]);

  const decipherMnemonics = useMemo(() => {
    const map = new Map<string, ExtractedMnemonic>();
    if (decipherText.trim()) {
      for (const m of extractMnemonicsFromText(decipherText)) map.set(m.mnemonic, m);
    }
    if (decipherUploadResult) {
      for (const m of decipherUploadResult.mnemonics) {
        if (!map.has(m.mnemonic)) map.set(m.mnemonic, m);
      }
    }
    return Array.from(map.values());
  }, [decipherText, decipherUploadResult]);

  const decipherNonWalletCreds = useMemo(() => {
    const set = new Set<string>();
    if (decipherText.trim()) {
      for (const c of detectNonWalletCredentials(decipherText)) set.add(c);
    }
    if (decipherUploadResult) {
      for (const c of decipherUploadResult.nonWalletCreds) set.add(c);
    }
    return Array.from(set);
  }, [decipherText, decipherUploadResult]);

  const decipherAddresses = useMemo(() => {
    const map = new Map<string, ExtractedPublicAddress>();
    if (decipherText.trim()) {
      for (const a of extractPublicAddressesFromText(decipherText)) map.set(`${a.networkId}:${a.address}`, a);
    }
    if (decipherUploadResult) {
      for (const a of decipherUploadResult.addresses) {
        const k = `${a.networkId}:${a.address}`;
        if (!map.has(k)) map.set(k, a);
      }
    }
    return Array.from(map.values());
  }, [decipherText, decipherUploadResult]);

  const decipherJwts = useMemo(() => {
    const map = new Map<string, DecodedJwtMetadata>();
    if (decipherText.trim()) {
      for (const j of inspectJwtTokens(decipherText)) map.set(j.preview, j);
    }
    if (decipherUploadResult) {
      for (const j of decipherUploadResult.jwts) {
        if (!map.has(j.preview)) map.set(j.preview, j);
      }
    }
    return Array.from(map.values());
  }, [decipherText, decipherUploadResult]);

  const decipherVaultBlobs = useMemo(() => {
    const map = new Map<string, EncryptedVaultBlob>();
    if (decipherText.trim()) {
      for (const v of extractEncryptedVaultBlobs(decipherText)) map.set(`${v.cipherBase64}:${v.saltBase64}:${v.ivRaw}`, v);
    }
    if (decipherUploadResult) {
      for (const v of decipherUploadResult.vaultBlobs) {
        const k = `${v.cipherBase64}:${v.saltBase64}:${v.ivRaw}`;
        if (!map.has(k)) map.set(k, v);
      }
    }
    return Array.from(map.values());
  }, [decipherText, decipherUploadResult]);

  useEffect(() => {
    if (decipherVaultBlobs.length > 0) {
      const first = decipherVaultBlobs[0];
      setVaultCipher(first.cipherBase64);
      setVaultSalt(first.saltBase64);
      setVaultIv(first.ivRaw);
      setVaultIterations(first.iterations);
      setVaultOutcome(null);
    }
  }, [decipherVaultBlobs]);

  const handleSaveAllDecipherKeys = async () => {
    if (decipherResults.length === 0 && decipherMnemonics.length === 0) return;
    setBulkDecipherSaving(true);
    try {
      const savedCount = await uploadSecretsBatchToSite(decipherResults, decipherMnemonics, 'decipher');
      setSaveNotice(`Uploaded ${savedCount} extracted key wallet(s) onto the site and synced Wallet Folder.`);
    } finally {
      setBulkDecipherSaving(false);
    }
  };

  const handleDecryptVault = async () => {
    setVaultDecrypting(true);
    setVaultOutcome(null);
    try {
      const outcome = await decryptVaultBlob({
        cipherBase64: vaultCipher,
        saltBase64: vaultSalt,
        ivRaw: vaultIv,
        passwordOrKey: vaultSecret,
        iterations: vaultIterations,
      });
      setVaultOutcome(outcome);
    } finally {
      setVaultDecrypting(false);
    }
  };

  const allNetworks = useMemo(() => [...NETWORK_REGISTRY, ...customNetworks], [customNetworks]);

  return (
    <div className="mx-auto max-w-6xl space-y-12 px-5 py-12 sm:px-8">
      {/* Hero */}
      <section className="max-w-3xl">
        <Eyebrow className="text-[#53eabc]">Universal Public-Ledger Intelligence</Eyebrow>
        <h1 className="mt-3 font-display text-4xl font-semibold leading-[1.05] tracking-tight text-white sm:text-6xl">
          Any wallet. Every network.
          <span className="block text-white/35">One report.</span>
        </h1>
        <p className="mt-5 max-w-2xl text-[15px] leading-relaxed text-white/60">
          Paste a public address, the secret key behind it, a BIP-39 recovery phrase, or raw 256-bit material. Parallax
          recognises the curve, derives BIP-39/BIP-44/BIP-84/SLIP-0010 trees in-tab, and walks each network&apos;s own
          node for balances, authority, and history.
        </p>
      </section>

      {/* Main Console + Network Walker */}
      <section className="panel overflow-hidden">
        <div className="grid lg:grid-cols-[1.45fr_1fr]">
          {/* Left Workspace */}
          <div className="border-b border-white/[0.07] p-5 sm:p-7 lg:border-b-0 lg:border-r">
            <div className="mb-5 flex flex-wrap gap-2">
              {[
                { id: 'key', label: 'Address & key', icon: Search },
                { id: 'phrase', label: 'Passphrase & BIP-44', icon: KeyRound },
                { id: 'decipher', label: 'Decipher', icon: FileText },
                { id: 'stego', label: 'Steganography', icon: ImageIcon },
              ].map((t) => {
                const Icon = t.icon;
                const active = activeTab === t.id;
                return (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setActiveTab(t.id as typeof activeTab)}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-white/[0.1] text-white'
                        : 'text-white/50 hover:bg-white/[0.04] hover:text-white/85'
                    }`}
                  >
                    <Icon className="size-3.5" />
                    {t.label}
                  </button>
                );
              })}
            </div>

            {activeTab === 'key' ? (
              <div className="space-y-4">
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <Eyebrow>Public Address</Eyebrow>
                    <textarea
                      rows={4}
                      value={publicInput}
                      onChange={(e) => setPublicInput(e.target.value)}
                      spellCheck={false}
                      placeholder="G… · 0x… · r… · bc1q… · erd1… · addr1…"
                      className="mono mt-2 w-full resize-none rounded-xl border border-white/[0.09] bg-black/45 px-3.5 py-3 text-xs leading-relaxed text-white placeholder:text-white/25 focus:border-[#53eabc]/50 focus:outline-none"
                    />
                    <div className="mt-1.5 text-[11px] text-white/45">
                      {detected ? detected.label : 'Detected locally as you type'}
                    </div>
                  </div>
                  <div>
                    <Eyebrow>Secret Key · Optional</Eyebrow>
                    <textarea
                      rows={4}
                      value={secretInput}
                      onChange={(e) => setSecretInput(e.target.value)}
                      spellCheck={false}
                      placeholder="S… · 64-hex · WIF · base58"
                      className="mono mt-2 w-full resize-none rounded-xl border border-white/[0.09] bg-black/45 px-3.5 py-3 text-xs leading-relaxed text-white placeholder:text-white/25 focus:border-[#53eabc]/50 focus:outline-none"
                    />
                    <div className="mt-1.5 text-[11px] text-white/45">Kept in memory · signing happens in this tab</div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                  <label className="inline-flex h-9 cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.05] px-3.5 text-xs text-white/85 hover:bg-white/10">
                    <FileText className="size-3.5" />
                    Read files
                    <input
                      type="file"
                      multiple
                      className="hidden"
                      onChange={(e) => {
                        void handleUnrestrictedUpload(e.target.files, 'key');
                        e.currentTarget.value = '';
                      }}
                    />
                  </label>

                  <label className="inline-flex h-9 cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.05] px-3.5 text-xs text-white/85 hover:bg-white/10">
                    <FolderOpen className="size-3.5" />
                    Read a folder
                    <input
                      type="file"
                      multiple
                      webkitdirectory=""
                      className="hidden"
                      onChange={(e) => {
                        void handleUnrestrictedUpload(e.target.files, 'key');
                        e.currentTarget.value = '';
                      }}
                    />
                  </label>

                  <button
                    type="button"
                    onClick={handleRunScan}
                    disabled={scanning || (!publicInput.trim() && !secretInput.trim())}
                    className="inline-flex h-9 items-center gap-2 rounded-lg bg-[#53eabc] px-4 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-40"
                  >
                    {scanning ? <Loader2 className="size-3.5 animate-spin" /> : null}
                    Get public information report
                    {!scanning ? <ArrowRight className="size-3.5" /> : null}
                  </button>
                </div>

                <LiveUploadReportPanel
                  report={uploadState.report}
                  onDismiss={dismissUploadReport}
                  onInspectClaimables={() => onNavigate('/workflow?tab=claimables')}
                />
                {scanError ? <p className="text-xs text-rose-300">{scanError}</p> : null}

                {/* Raw Hex -> Compressed WIF Utility (Module B.1) */}
                <div className="rounded-xl border border-white/[0.08] bg-black/30 p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Eyebrow>Module B · Raw 32-Byte Hex to Compressed WIF (Bitcoin / Lobstr)</Eyebrow>
                    <button
                      type="button"
                      onClick={handleCheckWif}
                      className="rounded border border-white/15 bg-white/[0.05] px-2.5 py-1 text-[11px] text-white/85 hover:bg-white/10"
                    >
                      Validate &amp; Stage WIF
                    </button>
                  </div>
                  <div className="mt-2 flex flex-col gap-2 sm:flex-row">
                    <input
                      type="text"
                      value={rawWifHex}
                      onChange={(e) => setRawWifHex(e.target.value)}
                      placeholder="64-character hex secret"
                      className="mono h-8 flex-1 rounded-lg border border-white/12 bg-black/50 px-3 text-[11px] text-white"
                    />
                    {wifStatus?.valid ? (
                      <button
                        type="button"
                        onClick={() =>
                          onReveal({
                            title: 'Reveal Compressed WIF Key',
                            label: wifStatus.label,
                            value: wifStatus.wif,
                            secondaryLabel: 'Raw 32-byte Hex',
                            secondaryValue: rawWifHex,
                          })
                        }
                        className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-amber-400/30 bg-amber-400/10 px-3 text-[11px] font-medium text-amber-200 hover:bg-amber-400/20 whitespace-nowrap"
                      >
                        <KeyRound className="size-3" />
                        Export WIF (REVEAL Gate)
                      </button>
                    ) : null}
                  </div>
                  {wifStatus ? (
                    <div className="mt-1.5 text-[11px] text-emerald-300/90">
                      {wifStatus.label} · 52-char compressed WIF verified (starts with {wifStatus.wif[0]}) — locked behind
                      HITL REVEAL gate.
                    </div>
                  ) : null}
                </div>

                {/* 4 Metric Strip */}
                <div className="grid grid-cols-2 gap-4 border-t border-white/[0.07] pt-4 sm:grid-cols-4">
                  <div>
                    <div className="font-display text-2xl font-semibold text-white tabular-nums">{allNetworks.length}</div>
                    <div className="text-[11px] text-white/45">networks walked per scan</div>
                  </div>
                  <div>
                    <div className="font-display text-2xl font-semibold text-white">2</div>
                    <div className="text-[11px] text-white/45">curves · ed25519 &amp; secp256k1</div>
                  </div>
                  <div>
                    <div className="font-display text-2xl font-semibold text-white">TXT</div>
                    <div className="text-[11px] text-white/45">plain-text export of every field</div>
                  </div>
                  <div>
                    <div className="font-display text-2xl font-semibold text-white">In-tab</div>
                    <div className="text-[11px] text-white/45">key derivation · keys never sent</div>
                  </div>
                </div>
              </div>
            ) : null}

            {activeTab === 'phrase' ? (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Eyebrow>BIP-39 / BIP-44 / BIP-49 / BIP-84 / SLIP-0010 Derivation Trees</Eyebrow>
                  <div className="flex flex-wrap items-center gap-2">
                    <label className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-white/15 bg-white/[0.05] px-2.5 py-1 text-[11px] text-white/85 hover:bg-white/10">
                      <FileText className="size-3" />
                      Read files
                      <input
                        type="file"
                        multiple
                        className="hidden"
                        onChange={(e) => {
                          void handleUnrestrictedUpload(e.target.files, 'phrase');
                          e.currentTarget.value = '';
                        }}
                      />
                    </label>
                    <label className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-white/15 bg-white/[0.05] px-2.5 py-1 text-[11px] text-white/85 hover:bg-white/10">
                      <FolderOpen className="size-3" />
                      Read a folder
                      <input
                        type="file"
                        multiple
                        webkitdirectory=""
                        className="hidden"
                        onChange={(e) => {
                          void handleUnrestrictedUpload(e.target.files, 'phrase');
                          e.currentTarget.value = '';
                        }}
                      />
                    </label>
                    <button
                      type="button"
                      onClick={() => setPhrase(generateMnemonic(wordlist, 128))}
                      className="inline-flex items-center gap-1 rounded-lg border border-white/15 bg-white/[0.05] px-2.5 py-1 text-[11px] text-white/85 hover:bg-white/10"
                    >
                      <Sparkles className="size-3 text-[#53eabc]" />
                      Generate 12-Word BIP-39 Phrase
                    </button>
                    {phraseValid ? (
                      <button
                        type="button"
                        onClick={() =>
                          onReveal({
                            title: 'Reveal BIP-39 Recovery Seed',
                            label: 'BIP-39 Mnemonic Phrase',
                            value: phrase,
                          })
                        }
                        className="inline-flex items-center gap-1 rounded-lg border border-amber-400/25 bg-amber-400/10 px-2.5 py-1 text-[11px] text-amber-200 hover:bg-amber-400/20"
                      >
                        <KeyRound className="size-3" />
                        Copy Seed (REVEAL)
                      </button>
                    ) : null}
                  </div>
                </div>
                <LiveUploadReportPanel
                  report={uploadState.report}
                  onDismiss={dismissUploadReport}
                  onInspectClaimables={() => onNavigate('/workflow?tab=claimables')}
                />
                {phraseUploadResult ? (
                  <div className="rounded-xl border border-[#53eabc]/25 bg-[#53eabc]/[0.06] p-3 text-xs space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[#53eabc]">
                        Uploaded {phraseUploadResult.fileCount} file(s) · found {phraseUploadResult.mnemonics.length} phrase(s) &amp; {phraseUploadResult.secrets.length} key(s)
                      </span>
                      {(phraseUploadResult.mnemonics.length > 0 || phraseUploadResult.secrets.length > 0) ? (
                        <button
                          type="button"
                          onClick={() =>
                            uploadSecretsBatchToSite(phraseUploadResult.secrets, phraseUploadResult.mnemonics, 'phrase')
                          }
                          className="rounded border border-[#53eabc]/40 bg-[#53eabc]/15 px-2.5 py-1 text-[11px] font-medium text-[#53eabc] hover:bg-[#53eabc]/25"
                        >
                          Sync All Wallets to Site
                        </button>
                      ) : null}
                    </div>
                    {phraseUploadResult.mnemonics.length > 1 ? (
                      <div className="flex flex-wrap gap-1.5">
                        {phraseUploadResult.mnemonics.map((m, idx) => (
                          <button
                            key={`${m.mnemonic}-${idx}`}
                            type="button"
                            onClick={() => setPhrase(m.mnemonic)}
                            className={`rounded border px-2 py-0.5 text-[11px] ${
                              phrase === m.mnemonic
                                ? 'border-[#53eabc] bg-[#53eabc]/20 text-white'
                                : 'border-white/15 bg-black/40 text-white/70 hover:text-white'
                            }`}
                          >
                            {m.label || `Phrase #${idx + 1}`}
                          </button>
                        ))}
                      </div>
                    ) : null}
                  </div>
                ) : null}

                <div className="grid gap-3 sm:grid-cols-[1.5fr_1fr]">
                  <label className="block">
                    <span className="text-xs text-white/65">12 or 24-word BIP-39 Mnemonic</span>
                    <textarea
                      rows={3}
                      value={phrase}
                      onChange={(e) => setPhrase(e.target.value)}
                      spellCheck={false}
                      className="mono mt-1 w-full rounded-xl border border-white/12 bg-black/50 p-3 text-xs text-white"
                    />
                  </label>
                  <label className="block">
                    <span className="text-xs text-white/65">BIP-39 Passphrase (optional)</span>
                    <input
                      type="password"
                      value={phrasePassphrase}
                      onChange={(e) => setPhrasePassphrase(e.target.value)}
                      placeholder="Empty unless set"
                      className="mt-1 h-10 w-full rounded-xl border border-white/12 bg-black/50 px-3 text-xs text-white"
                    />
                    <div className="mt-1.5 text-[11px] text-white/45">
                      {phraseValid ? `Valid BIP-39 checksum · ${matrixRows.length} default chain accounts derived` : 'Enter a valid 12/24-word BIP-39 phrase'}
                    </div>
                  </label>
                </div>

                {/* Unrestricted Derivation Custom Path & Sweep (0..20000 and 0..-2000) */}
                <div className="rounded-xl border border-white/[0.08] bg-black/35 p-3.5 space-y-3">
                  <Eyebrow>Unrestricted Path Derivation &amp; Index Sweep (0..20000 / 0..-2000)</Eyebrow>
                  <div className="grid gap-2.5 sm:grid-cols-4">
                    <label className="block sm:col-span-2">
                      <span className="text-[11px] text-white/55">Network Preset</span>
                      <select
                        value={selectedPresetId}
                        onChange={(e) => {
                          const p = DERIVATION_PRESETS.find((x) => x.id === e.target.value);
                          setSelectedPresetId(e.target.value);
                          if (p) {
                            setCustomPath(p.account1Path);
                            setCustomCurve(p.curve);
                          }
                        }}
                        className="mt-1 h-8 w-full rounded-lg border border-white/12 bg-black/60 px-2 text-xs text-white"
                      >
                        {DERIVATION_PRESETS.map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.label} · {p.pathTemplate}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label className="block">
                      <span className="text-[11px] text-white/55">Start Index</span>
                      <input
                        type="number"
                        min={-2000}
                        max={20000}
                        value={sweepStart}
                        onChange={(e) => setSweepStart(e.target.value)}
                        className="mono mt-1 h-8 w-full rounded-lg border border-white/12 bg-black/60 px-2.5 text-xs text-white"
                      />
                    </label>
                    <label className="block">
                      <span className="text-[11px] text-white/55">End Index</span>
                      <input
                        type="number"
                        min={-2000}
                        max={20000}
                        value={sweepEnd}
                        onChange={(e) => setSweepEnd(e.target.value)}
                        className="mono mt-1 h-8 w-full rounded-lg border border-white/12 bg-black/60 px-2.5 text-xs text-white"
                      />
                    </label>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <input
                      type="text"
                      value={customPath}
                      onChange={(e) => setCustomPath(e.target.value)}
                      placeholder="Custom path m/84'/0'/0'/0/0"
                      className="mono h-8 flex-1 min-w-[180px] rounded-lg border border-white/12 bg-black/60 px-2.5 text-xs text-white"
                    />
                    <select
                      value={customCurve}
                      onChange={(e) => setCustomCurve(e.target.value as CurveType)}
                      className="mono h-8 rounded-lg border border-white/12 bg-black/60 px-2 text-xs text-white"
                    >
                      <option value="secp256k1">secp256k1</option>
                      <option value="ed25519">ed25519</option>
                    </select>
                    <button
                      type="button"
                      onClick={handleDeriveCustomPath}
                      disabled={!phraseValid}
                      className="h-8 rounded-lg border border-white/15 bg-white/[0.06] px-3 text-xs text-white hover:bg-white/10"
                    >
                      Derive Custom Path
                    </button>
                    <button
                      type="button"
                      onClick={handleRunSweep}
                      disabled={!phraseValid}
                      className="h-8 rounded-lg bg-[#53eabc] px-3 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8]"
                    >
                      Sweep Range
                    </button>
                    <button
                      type="button"
                      disabled={!matrixRows.length}
                      onClick={() =>
                        downloadTextFile(
                          `parallax-derivations-${Date.now()}.txt`,
                          formatDerivationExport(sweepRows.length ? sweepRows : matrixRows, false),
                        )
                      }
                      className="inline-flex h-8 items-center gap-1 rounded-lg border border-white/15 px-2.5 text-xs text-white/80 hover:bg-white/10"
                    >
                      <Download className="size-3" />
                      Export TXT
                    </button>
                  </div>

                  {customDerivedRow ? (
                    <div className="rounded-lg border border-[#53eabc]/30 bg-[#53eabc]/[0.05] p-2.5 text-xs">
                      <span className="mono text-white/50">{customDerivedRow.path}:</span>{' '}
                      <span className="mono text-[#53eabc] break-all">{customDerivedRow.address}</span>
                    </div>
                  ) : null}
                </div>
              </div>
            ) : null}

            {activeTab === 'decipher' ? (
              <div className="space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <Eyebrow>Decipher Raw Material &amp; State Dumps</Eyebrow>
                    <p className="mt-1 text-xs text-white/50">
                      Upload any file or folder (any type, any size) or paste keystores, Snap encrypted state (<span className="mono">Cipher / Salt / IV</span>),
                      JWT tokens, WIF keys, Stellar <span className="mono">S…</span> seeds, or 64-hex strings.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <label className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.05] px-3 text-xs text-white/85 hover:bg-white/10">
                      <FileText className="size-3.5" />
                      Read files
                      <input
                        type="file"
                        multiple
                        className="hidden"
                        onChange={(e) => {
                          void handleUnrestrictedUpload(e.target.files, 'decipher');
                          e.currentTarget.value = '';
                        }}
                      />
                    </label>
                    <label className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.05] px-3 text-xs text-white/85 hover:bg-white/10">
                      <FolderOpen className="size-3.5" />
                      Read a folder
                      <input
                        type="file"
                        multiple
                        webkitdirectory=""
                        className="hidden"
                        onChange={(e) => {
                          void handleUnrestrictedUpload(e.target.files, 'decipher');
                          e.currentTarget.value = '';
                        }}
                      />
                    </label>
                  </div>
                </div>

                <LiveUploadReportPanel
                  report={uploadState.report}
                  onDismiss={dismissUploadReport}
                  onInspectClaimables={() => onNavigate('/workflow?tab=claimables')}
                />

                <textarea
                  aria-label="Decipher raw payload input"
                  rows={5}
                  value={decipherText}
                  onChange={(e) => setDecipherText(e.target.value)}
                  placeholder="Paste or upload raw keystores, Snap Cipher/Salt/IV dumps, JWT metadata, derivation logs, hex, or WIF…"
                  className="mono w-full rounded-xl border border-white/12 bg-black/50 p-3 text-xs text-white"
                />

                {decipherNonWalletCreds.length > 0 ? (
                  <div className="rounded-xl border border-amber-400/25 bg-amber-400/[0.07] p-3 text-xs text-amber-100">
                    <div className="font-medium text-amber-200">
                      Non-wallet configuration metadata skipped from key derivation ({decipherNonWalletCreds.join(', ')})
                    </div>
                    <p className="mt-0.5 text-[11px] text-amber-100/75">
                      Configure <span className="mono">INFURA_PROJECT_ID</span>,{' '}
                      <span className="mono">*_RPC_FAILOVER_URL</span>, <span className="mono">APP_ENCRYPTION_KEY</span>,{' '}
                      <span className="mono">JWT_SECRET</span>, and <span className="mono">DATABASE_URL</span> / Supabase
                      env vars in the AI Studio <strong>Secrets</strong> panel rather than storing them in browser wallet state.
                    </p>
                  </div>
                ) : null}

                {/* 0. Detected BIP-39 Mnemonics */}
                {decipherMnemonics.length > 0 ? (
                  <div className="space-y-2">
                    <Eyebrow>Detected BIP-39 Mnemonics ({decipherMnemonics.length})</Eyebrow>
                    {decipherMnemonics.map((item, idx) => (
                      <div
                        key={`${item.label || 'mnemonic'}-${idx}`}
                        className="panel-tight flex flex-wrap items-center justify-between gap-2 p-3"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-2 text-xs font-medium text-white">
                            <span>{item.label || `Mnemonic #${idx + 1}`}</span>
                            <StatusTag tone="info">{item.mnemonic.split(/\s+/).length} words</StatusTag>
                          </div>
                          <div className="mono mt-0.5 text-[11px] text-white/50">
                            Checksum verified · masked behind REVEAL gate
                          </div>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => {
                              setPhrase(item.mnemonic);
                              setActiveTab('phrase');
                            }}
                            className="rounded border border-[#53eabc]/35 bg-[#53eabc]/10 px-2.5 py-1 text-[11px] font-medium text-[#53eabc] hover:bg-[#53eabc]/20"
                          >
                            Load into BIP-44 Tree
                          </button>
                          <button
                            type="button"
                            onClick={() =>
                              onReveal({
                                title: 'Reveal BIP-39 Recovery Phrase',
                                label: item.label || `Mnemonic #${idx + 1}`,
                                value: item.mnemonic,
                              })
                            }
                            className="rounded border border-amber-400/30 bg-amber-400/10 px-2.5 py-1 text-[11px] text-amber-200 hover:bg-amber-400/20"
                          >
                            View Seed
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : null}

                {/* 1. Plaintext Cryptographic Secrets */}
                {decipherResults.length > 0 ? (
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <Eyebrow>Extracted Secret Material ({decipherResults.length})</Eyebrow>
                      <button
                        type="button"
                        disabled={bulkDecipherSaving}
                        onClick={handleSaveAllDecipherKeys}
                        className="rounded border border-[#53eabc]/35 bg-[#53eabc]/10 px-2.5 py-1 text-[11px] font-medium text-[#53eabc] hover:bg-[#53eabc]/20 disabled:opacity-40"
                      >
                        {bulkDecipherSaving ? 'Saving…' : 'Save All Extracted Keys'}
                      </button>
                    </div>
                    <div className="max-h-60 space-y-2 overflow-y-auto pr-1">
                      {decipherResults.map((rec, i) => (
                        <div key={`${rec.curve}-${rec.secret}-${i}`} className="panel-tight flex items-center justify-between gap-3 p-3">
                          <div className="min-w-0">
                            <div className="text-xs font-medium text-white">
                              {rec.format} · <span className="mono text-white/50">{rec.curve}</span>
                            </div>
                            <div className="mono truncate text-[11px] text-[#53eabc]">
                              {rec.addresses.stellar || rec.addresses.ethereum}
                            </div>
                          </div>
                          <button
                            type="button"
                            onClick={() =>
                              onReveal({
                                title: 'Reveal Extracted Secret',
                                label: rec.format,
                                value: rec.secret,
                                address: rec.addresses.stellar || rec.addresses.ethereum,
                              })
                            }
                            className="rounded border border-amber-400/30 bg-amber-400/10 px-2.5 py-1 text-[11px] text-amber-200 hover:bg-amber-400/20"
                          >
                            View Key
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}

                {/* 2. Enumerated Public Addresses & Derivation Paths (Lookup only — secret key required for wallets) */}
                {decipherAddresses.length > 0 ? (
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <Eyebrow>Extracted Public Addresses &amp; Paths ({decipherAddresses.length})</Eyebrow>
                      <span className="text-[11px] text-white/45">
                        Lookup only · secret key required to save as wallet
                      </span>
                    </div>
                    <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1">
                      {decipherAddresses.map((item) => (
                        <div
                          key={`${item.networkId}-${item.address}`}
                          className="panel-tight flex flex-wrap items-center justify-between gap-2 p-2.5"
                        >
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2 text-xs text-white">
                              <span className="font-medium">{item.network}</span>
                              {item.path ? (
                                <span className="mono rounded bg-white/[0.06] px-1.5 py-0.5 text-[10px] text-[#53eabc]">
                                  {item.path}
                                </span>
                              ) : null}
                            </div>
                            <div className="mono mt-0.5 truncate text-[11px] text-white/75">{item.address}</div>
                          </div>
                          <button
                            type="button"
                            onClick={() => {
                              setPublicInput(item.address);
                              setActiveTab('key');
                            }}
                            className="rounded border border-white/15 bg-white/[0.05] px-2.5 py-1 text-[11px] text-white hover:bg-white/10"
                          >
                            Inspect on Ledger
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}

                {/* 3. Local JWT Claims Inspector (Read-Only) */}
                {decipherJwts.length > 0 ? (
                  <div className="space-y-2">
                    <Eyebrow>Decoded JWT Metadata ({decipherJwts.length} · Local Read-Only)</Eyebrow>
                    {decipherJwts.map((jwt, idx) => (
                      <div key={`${jwt.preview}-${idx}`} className="panel-tight space-y-1.5 p-3 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="mono text-[11px] text-white/70">{jwt.preview}</span>
                          {jwt.isExpired !== undefined ? (
                            <StatusTag tone={jwt.isExpired ? 'warn' : 'good'}>
                              {jwt.isExpired ? 'Expired Token' : 'Active Window'}
                            </StatusTag>
                          ) : null}
                        </div>
                        <div className="grid gap-1 text-[11px] text-white/65 sm:grid-cols-2">
                          {jwt.issuer ? (
                            <div className="truncate">
                              <span className="text-white/35">iss:</span> <span className="mono">{jwt.issuer}</span>
                            </div>
                          ) : null}
                          {jwt.subject ? (
                            <div className="truncate">
                              <span className="text-white/35">sub:</span> <span className="mono">{jwt.subject}</span>
                            </div>
                          ) : null}
                          {jwt.clientId ? (
                            <div className="truncate">
                              <span className="text-white/35">client_id:</span>{' '}
                              <span className="mono">{jwt.clientId}</span>
                            </div>
                          ) : null}
                          {jwt.expiresAtIso ? (
                            <div className="truncate">
                              <span className="text-white/35">exp:</span>{' '}
                              <span className="mono">{jwt.expiresAtIso}</span>
                            </div>
                          ) : null}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : null}

                {/* 4. Encrypted Snap / Vault AES-256-GCM Decryptor */}
                <div className="panel-tight space-y-3 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Eyebrow>Encrypted Snap / Vault Decryptor (AES-256-GCM)</Eyebrow>
                    {decipherVaultBlobs.length > 0 ? (
                      <StatusTag tone={decipherVaultBlobs[0].cipherBase64 ? 'info' : 'warn'}>
                        {decipherVaultBlobs[0].cipherBase64
                          ? `Parsed Cipher + IV${decipherVaultBlobs[0].iterations ? ` (${decipherVaultBlobs[0].iterations} iter)` : ''}`
                          : `Parsed Salt + IV${decipherVaultBlobs[0].iterations ? ` (${decipherVaultBlobs[0].iterations} iter)` : ''} · Paste Cipher`}
                      </StatusTag>
                    ) : null}
                  </div>
                  <div className="grid gap-2.5 sm:grid-cols-2">
                    <label className="block sm:col-span-2">
                      <span className="eyebrow">Cipher (Base64)</span>
                      <input
                        type="text"
                        value={vaultCipher}
                        onChange={(e) => setVaultCipher(e.target.value)}
                        placeholder="Base64 ciphertext…"
                        className="mono mt-1 h-8 w-full rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
                      />
                    </label>
                    <label className="block">
                      <span className="eyebrow">Salt (Base64)</span>
                      <input
                        type="text"
                        value={vaultSalt}
                        onChange={(e) => setVaultSalt(e.target.value)}
                        placeholder="Base64 salt (optional for direct key)"
                        className="mono mt-1 h-8 w-full rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
                      />
                    </label>
                    <label className="block">
                      <span className="eyebrow">IV (Hex or Base64)</span>
                      <input
                        type="text"
                        value={vaultIv}
                        onChange={(e) => setVaultIv(e.target.value)}
                        placeholder="12-byte or 16-byte IV hex / Base64"
                        className="mono mt-1 h-8 w-full rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
                      />
                    </label>
                    <label className="block sm:col-span-2">
                      <span className="eyebrow">Vault Password or 256-bit Key</span>
                      <input
                        type="password"
                        value={vaultSecret}
                        onChange={(e) => setVaultSecret(e.target.value)}
                        placeholder="Enter vault passphrase or 64-hex / Base64 256-bit key (stays in-tab)"
                        className="mono mt-1 h-8 w-full rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
                      />
                    </label>
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={handleDecryptVault}
                      disabled={vaultDecrypting || !vaultCipher.trim() || !vaultIv.trim() || !vaultSecret}
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-[#53eabc] px-3 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-40"
                    >
                      {vaultDecrypting ? <Loader2 className="size-3.5 animate-spin" /> : <KeyRound className="size-3.5" />}
                      Decrypt Locally in Memory
                    </button>
                    {vaultOutcome?.ok && vaultOutcome.plaintext ? (
                      <button
                        type="button"
                        onClick={() =>
                          onReveal({
                            title: 'Reveal Decrypted Vault Plaintext',
                            label: vaultOutcome.method || 'AES-256-GCM Plaintext',
                            value: vaultOutcome.plaintext!,
                          })
                        }
                        className="rounded border border-amber-400/30 bg-amber-400/10 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-400/20"
                      >
                        Reveal Decrypted Payload
                      </button>
                    ) : null}
                  </div>
                  {vaultOutcome ? (
                    <div
                      className={`rounded-lg border px-3 py-2 text-xs ${
                        vaultOutcome.ok
                          ? 'border-[#53eabc]/30 bg-[#53eabc]/10 text-[#53eabc]'
                          : 'border-rose-400/30 bg-rose-400/10 text-rose-200'
                      }`}
                    >
                      {vaultOutcome.ok
                        ? `Decrypted cleanly via ${vaultOutcome.method}. Click "Reveal Decrypted Payload" and type REVEAL to view.`
                        : vaultOutcome.error}
                    </div>
                  ) : null}
                </div>
              </div>
            ) : null}

            {activeTab === 'stego' ? (
              <div className="space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <Eyebrow>Steganography &amp; Metadata Inspection</Eyebrow>
                    <p className="mt-1 text-xs text-white/50">
                      Upload any file or folder (images, binaries, PDFs, archives, or exports — any type and any size) to scan full payloads and trailing metadata in-tab.
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <label className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.05] px-3 text-xs text-white/85 hover:bg-white/10">
                      <FileText className="size-3.5" />
                      Read files
                      <input
                        type="file"
                        multiple
                        className="hidden"
                        onChange={(e) => {
                          void handleUnrestrictedUpload(e.target.files, 'stego');
                          e.currentTarget.value = '';
                        }}
                      />
                    </label>
                    <label className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.05] px-3 text-xs text-white/85 hover:bg-white/10">
                      <FolderOpen className="size-3.5" />
                      Read a folder
                      <input
                        type="file"
                        multiple
                        webkitdirectory=""
                        className="hidden"
                        onChange={(e) => {
                          void handleUnrestrictedUpload(e.target.files, 'stego');
                          e.currentTarget.value = '';
                        }}
                      />
                    </label>
                  </div>
                </div>

                <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-white/20 bg-black/30 p-8 text-center hover:border-[#53eabc]/50">
                  <ImageIcon className="size-6 text-white/45" />
                  <span className="mt-2 text-xs text-white/75">
                    Select any files (no file type, file size, or key count limits)
                  </span>
                  <input
                    type="file"
                    multiple
                    className="hidden"
                    onChange={(e) => {
                      void handleUnrestrictedUpload(e.target.files, 'stego');
                      e.currentTarget.value = '';
                    }}
                  />
                </label>

                <LiveUploadReportPanel
                  report={uploadState.report}
                  onDismiss={dismissUploadReport}
                  onInspectClaimables={() => onNavigate('/workflow?tab=claimables')}
                />
                {stegoSummary ? <p className="text-xs text-[#53eabc]">{stegoSummary}</p> : null}

                {stegoUploadResult ? (
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <Eyebrow>Scanned File Artifacts ({stegoUploadResult.fileArtifacts.length})</Eyebrow>
                      {(stegoUploadResult.secrets.length > 0 || stegoUploadResult.mnemonics.length > 0) ? (
                        <div className="flex flex-wrap gap-2">
                          <button
                            type="button"
                            onClick={() =>
                              uploadSecretsBatchToSite(stegoUploadResult.secrets, stegoUploadResult.mnemonics, 'stego')
                            }
                            className="rounded border border-[#53eabc]/40 bg-[#53eabc]/15 px-2.5 py-1 text-[11px] font-medium text-[#53eabc] hover:bg-[#53eabc]/25"
                          >
                            Upload All Keys to Site ({stegoUploadResult.secrets.length})
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setDecipherText(stegoUploadResult.textSample);
                              setActiveTab('decipher');
                            }}
                            className="rounded border border-white/15 bg-white/[0.05] px-2.5 py-1 text-[11px] text-white hover:bg-white/10"
                          >
                            Open in Decipher
                          </button>
                        </div>
                      ) : null}
                    </div>
                    <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1">
                      {stegoUploadResult.fileArtifacts.map((art, i) => (
                        <div key={`${art.fileName}-${i}`} className="panel-tight flex flex-wrap items-center justify-between gap-2 p-2.5 text-xs">
                          <div className="min-w-0">
                            <div className="font-medium text-white truncate">{art.fileName}</div>
                            <div className="mono text-[11px] text-white/45">
                              {art.formatHint} · {(art.sizeBytes / 1024).toFixed(1)} KB
                              {art.trailingBytesCount > 0 ? ` · ${art.trailingBytesCount} trailing bytes after EOF` : ''}
                            </div>
                          </div>
                          <div className="mono text-[11px] text-[#53eabc]">
                            {art.secretsFound} key(s) · {art.mnemonicsFound} phrase(s)
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : null}
              </div>
            ) : null}
          </div>

          {/* Right Column: Networks Walked & Add Custom Network */}
          <div className="flex flex-col bg-white/[0.015] p-5 sm:p-7">
            <div className="flex items-center justify-between">
              <Eyebrow>Networks Walked</Eyebrow>
              <span className="mono text-xs text-white/45">
                {allNetworks.length} / {allNetworks.length}
              </span>
            </div>

            <div className="mt-3 max-h-72 flex-1 divide-y divide-white/[0.04] overflow-y-auto pr-1">
              {allNetworks.map((net) => (
                <div key={net.id} className="flex items-center justify-between gap-2 py-1.5">
                  <span className="text-xs text-white/80">{net.name}</span>
                  <div className="flex items-center gap-2">
                    <span className="mono text-[10px] text-white/35">{net.family}</span>
                    {net.custom ? (
                      <button
                        type="button"
                        aria-label={`Remove ${net.name}`}
                        onClick={async () => {
                          await fetch(`/api/custom-networks/${encodeURIComponent(net.id)}`, {
                            method: 'DELETE',
                          }).catch(() => {});
                          setCustomNetworks((prev) => prev.filter((c) => c.id !== net.id));
                        }}
                        className="text-white/35 hover:text-rose-300"
                      >
                        <Trash2 className="size-3" />
                      </button>
                    ) : null}
                  </div>
                </div>
              ))}
            </div>

            {showAddNetwork ? (
              <div className="mt-3 space-y-2 rounded-xl border border-white/12 bg-black/45 p-3">
                <input
                  type="text"
                  value={newNet.name}
                  onChange={(e) => setNewNet({ ...newNet, name: e.target.value })}
                  placeholder="Name — e.g. Private Horizon"
                  className="h-8 w-full rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
                />
                <select
                  value={newNet.kind}
                  onChange={(e) => setNewNet({ ...newNet, kind: e.target.value, endpoint: DEFAULT_ENDPOINTS[e.target.value] })}
                  className="h-8 w-full rounded-lg border border-white/12 bg-black/50 px-2 text-xs text-white"
                >
                  {CUSTOM_NETWORK_KINDS.map((k) => (
                    <option key={k.id} value={k.id}>
                      {k.label}
                    </option>
                  ))}
                </select>
                <input
                  type="text"
                  value={newNet.endpoint}
                  onChange={(e) => setNewNet({ ...newNet, endpoint: e.target.value })}
                  placeholder="https://…"
                  className="mono h-8 w-full rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
                />
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={async () => {
                      if (!newNet.name.trim() || !/^https?:\/\//.test(newNet.endpoint)) return;
                      const res = await fetch('/api/custom-networks', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify(newNet),
                      });
                      if (res.ok) {
                        const created = await res.json();
                        setCustomNetworks((prev) => [...prev, created]);
                        setShowAddNetwork(false);
                      }
                    }}
                    className="h-8 flex-1 rounded-lg bg-[#53eabc] text-xs font-semibold text-[#061812]"
                  >
                    Add Network
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowAddNetwork(false)}
                    className="h-8 rounded-lg border border-white/15 px-3 text-xs text-white/75"
                  >
                    Cancel
                  </button>
                </div>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setShowAddNetwork(true)}
                className="mt-3 inline-flex h-8 w-full items-center justify-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] text-xs text-white/85 hover:bg-white/10"
              >
                <Plus className="size-3.5" />
                Add custom network
              </button>
            )}

            {configStatus ? (
              <div className="mt-4 rounded-xl border border-white/[0.08] bg-black/35 p-3 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <Eyebrow>Server Secrets Readiness</Eyebrow>
                  <span className="mono text-[10px] text-white/40">env-backed</span>
                </div>
                <div className="grid grid-cols-2 gap-2 text-[11px]">
                  <div className="flex items-center justify-between gap-1.5 rounded-lg border border-white/[0.05] bg-black/30 px-2 py-1.5">
                    <span className="text-white/55">Infura &amp; Gas</span>
                    <StatusTag tone={configStatus.infuraPrimary || configStatus.infuraGasApi ? 'good' : 'neutral'}>
                      {configStatus.infuraPrimary || configStatus.infuraGasApi ? 'Active' : 'Public RPC'}
                    </StatusTag>
                  </div>
                  <div className="flex items-center justify-between gap-1.5 rounded-lg border border-white/[0.05] bg-black/30 px-2 py-1.5">
                    <span className="text-white/55">QuickNode</span>
                    <StatusTag tone={configStatus.quickNodeFailovers > 0 ? 'good' : 'neutral'}>
                      {configStatus.quickNodeFailovers} set
                    </StatusTag>
                  </div>
                  <div className="flex items-center justify-between gap-1.5 rounded-lg border border-white/[0.05] bg-black/30 px-2 py-1.5">
                    <span className="text-white/55">AES-256 Store</span>
                    <StatusTag tone={configStatus.encryptionAtRestEnabled ? 'good' : 'neutral'}>
                      {configStatus.encryptionAtRestEnabled ? 'Encrypted' : 'Plaintext'}
                    </StatusTag>
                  </div>
                  <div className="flex items-center justify-between gap-1.5 rounded-lg border border-white/[0.05] bg-black/30 px-2 py-1.5">
                    <span className="text-white/55">DB / Auth</span>
                    <StatusTag tone={configStatus.databaseConfigured || configStatus.supabaseConfigured ? 'good' : 'neutral'}>
                      {configStatus.databaseConfigured || configStatus.supabaseConfigured ? 'Configured' : 'Local JSON'}
                    </StatusTag>
                  </div>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      </section>

      {/* Master Dashboard Table (Module D) */}
      <MasterDashboardTable
        rows={dashboardRows}
        priceSource={priceSource}
        onReveal={onReveal}
        onClaimablesShortcut={(row) =>
          onNavigate(`/workflow?tab=claimables&wallet=${encodeURIComponent(row.publicAddress)}`)
        }
        onAction={(row, action) => {
          const tpl =
            action === 'merge'
              ? row.chainModel === 'bitcoin'
                ? 'utxo-consolidation'
                : row.chainModel === 'stellar'
                  ? 'accountMerge'
                  : undefined
              : action === 'sell' && row.chainModel === 'evm'
                ? 'erc20-swap'
                : undefined;
          setStagingTarget({ model: row.chainModel, address: row.publicAddress, template: tpl });
        }}
      />

      {/* Context-Aware Multi-Chain Tx Staging Drawer (opened via Master Table or direct use) */}
      {stagingTarget ? (
        <MultiChainTxStaging
          initialChainModel={stagingTarget.model}
          initialAddress={stagingTarget.address}
          initialTemplate={stagingTarget.template}
          onStageConfirm={(staged) =>
            onStageTx(staged, async (simulateOnly) => {
              await fetch('/api/tx-runs', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                  id: `run-${Date.now()}`,
                  label: staged.title,
                  kind: 'single',
                  process: 'console-master-table',
                  status: simulateOnly ? 'simulated' : 'staged',
                  network: staged.chain,
                  source: staged.signer,
                  signerAddress: staged.signer,
                  operations: [staged.humanSummary],
                  startedAt: new Date().toISOString(),
                  endedAt: new Date().toISOString(),
                }),
              });
              return { ok: true };
            })
          }
        />
      ) : null}

      {/* Public Information Report */}
      <section id="report" className="space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <Eyebrow>Public Information Report</Eyebrow>
            <h2 className="mt-1 font-display text-2xl font-semibold text-white">
              Everything attached to a wallet, on every network it reaches.
            </h2>
          </div>
          {report ? (
            <div className="flex flex-wrap items-center gap-2">
              {hasSecretMaterialForSave ? (
                <button
                  type="button"
                  onClick={handleSaveToFolder}
                  className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.05] px-3 text-xs text-white hover:bg-white/10"
                >
                  Save to Wallet Folder
                </button>
              ) : (
                <span className="text-[11px] text-white/45">
                  Secret key required to save as a wallet
                </span>
              )}
              <button
                type="button"
                onClick={() => downloadTextFile(`parallax-report-${Date.now()}.txt`, formatScanReportText(report))}
                className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-[#53eabc] px-3 text-xs font-semibold text-[#061812]"
              >
                <Download className="size-3.5" />
                Export TXT
              </button>
            </div>
          ) : null}
        </div>

        {saveNotice ? (
          <div className="rounded-xl border border-[#53eabc]/30 bg-[#53eabc]/10 px-4 py-2.5 text-xs text-[#53eabc]">
            {saveNotice}
          </div>
        ) : null}

        {report ? (
          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
            {report.networks.map((n) => (
              <article key={n.id} className="panel-tight flex flex-col gap-2.5 p-4">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <h3 className="text-sm font-medium text-white">{n.name}</h3>
                      <span className="mono text-[10px] text-white/40">{n.curve}</span>
                    </div>
                    {n.address ? (
                      <div className="mono mt-1 truncate text-[11px] text-[#53eabc]">{n.address}</div>
                    ) : null}
                  </div>
                  <StatusTag
                    tone={
                      n.verdict === 'approved'
                        ? 'good'
                        : n.verdict === 'derived'
                          ? 'info'
                          : n.verdict === 'denied'
                            ? 'bad'
                            : 'warn'
                    }
                  >
                    {n.verdict}
                  </StatusTag>
                </div>
                {n.reason ? <p className="text-xs text-white/50">{n.reason}</p> : null}
                {n.data?.balances?.length ? (
                  <div className="border-t border-white/[0.06] pt-2 space-y-1">
                    {n.data.balances.map((b, i) => (
                      <div key={i} className="flex items-baseline justify-between text-xs">
                        <span className="mono text-white/60">{b.asset}</span>
                        <span className="mono text-white">{b.balance}</span>
                      </div>
                    ))}
                  </div>
                ) : null}
                {n.explorer ? (
                  <a
                    href={n.explorer}
                    target="_blank"
                    rel="noreferrer"
                    className="mt-auto inline-flex items-center gap-1 text-[11px] text-[#53eabc]/80 hover:text-[#53eabc]"
                  >
                    <ExternalLink className="size-3" />
                    Explorer
                  </a>
                ) : null}
              </article>
            ))}
          </div>
        ) : (
          <div className="panel p-6 text-xs text-white/50">
            Paste an address, key, or phrase above and run the report — or explore the derived BIP-39/BIP-44 matrix in the
            Master Dashboard Table.
          </div>
        )}
      </section>

      {/* Wallet Folder */}
      <section className="panel p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <Eyebrow>Wallet Folder</Eyebrow>
            <p className="mt-1 text-xs text-white/50">
              {wallets.length} saved wallet file(s) synced across Workflow, Atlas, and Portfolio
              {wallets.length > liveSyncCursor ? ` · Live RPC synced ${liveSyncCursor}/${wallets.length}` : ''}
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {wallets.length > liveSyncCursor ? (
              <button
                type="button"
                disabled={liveSyncBusy}
                onClick={() => void syncNextWalletBatch()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#53eabc]/35 bg-[#53eabc]/10 px-3 py-1.5 text-xs font-medium text-[#53eabc] hover:bg-[#53eabc]/20 disabled:opacity-50"
              >
                {liveSyncBusy ? 'Syncing…' : `Sync Next ${Math.min(24, wallets.length - liveSyncCursor)} Balances`}
              </button>
            ) : null}
            {Math.ceil(wallets.length / 24) > 1 ? (
              <div className="inline-flex items-center gap-1 text-[11px] text-white/75">
                <button
                  type="button"
                  disabled={walletFolderPage === 0}
                  onClick={() => setWalletFolderPage((p) => Math.max(0, p - 1))}
                  className="rounded border border-white/15 bg-white/[0.04] px-2 py-1 hover:bg-white/10 disabled:opacity-40"
                >
                  Prev
                </button>
                <span className="mono px-1">
                  {walletFolderPage + 1}/{Math.max(1, Math.ceil(wallets.length / 24))}
                </span>
                <button
                  type="button"
                  disabled={walletFolderPage >= Math.max(1, Math.ceil(wallets.length / 24)) - 1}
                  onClick={() =>
                    setWalletFolderPage((p) => Math.min(Math.max(1, Math.ceil(wallets.length / 24)) - 1, p + 1))
                  }
                  className="rounded border border-white/15 bg-white/[0.04] px-2 py-1 hover:bg-white/10 disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            ) : null}
            <button
              type="button"
              onClick={() => onNavigate('/workflow')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.05] px-3 py-1.5 text-xs text-white hover:bg-white/10"
            >
              <Compass className="size-3.5 text-[#53eabc]" />
              Open in Workflow
            </button>
          </div>
        </div>

        <div className="mt-3 grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {wallets
            .filter((w) => hasWalletSecret(w))
            .slice(walletFolderPage * 24, (walletFolderPage + 1) * 24)
            .map((w) => (
              <div key={w.id} className="panel-tight p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-white truncate">{w.name}</span>
                  <StatusTag tone={w.funded ? 'good' : 'neutral'}>{w.role}</StatusTag>
                </div>
                <div className="mono mt-1.5 truncate text-[11px] text-[#53eabc]/85">
                  {w.addresses?.stellar || Object.values(w.addresses || {})[0]}
                </div>
                <div className="mt-1 text-[11px] text-white/40">{w.verification || w.source}</div>
              </div>
            ))}
        </div>
      </section>

      {/* The Registry & Developer JSON API */}
      <section className="space-y-4">
        <Eyebrow>The Registry</Eyebrow>
        <h2 className="font-display text-2xl font-semibold text-white">
          {allNetworks.length} networks, each asked on its own node.
        </h2>

        <div className="panel overflow-hidden">
          <div className="max-h-96 overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-[#0d0d10]">
                <tr className="border-b border-white/[0.08] text-[10px] uppercase tracking-wider text-white/40">
                  <th className="px-4 py-2.5 font-medium">Network</th>
                  <th className="px-4 py-2.5 font-medium">Family</th>
                  <th className="px-4 py-2.5 font-medium">Curve</th>
                  <th className="px-4 py-2.5 font-medium">Address Form</th>
                  <th className="px-4 py-2.5 font-medium">Host</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.04]">
                {allNetworks.map((net) => (
                  <tr key={net.id}>
                    <td className="px-4 py-2 text-white/85">{net.name}</td>
                    <td className="mono px-4 py-2 text-white/45">{net.family}</td>
                    <td className="mono px-4 py-2 text-white/45">{net.curve}</td>
                    <td className="px-4 py-2 text-white/55">{describeAddressForm(net)}</td>
                    <td className="mono px-4 py-2 text-white/35">
                      {net.endpoint ? net.endpoint.replace(/^https?:\/\//, '') : 'address only'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="panel p-5">
          <Eyebrow>For Developers</Eyebrow>
          <h3 className="mt-1 font-display text-lg font-semibold text-white">The same report as JSON</h3>
          <p className="mt-1 text-xs text-white/50">
            Every scan is also a plain GET request running the identical multi-network walk.
          </p>
          <pre className="mono mt-3 overflow-x-auto rounded-lg border border-white/[0.08] bg-black/50 p-3 text-xs text-[#53eabc]">
            GET /api/scan?address=GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN
          </pre>
        </div>
      </section>
    </div>
  );
}
