import React, { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Download,
  FileText,
  FolderOpen,
  KeyRound,
  Loader2,
  Play,
  Plus,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import { Eyebrow, StatusTag } from '../components/Layout';
import type { RevealPayload } from '../components/RevealGateModal';
import {
  RFC_8032_VECTORS,
  bytesToHex,
  derivePublicKey,
  encodeStellarPublicKey,
  encodeStellarSecretSeed,
  extractMnemonicsFromText,
  hexToBytes,
  parseSecretsFromText,
  rawHexToCompressedWif,
  type ParsedSecretRecord,
} from '../lib/crypto';
import { downloadTextFile, formatScanReportText, type ScanReport } from '../lib/textExport';
import type { WalletFileRecord } from '../lib/atlasEngine';
import { LiveUploadReportPanel } from '../components/LiveUploadReportPanel';
import { dismissUploadReport, startLockedUpload, useUploadManager } from '../lib/uploadManager';

interface RfcVectorResult {
  name: string;
  seed: string;
  expectedPub: string;
  actualPub: string;
  stellarG: string;
  stellarS: string;
  match: boolean;
}

function runRfc8032SelfTest(): RfcVectorResult[] {
  return RFC_8032_VECTORS.map((vec) => {
    const seedBytes = hexToBytes(vec.seed);
    const pub = derivePublicKey(seedBytes, 'ed25519');
    const actualPub = bytesToHex(pub);
    return {
      name: vec.name,
      seed: vec.seed,
      expectedPub: vec.publicKey,
      actualPub,
      stellarG: encodeStellarPublicKey(pub),
      stellarS: encodeStellarSecretSeed(seedBytes),
      match: actualPub.toLowerCase() === vec.publicKey.toLowerCase(),
    };
  });
}

export function BatchPage({
  onReveal,
  onNavigate,
}: {
  onReveal: (payload: RevealPayload) => void;
  onNavigate: (path: string) => void;
}) {
  const [rawInput, setRawInput] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanResults, setScanResults] = useState<{ record: ParsedSecretRecord; report: ScanReport }[]>([]);
  const [scanProgress, setScanProgress] = useState<string | null>(null);
  const [savedIds, setSavedIds] = useState<Record<string, boolean>>({});
  const [bulkSaving, setBulkSaving] = useState(false);
  const [showRfcDetails, setShowRfcDetails] = useState(false);
  const [uploadedSecrets, setUploadedSecrets] = useState<ParsedSecretRecord[]>([]);
  const [recordFilter, setRecordFilter] = useState('');
  const [recordPage, setRecordPage] = useState(0);
  const uploadState = useUploadManager();
  const batchUploadResult = uploadState.resultsByTab.batch;

  const rfcResults = useMemo(() => runRfc8032SelfTest(), []);
  const rfcAllPass = rfcResults.every((r) => r.match);

  const textParsedRecords = useMemo(() => parseSecretsFromText(rawInput, 'batch workspace'), [rawInput]);
  const parsedRecords = useMemo(() => {
    const map = new Map<string, ParsedSecretRecord>();
    for (const r of textParsedRecords) map.set(`${r.curve}:${r.secret}`, r);
    for (const r of uploadedSecrets) map.set(`${r.curve}:${r.secret}`, r);
    return Array.from(map.values());
  }, [textParsedRecords, uploadedSecrets]);
  const extractedMnemonics = useMemo(() => extractMnemonicsFromText(rawInput), [rawInput]);

  const filteredRecords = useMemo(() => {
    const q = recordFilter.trim().toLowerCase();
    if (!q) return parsedRecords;
    return parsedRecords.filter(
      (r) =>
        r.curve.toLowerCase().includes(q) ||
        r.format.toLowerCase().includes(q) ||
        (r.source || '').toLowerCase().includes(q) ||
        Object.values(r.addresses).some((a) => a.toLowerCase().includes(q)),
    );
  }, [parsedRecords, recordFilter]);

  const RECORDS_PER_PAGE = 40;
  const totalRecordPages = Math.max(1, Math.ceil(filteredRecords.length / RECORDS_PER_PAGE));
  const safeRecordPage = Math.min(recordPage, totalRecordPages - 1);
  const visibleRecords = useMemo(
    () => filteredRecords.slice(safeRecordPage * RECORDS_PER_PAGE, (safeRecordPage + 1) * RECORDS_PER_PAGE),
    [filteredRecords, safeRecordPage],
  );

  useEffect(() => {
    setRecordPage(0);
  }, [recordFilter, parsedRecords.length]);

  useEffect(() => {
    setScanResults([]);
  }, [rawInput, uploadedSecrets]);

  useEffect(() => {
    if (!batchUploadResult) return;
    setUploadedSecrets(batchUploadResult.secrets);
    setScanProgress(
      `Scanned ${batchUploadResult.fileCount} file(s) (${(batchUploadResult.totalBytes / 1024).toFixed(1)} KB) · ${batchUploadResult.secrets.length} secret(s) & ${batchUploadResult.mnemonics.length} phrase(s) synced incrementally.`,
    );
  }, [batchUploadResult]);

  const handleFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    setScanProgress(`Locked in ${files.length} file(s) in background Web Worker (incrementally saving wallets)…`);
    const res = await startLockedUpload(files, 'batch');
    if (res) {
      setUploadedSecrets(res.secrets);
    }
  };

  const handleBatchScan = async () => {
    if (parsedRecords.length === 0) return;
    setScanning(true);
    setScanResults([]);
    const collected: { record: ParsedSecretRecord; report: ScanReport }[] = [];

    for (let i = 0; i < parsedRecords.length; i++) {
      const rec = parsedRecords[i];
      setScanProgress(`Walking networks for key ${i + 1} of ${parsedRecords.length} (${rec.curve})…`);
      try {
        const res = await fetch('/api/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            address: rec.addresses.stellar || rec.addresses.ethereum || '',
            addresses: rec.addresses,
          }),
        });
        const report = (await res.json()) as ScanReport;
        collected.push({ record: rec, report });
      } catch {
        // skip transient network error for individual item
      }
    }

    setScanResults(collected);
    setScanProgress(`Completed live scan across ${collected.length} derived key record(s).`);

    // Save ScanRun to persistent log
    const approvedTotal = collected.reduce((acc, c) => acc + c.report.summary.approved, 0);
    await fetch('/api/scan-runs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: `scan-${Date.now()}`,
        label: `Batch scan (${collected.length} derived keys)`,
        totalKeys: collected.length,
        fundedCount: approvedTotal,
        createdAt: new Date().toISOString(),
        summary: collected.map((c) => ({
          curve: c.record.curve,
          format: c.record.format,
          primaryAddress: c.record.addresses.stellar || c.record.addresses.ethereum,
          approved: c.report.summary.approved,
          withBalance: c.report.summary.withBalance,
        })),
      }),
    }).catch(() => {});

    setScanning(false);
  };

  const handleSaveWallet = async (rec: ParsedSecretRecord, idx: number) => {
    const primaryAddr = rec.addresses.stellar || rec.addresses.ethereum || '';
    const wallet: WalletFileRecord = {
      id: `batch-${rec.curve}-${rec.publicHex.slice(0, 10)}`,
      name: `Batch ${rec.curve.toUpperCase()} · ${primaryAddr.slice(0, 10)}…`,
      role: 'holder',
      curve: rec.curve,
      secret: rec.secret,
      publicKey: rec.publicHex,
      addresses: rec.addresses,
      verified: true,
      verification: `${rec.format} · verified in batch workspace`,
      funded: false,
      source: 'batch keys',
    };
    const res = await fetch('/api/wallets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(wallet),
    });
    if (res.ok) {
      setSavedIds((prev) => ({ ...prev, [`${rec.curve}-${idx}`]: true }));
    }
  };

  const handleSaveAllWallets = async () => {
    if (parsedRecords.length === 0) return;
    setBulkSaving(true);
    const seenKeys = new Set<string>();
    const payloadWallets: WalletFileRecord[] = [];
    const nextSaved: Record<string, boolean> = { ...savedIds };

    try {
      for (let idx = 0; idx < parsedRecords.length; idx++) {
        const rec = parsedRecords[idx];
        const primaryAddr = rec.addresses.stellar || rec.addresses.ethereum || '';
        const dedupKey = `${rec.curve}:${primaryAddr || rec.publicHex}`;
        const keyId = `${rec.curve}-${idx}`;
        if (seenKeys.has(dedupKey)) {
          nextSaved[keyId] = true;
          continue;
        }
        seenKeys.add(dedupKey);
        nextSaved[keyId] = true;
        payloadWallets.push({
          id: `batch-${rec.curve}-${rec.publicHex.slice(0, 10)}`,
          name: `Batch ${rec.curve.toUpperCase()} · ${primaryAddr.slice(0, 10)}…`,
          role: 'holder',
          curve: rec.curve,
          secret: rec.secret,
          publicKey: rec.publicHex,
          addresses: rec.addresses,
          verified: true,
          verification: `${rec.format} · verified in batch workspace`,
          funded: false,
          source: rec.source || 'batch keys',
        });
      }

      let savedTotal = 0;
      const SLICE = 80;
      for (let i = 0; i < payloadWallets.length; i += SLICE) {
        const slice = payloadWallets.slice(i, i + SLICE);
        const res = await fetch('/api/wallets/batch', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ wallets: slice }),
        });
        const json = await res.json();
        if (res.ok && json.ok) {
          savedTotal += Number(json.savedCount || slice.length);
          setScanProgress(`Saving to Wallet Folder (${Math.min(i + slice.length, payloadWallets.length)}/${payloadWallets.length})…`);
        } else {
          setScanProgress(json.error || 'Batch wallet upload failed.');
          return;
        }
      }
      setSavedIds(nextSaved);
      setScanProgress(`Uploaded ${savedTotal} derived wallet record(s) to Wallet Folder.`);
    } finally {
      setBulkSaving(false);
    }
  };

  const exportCombinedReport = () => {
    if (scanResults.length > 0) {
      const text = scanResults
        .map((c, idx) => `# KEY ${idx + 1} (${c.record.curve} · ${c.record.format})\n${formatScanReportText(c.report)}`)
        .join('\n\n');
      downloadTextFile(`parallax-batch-scan-${Date.now()}.txt`, text);
      return;
    }
    const text = [
      'PARALLAX — BATCH KEY DERIVATION SUMMARY (SECRETS REDACTED)',
      `Generated: ${new Date().toISOString()}`,
      `Parsed records: ${parsedRecords.length}`,
      '',
      ...parsedRecords.map((r, idx) =>
        [
          `#${idx + 1} · ${r.format} (${r.curve})`,
          ...Object.entries(r.addresses).map(([k, v]) => `  ${k}: ${v}`),
          '',
        ].join('\n'),
      ),
    ].join('\n');
    downloadTextFile(`parallax-batch-keys-${Date.now()}.txt`, text);
  };

  return (
    <div className="mx-auto max-w-6xl space-y-6 px-5 py-10 sm:px-8">
      <section className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <Eyebrow>Batch keys</Eyebrow>
          <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-white sm:text-4xl">
            Isolate keys, verify curves, sweep networks in bulk.
          </h1>
          <p className="mt-2 max-w-2xl text-sm leading-relaxed text-white/55">
            Drop multiple seed files, wallet folders, or mixed text exports. Secrets stay in tab memory behind the{' '}
            <span className="mono text-amber-300">REVEAL</span> gate while public addresses are scanned across every chain.
          </p>
        </div>

        <button
          type="button"
          onClick={() => onNavigate('/log')}
          className="rounded-lg border border-white/15 bg-white/[0.04] px-3.5 py-2 text-xs text-white/85 hover:bg-white/10 whitespace-nowrap"
        >
          View Scan History
        </button>
      </section>

      {/* RFC 8032 Verification Strip */}
      <section className="panel p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex size-9 items-center justify-center rounded-lg border border-emerald-400/25 bg-emerald-400/10 text-emerald-300">
              <ShieldCheck className="size-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="font-display text-sm font-semibold text-white">RFC 8032 Ed25519 Test Vectors</span>
                <StatusTag tone={rfcAllPass ? 'good' : 'bad'}>
                  {rfcResults.filter((r) => r.match).length}/{rfcResults.length} match
                </StatusTag>
              </div>
              <p className="text-xs text-white/50">
                Deterministically verified in this browser tab against @noble/curves Ed25519 &amp; Stellar StrKey CRC16-XModem.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setShowRfcDetails((v) => !v)}
            className="rounded-lg border border-white/12 bg-white/[0.04] px-3 py-1.5 text-xs text-white/80 hover:bg-white/10"
          >
            {showRfcDetails ? 'Hide Vectors' : 'Inspect Vectors'}
          </button>
        </div>

        {showRfcDetails ? (
          <div className="mt-4 grid gap-3 md:grid-cols-3">
            {rfcResults.map((v) => (
              <div key={v.name} className="panel-tight p-3 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-white">{v.name}</span>
                  {v.match ? (
                    <CheckCircle2 className="size-3.5 text-emerald-300" />
                  ) : (
                    <XCircle className="size-3.5 text-rose-300" />
                  )}
                </div>
                <div className="text-[10px] uppercase tracking-wider text-white/35">Public Hex</div>
                <div className="mono break-all text-[10px] text-white/75">{v.actualPub}</div>
                <div className="text-[10px] uppercase tracking-wider text-white/35">Stellar G…</div>
                <div className="mono break-all text-[10px] text-[#53eabc]">{v.stellarG}</div>
              </div>
            ))}
          </div>
        ) : null}
      </section>

      {/* Bulk Paste & File Ingestion */}
      <section className="panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <Eyebrow>Bulk Input Material</Eyebrow>
            <p className="mt-0.5 text-xs text-white/50">
              Automatically isolates Stellar <span className="mono">S…</span> seeds, Bitcoin WIFs, 64-hex raw secrets, and BIP-39 phrases.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-3 text-xs text-white/85 hover:bg-white/10">
              <FileText className="size-3.5" />
              Read files
              <input
                type="file"
                multiple
                className="hidden"
                onChange={(e) => {
                  void handleFiles(e.target.files);
                  e.currentTarget.value = '';
                }}
              />
            </label>
            <label className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-3 text-xs text-white/85 hover:bg-white/10">
              <FolderOpen className="size-3.5" />
              Read folder
              <input
                type="file"
                multiple
                webkitdirectory=""
                className="hidden"
                onChange={(e) => {
                  void handleFiles(e.target.files);
                  e.currentTarget.value = '';
                }}
              />
            </label>
            <button
              type="button"
              onClick={() =>
                setRawInput(
                  RFC_8032_VECTORS.slice(0, 2)
                    .map((v) => v.seed)
                    .join('\n'),
                )
              }
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-3 text-xs text-white/85 hover:bg-white/10"
            >
              Load RFC Vectors
            </button>
            <button
              type="button"
              onClick={exportCombinedReport}
              disabled={parsedRecords.length === 0}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-3 text-xs text-white/85 hover:bg-white/10 disabled:opacity-40"
            >
              <Download className="size-3.5" />
              Export TXT
            </button>
            <button
              type="button"
              onClick={handleSaveAllWallets}
              disabled={bulkSaving || parsedRecords.length === 0}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[#53eabc]/35 bg-[#53eabc]/10 px-3 text-xs font-medium text-[#53eabc] hover:bg-[#53eabc]/20 disabled:opacity-40"
            >
              {bulkSaving ? <Loader2 className="size-3.5 animate-spin" /> : <Plus className="size-3.5" />}
              Save All to Wallet Folder
            </button>
            <button
              type="button"
              onClick={handleBatchScan}
              disabled={scanning || parsedRecords.length === 0}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-[#53eabc] px-3.5 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-40"
            >
              {scanning ? <Loader2 className="size-3.5 animate-spin" /> : <Play className="size-3.5" />}
              Scan {parsedRecords.length} Key(s) Across Networks
            </button>
          </div>
        </div>

        <textarea
          rows={6}
          value={rawInput}
          onChange={(e) => setRawInput(e.target.value)}
          spellCheck={false}
          placeholder="Paste mixed seeds, WIFs, 64-hex keys, JSON dumps, or BIP-39 lines…"
          className="mono w-full rounded-xl border border-white/12 bg-black/50 p-3.5 text-xs leading-relaxed text-white placeholder:text-white/25 focus:border-[#53eabc]/50 focus:outline-none"
        />

        {extractedMnemonics.length > 0 ? (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-white/10 bg-black/35 px-3.5 py-2 text-xs">
            <span className="text-white/75">
              Detected <span className="font-semibold text-[#53eabc]">{extractedMnemonics.length}</span> BIP-39 recovery phrase(s):
            </span>
            <div className="flex flex-wrap gap-1.5">
              {extractedMnemonics.map((item, idx) => (
                <StatusTag key={`${item.label || 'phrase'}-${idx}`} tone="info">
                  {item.label || `Phrase ${idx + 1}`} ({item.mnemonic.split(/\s+/).length}w)
                </StatusTag>
              ))}
            </div>
          </div>
        ) : null}

        <LiveUploadReportPanel
          report={uploadState.report}
          onDismiss={dismissUploadReport}
          onInspectClaimables={() => onNavigate('/workflow?tab=claimables')}
        />

        {scanProgress ? (
          <div className="rounded-lg border border-[#53eabc]/25 bg-[#53eabc]/[0.06] px-3.5 py-2 text-xs text-[#53eabc]">
            {scanProgress}
          </div>
        ) : null}
      </section>

      {/* Isolated Keys Table */}
      <section className="panel overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.07] px-5 py-3.5">
          <div className="flex items-center gap-3">
            <Eyebrow>Isolated Key Records ({filteredRecords.length}{filteredRecords.length !== parsedRecords.length ? ` of ${parsedRecords.length}` : ''})</Eyebrow>
            <span className="text-[11px] text-white/45">Private keys locked behind REVEAL gate</span>
          </div>
          {parsedRecords.length > 0 ? (
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={recordFilter}
                onChange={(e) => setRecordFilter(e.target.value)}
                placeholder="Filter curve, address, source…"
                className="h-7 w-48 rounded-lg border border-white/15 bg-black/50 px-2.5 text-[11px] text-white placeholder:text-white/30 focus:border-[#53eabc] focus:outline-none"
              />
              {totalRecordPages > 1 ? (
                <div className="flex items-center gap-1 text-[11px] text-white/70">
                  <button
                    type="button"
                    disabled={safeRecordPage === 0}
                    onClick={() => setRecordPage((p) => Math.max(0, p - 1))}
                    className="rounded border border-white/15 bg-white/[0.04] px-2 py-0.5 hover:bg-white/10 disabled:opacity-40"
                  >
                    Prev
                  </button>
                  <span className="mono px-1">
                    {safeRecordPage + 1}/{totalRecordPages}
                  </span>
                  <button
                    type="button"
                    disabled={safeRecordPage >= totalRecordPages - 1}
                    onClick={() => setRecordPage((p) => Math.min(totalRecordPages - 1, p + 1))}
                    className="rounded border border-white/15 bg-white/[0.04] px-2 py-0.5 hover:bg-white/10 disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              ) : null}
            </div>
          ) : null}
        </div>

        <div className="divide-y divide-white/[0.06]">
          {filteredRecords.length === 0 ? (
            <div className="px-5 py-10 text-center text-xs text-white/45">
              No cryptographic secrets recognized in input yet. Paste an S… seed, 64-hex secret, WIF, or 12/24-word mnemonic.
            </div>
          ) : (
            visibleRecords.map((rec, localIdx) => {
              const idx = safeRecordPage * RECORDS_PER_PAGE + localIdx;
              const keyId = `${rec.curve}-${idx}`;
              const scanMatch = scanResults.find(
                (s) => s.record.publicHex === rec.publicHex && s.record.curve === rec.curve,
              );
              const wifInfo =
                rec.curve === 'secp256k1' ? rawHexToCompressedWif(rec.secret) : null;

              return (
                <div key={keyId} className="p-4 sm:px-5 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusTag tone="info">{rec.curve}</StatusTag>
                      <span className="text-xs font-medium text-white">{rec.format}</span>
                      {scanMatch ? (
                        <StatusTag tone={scanMatch.report.summary.approved > 0 ? 'good' : 'neutral'}>
                          {scanMatch.report.summary.approved} active · {scanMatch.report.summary.withBalance} funded
                        </StatusTag>
                      ) : null}
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => handleSaveWallet(rec, idx)}
                        disabled={savedIds[keyId]}
                        className="inline-flex items-center gap-1 rounded-lg border border-white/15 bg-white/[0.04] px-2.5 py-1 text-[11px] text-white/85 hover:bg-white/10 disabled:opacity-50"
                      >
                        <Plus className="size-3" />
                        {savedIds[keyId] ? 'Saved to Folder' : 'Save to Folder'}
                      </button>

                      <button
                        type="button"
                        onClick={() =>
                          onReveal({
                            title: `Reveal ${rec.curve.toUpperCase()} Key`,
                            label: wifInfo
                              ? wifInfo.label
                              : rec.curve === 'ed25519'
                                ? 'Stellar Secret Seed (S…)'
                                : 'Raw 256-bit Secret Key (Hex)',
                            value: wifInfo
                              ? wifInfo.wif
                              : rec.curve === 'ed25519'
                                ? encodeStellarSecretSeed(rec.key)
                                : rec.secret,
                            secondaryLabel: 'Raw 32-Byte Secret Hex',
                            secondaryValue: rec.secret,
                            address: rec.addresses.stellar || rec.addresses.ethereum,
                          })
                        }
                        className="inline-flex items-center gap-1 rounded-lg border border-amber-400/25 bg-amber-400/10 px-2.5 py-1 text-[11px] text-amber-200 hover:bg-amber-400/20"
                      >
                        <KeyRound className="size-3" />
                        {wifInfo ? 'Export WIF' : 'View Private Key'}
                      </button>
                    </div>
                  </div>

                  <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                    {(rec.curve === 'ed25519'
                      ? [
                          ['Stellar', rec.addresses.stellar],
                          ['Solana', rec.addresses.solana],
                          ['NEAR', rec.addresses.near],
                          ['Algorand', rec.addresses.algorand],
                        ]
                      : [
                          ['Ethereum / EVM', rec.addresses.ethereum],
                          ['Bitcoin (bc1)', rec.addresses.bitcoin],
                          ['XRPL', rec.addresses.xrpl],
                          ['Tron', rec.addresses.tron],
                        ]
                    ).map(([label, addr]) => (
                      <div key={label} className="rounded-lg border border-white/[0.06] bg-black/35 px-2.5 py-2">
                        <div className="text-[10px] uppercase tracking-wider text-white/40">{label}</div>
                        <div className="mono mt-0.5 truncate text-[11px] text-[#53eabc]" title={addr}>
                          {addr}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </section>
    </div>
  );
}
