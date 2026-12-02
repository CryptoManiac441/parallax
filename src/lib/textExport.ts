import type { DerivedPathRow } from './crypto';

const RULE = '════════════════════════════════════════════════════════════════════════';

function line(label: string, value: unknown): string | null {
  if (value === null || value === undefined || value === '') return null;
  return `${label}: ${typeof value === 'object' ? JSON.stringify(value) : String(value)}`;
}

function compact(lines: (string | null | undefined)[]): string {
  return lines.filter((l): l is string => l !== null && l !== undefined).join('\n');
}

export function downloadTextFile(filename: string, content: string, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function formatDerivationExport(rows: DerivedPathRow[], includeSecrets = false): string {
  const header = [
    'PARALLAX — MULTI-CHAIN DERIVATION EXPORT',
    `Generated: ${new Date().toISOString()}`,
    `Entries: ${rows.length}`,
    includeSecrets ? 'WARNING: Includes private keys / WIF strings explicitly unlocked by operator.' : 'Public addresses & paths only (private keys redacted).',
    '',
  ];

  const body = rows.map((r, idx) =>
    compact([
      RULE,
      `#${idx + 1} · ${r.network} (${r.symbol}) · ${r.displayIndex}`,
      RULE,
      line('Path', r.path),
      line('Curve', r.curve),
      line('Public Address', r.address),
      line('Secondary Address', r.secondaryAddress),
      includeSecrets ? line('Secret Hex', r.secretHex) : null,
      includeSecrets ? line('Stellar Secret (S…)', r.stellarSecret) : null,
      includeSecrets ? line('WIF Private Key (Compressed) - Ready for Lobstr', r.wifCompressed) : null,
      '',
    ]),
  );

  return compact([...header, ...body, RULE, 'End of derivation export.', RULE]);
}

export interface ScanReportNetwork {
  id: string;
  name: string;
  symbol: string;
  curve: string;
  address: string | null;
  explorer: string | null;
  verdict: 'approved' | 'derived' | 'denied' | 'error';
  reason?: string;
  endpoint?: string | null;
  data?: {
    exists?: boolean;
    balances?: { asset: string; balance: string; issuer?: string; sellingLiabilities?: string; buyingLiabilities?: string }[];
    signers?: { key: string; weight: number; type: string }[];
    thresholds?: { master?: number; low?: number; medium?: number; high?: number };
    issuedAssets?: { code: string; holders: number }[];
    history?: { id: string; at?: string; type?: string; success?: boolean; amount?: string; asset?: string }[];
    evidence?: { url: string; status: number | string; at: string; label: string; error?: string }[];
  };
}

export interface ScanReport {
  input: {
    raw: string;
    kind: string;
    curve?: string;
  };
  scannedAt: string;
  summary: {
    approved: number;
    derived: number;
    denied: number;
    errors: number;
    withBalance: number;
  };
  networks: ScanReportNetwork[];
}

export function formatScanReportText(report: ScanReport): string {
  const s = report.summary;
  const header = [
    'PARALLAX — PUBLIC INFORMATION REPORT',
    `Scanned at: ${report.scannedAt}`,
    `Input kind: ${report.input.kind}${report.input.curve ? ` (${report.input.curve})` : ''}`,
    `Summary: ${report.networks.length} networks walked · accepted ${s.approved} · derived ${s.derived} · denied ${s.denied} · silent ${s.errors} · with balances ${s.withBalance}`,
    '',
  ];

  const blocks = report.networks.map((n) =>
    compact([
      RULE,
      `${n.name.toUpperCase()} (${n.symbol}) — ${n.verdict.toUpperCase()}`,
      RULE,
      line('Address', n.address),
      line('Curve', n.curve),
      line('Endpoint', n.endpoint),
      line('Explorer', n.explorer),
      line('Reason', n.reason),
      n.data?.balances?.length
        ? `\nBalances (${n.data.balances.length}):\n` +
          n.data.balances.map((b) => `  ${b.balance} ${b.asset}${b.issuer ? ` · issuer ${b.issuer}` : ''}`).join('\n')
        : null,
      n.data?.signers?.length
        ? `\nSigners (${n.data.signers.length}):\n` +
          n.data.signers.map((sg) => `  ${sg.key} · weight ${sg.weight} · ${sg.type}`).join('\n')
        : null,
      '',
    ]),
  );

  return compact([...header, ...blocks, RULE, 'End of report.', RULE]);
}

export interface TxRunRecord {
  id: string;
  label: string;
  kind: 'single' | 'batch';
  process: string;
  status: 'landed' | 'refused' | 'running' | 'simulated' | 'staged';
  network?: string;
  passphrase?: string;
  source?: string;
  signerAddress?: string;
  sequence?: string;
  fee?: number;
  opCount?: number;
  operations?: string[];
  hash?: string;
  explorer?: string;
  ledger?: number;
  asset?: string | null;
  destination?: string | null;
  amount?: string | null;
  error?: string | null;
  codes?: string | null;
  signedXdr?: string;
  preflight?: unknown;
  response?: unknown;
  tomlDocument?: string | null;
  details?: unknown;
  startedAt: string;
  endedAt?: string;
  steps?: { name: string; status: string; detail?: string; at?: string }[];
}

export function formatTxRunText(run: TxRunRecord, index = 1): string {
  return compact([
    RULE,
    `RUN ${index} — ${run.label}`,
    RULE,
    line('Status', run.status),
    line('Kind', run.kind),
    line('Process', run.process),
    line('Network', run.network),
    line('Started', run.startedAt),
    line('Ended', run.endedAt),
    line('Source account', run.source),
    line('Signing key', run.signerAddress),
    line('Sequence', run.sequence),
    line('Fee', run.fee !== undefined ? `${run.fee} stroops` : null),
    line('Transaction hash', run.hash),
    line('Ledger', run.ledger),
    line('Explorer', run.explorer),
    line('Refusal / Error', run.error),
    run.operations?.length ? `\nOperations:\n${run.operations.map((o, i) => `  ${i + 1}. ${o}`).join('\n')}` : null,
    run.steps?.length
      ? `\nSteps:\n${run.steps.map((st, i) => `  ${i + 1}. ${st.name} · ${st.status}${st.detail ? ` · ${st.detail}` : ''}`).join('\n')}`
      : null,
    run.signedXdr ? `\nSigned Envelope (Base64 XDR):\n  ${run.signedXdr}` : null,
    '',
  ]);
}

export function formatTxLogText(runs: TxRunRecord[]): string {
  return compact([
    'PARALLAX — RUN LOG',
    `Written: ${new Date().toISOString()}`,
    `Runs recorded: ${runs.length}`,
    '',
    ...runs.map((r, i) => formatTxRunText(r, i + 1)),
    RULE,
    'End of the log.',
    RULE,
  ]);
}
