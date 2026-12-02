import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  CheckCircle2,
  Coins,
  KeyRound,
  Layers,
  Loader2,
  RefreshCw,
  Search,
  Send,
  ShieldCheck,
  Sparkles,
  Users,
} from 'lucide-react';
import { Eyebrow } from '../components/Layout';
import type { StagedConfirmation } from '../components/ApproveTxModal';
import { MultiChainTxStaging, type ChainModelType } from '../components/MultiChainTxStaging';
import { derivePublicKey, hexToBytes } from '../lib/crypto';
import { buildTransaction, signTransactionMulti, type StellarOperationInput } from '../lib/xdr';
import { formatOperationSummary } from '../lib/workflowEngine';
import { formatUsdValue } from '../lib/masterTable';
import type {
  MatrixSubcategory,
  PreArrangedTransactionOption,
  TransactionMatrixSnapshot,
} from '../lib/txMatrixEngine';
import type {
  AddressDetectionResult,
  LiveAccountDiagnostic,
  ParsedTransferIntent,
  TransferWizardEvaluation,
} from '../lib/transferWizard';
import type { TxRunRecord } from '../lib/textExport';

type SubcategoryTab = 'all' | MatrixSubcategory;

interface AiAnnotation {
  optionId: string;
  rationale: string;
  recommendedAmount?: string;
  recommendedDestination?: string;
}

interface AiMatrixAnalysis {
  ok: boolean;
  model?: string;
  executiveSummary?: string;
  recommendedOptionIds?: string[];
  playAnnotations?: AiAnnotation[];
  error?: string;
  code?: string;
}

interface AutopilotResponse {
  ok: boolean;
  priceSource?: string;
  prices?: Record<string, number>;
  matrix: TransactionMatrixSnapshot;
  aiAnalysis?: AiMatrixAnalysis;
  error?: string;
}

interface DiagnoseResponse {
  ok: boolean;
  parsedIntent: ParsedTransferIntent;
  detected: AddressDetectionResult;
  liveAccount: LiveAccountDiagnostic | null;
  plan: TransferWizardEvaluation;
  error?: string;
}

interface AiChatMessage {
  id: string;
  role: 'user' | 'model';
  text: string;
  at: string;
  model?: string;
}

interface InlineEditDraft {
  amount?: string;
  destination?: string;
  customDestination?: string;
  predicateMode?: 'unconditional' | 'locked1h';
}

const SUBCATEGORY_LABELS: { id: SubcategoryTab; label: string }[] = [
  { id: 'all', label: 'All Ready Moves' },
  { id: 'asset-issuer', label: 'Asset Issuers' },
  { id: 'signer-ally', label: 'Signers & Allies' },
  { id: 'claim-claimable', label: 'Claim Claimables' },
  { id: 'create-claimable', label: 'Create Claimables' },
  { id: 'swap-transfer', label: 'Swaps & Transfers' },
];

export function WizardPage({
  onStageTx,
  onNavigate,
}: {
  onStageTx: (staged: StagedConfirmation, onExecute: (simulateOnly: boolean) => Promise<{ ok: boolean; error?: string }>) => void;
  onNavigate: (path: string) => void;
}) {
  const [loadingMatrix, setLoadingMatrix] = useState(true);
  const [matrixError, setMatrixError] = useState<string | null>(null);
  const [autopilotData, setAutopilotData] = useState<AutopilotResponse | null>(null);
  const [goalInput, setGoalInput] = useState('');
  const [activeTab, setActiveTab] = useState<SubcategoryTab>('all');
  const [walletFilter, setWalletFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [executableOnly, setExecutableOnly] = useState(false);

  // Per-option editable overrides (amount, ally destination, predicate)
  const [draftsByOptionId, setDraftsByOptionId] = useState<Record<string, InlineEditDraft>>({});
  const [stagingOptionId, setStagingOptionId] = useState<string | null>(null);
  const [unlockedSecretsById, setUnlockedSecretsById] = useState<Record<string, string>>({});

  // Integrated Gemini AI Copilot state
  const [chatInput, setChatInput] = useState('');
  const [chatMessages, setChatMessages] = useState<AiChatMessage[]>([]);
  const [chatBusy, setChatBusy] = useState(false);
  const [chatError, setChatError] = useState<{ code?: string; message: string } | null>(null);
  const [geminiConfigured, setGeminiConfigured] = useState<boolean | null>(null);

  // Optional external address cross-chain checker (collapsed by default)
  const [showExternalCheck, setShowExternalCheck] = useState(false);
  const [extAsset, setExtAsset] = useState('XLM');
  const [extAmount, setExtAmount] = useState('1');
  const [extDestination, setExtDestination] = useState('');
  const [extBusy, setExtBusy] = useState(false);
  const [extDiagnosis, setExtDiagnosis] = useState<DiagnoseResponse | null>(null);
  const [extStagingModel, setExtStagingModel] = useState<{ model: ChainModelType; address: string } | null>(null);

  const loadAutopilotMatrix = async (goal?: string, runAi = true) => {
    setLoadingMatrix(true);
    setMatrixError(null);
    try {
      const res = await fetch('/api/wizard/autopilot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ goal: goal ?? goalInput, runAi }),
      });
      const rawText = await res.text();
      let json: AutopilotResponse | null = null;
      try {
        json = JSON.parse(rawText) as AutopilotResponse;
      } catch {
        json = null;
      }
      if (!json || !res.ok || !json.ok) {
        setMatrixError(json?.error || `Failed to load transaction matrix (HTTP ${res.status})`);
        return;
      }
      setAutopilotData(json);

      // Apply AI-recommended amounts or destinations cleanly when present
      if (json.aiAnalysis?.playAnnotations?.length) {
        setDraftsByOptionId((prev) => {
          const next = { ...prev };
          for (const ann of json.aiAnalysis!.playAnnotations!) {
            const cur = next[ann.optionId] || {};
            next[ann.optionId] = {
              ...cur,
              amount: cur.amount ?? ann.recommendedAmount,
              destination: cur.destination ?? ann.recommendedDestination,
            };
          }
          return next;
        });
      }
    } catch (err) {
      setMatrixError(err instanceof Error ? err.message : 'Unable to reach /api/wizard/autopilot');
    } finally {
      setLoadingMatrix(false);
    }
  };

  useEffect(() => {
    fetch('/api/config/status')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d) setGeminiConfigured(Boolean(d.geminiConfigured));
      })
      .catch(() => {});

    void loadAutopilotMatrix('', true);
  }, []);

  const matrix = autopilotData?.matrix || null;
  const aiAnalysis = autopilotData?.aiAnalysis || null;

  const annotationMap = useMemo(() => {
    const m = new Map<string, AiAnnotation>();
    for (const ann of aiAnalysis?.playAnnotations || []) {
      m.set(ann.optionId, ann);
    }
    return m;
  }, [aiAnalysis]);

  const recommendedIdSet = useMemo(
    () => new Set(aiAnalysis?.recommendedOptionIds || []),
    [aiAnalysis],
  );

  // Unique source/signer filter choices derived straight from live matrix
  const walletFilterOptions = useMemo(() => {
    if (!matrix) return [];
    const seen = new Map<string, string>();
    for (const a of matrix.allyAccounts) {
      if (a.exists) {
        seen.set(a.address, `${a.walletNames[0]} (${a.subcategory === 'asset-issuer' ? 'Issuer' : 'Account'})`);
      }
    }
    for (const s of matrix.signerAuthorities) {
      if (!seen.has(s.signerAddress)) {
        seen.set(s.signerAddress, `${s.signerWalletName} (Signer Key)`);
      }
    }
    return Array.from(seen.entries()).map(([address, label]) => ({ address, label }));
  }, [matrix]);

  const filteredOptions = useMemo(() => {
    if (!matrix) return [];
    const q = searchQuery.trim().toLowerCase();
    const list = matrix.options.filter((opt) => {
      if (activeTab !== 'all' && opt.subcategory !== activeTab) return false;
      if (executableOnly && !opt.executableNow) return false;
      if (walletFilter !== 'all') {
        const matchesSource = opt.sourceAddress === walletFilter;
        const matchesSigner = opt.signers.some((s) => s.address === walletFilter);
        if (!matchesSource && !matchesSigner) return false;
      }
      if (q) {
        const haystack = [
          opt.title,
          opt.subtitle,
          opt.sourceName,
          opt.sourceAddress,
          opt.assetCode,
          opt.assetIssuer || '',
          ...opt.signers.map((s) => `${s.walletName} ${s.address}`),
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });

    return [...list].sort((a, b) => {
      const aRec = recommendedIdSet.has(a.id) ? 1 : 0;
      const bRec = recommendedIdSet.has(b.id) ? 1 : 0;
      if (aRec !== bRec) return bRec - aRec;
      if (a.executableNow !== b.executableNow) return a.executableNow ? -1 : 1;
      return b.priorityScore - a.priorityScore;
    });
  }, [matrix, activeTab, executableOnly, walletFilter, searchQuery, recommendedIdSet]);

  const filteredIssuers = useMemo(() => {
    if (!matrix) return [];
    const q = searchQuery.trim().toLowerCase();
    return matrix.issuerAccounts.filter((a) => {
      if (walletFilter !== 'all') {
        const match = a.address === walletFilter || a.authorizedLoadedSigners.some((s) => s.address === walletFilter);
        if (!match) return false;
      }
      if (q) {
        const text = `${a.walletNames.join(' ')} ${a.address} ${a.homeDomain || ''} ${a.issuedAssets.map((i) => i.code).join(' ')}`.toLowerCase();
        if (!text.includes(q)) return false;
      }
      return true;
    });
  }, [matrix, walletFilter, searchQuery]);

  const filteredSignerAuthorities = useMemo(() => {
    if (!matrix) return [];
    const q = searchQuery.trim().toLowerCase();
    return matrix.signerAuthorities.filter((s) => {
      if (walletFilter !== 'all') {
        if (s.signerAddress !== walletFilter && s.targetAddress !== walletFilter) return false;
      }
      if (q) {
        const text = `${s.signerWalletName} ${s.signerAddress} ${s.targetName} ${s.targetAddress} ${s.movableAssets.map((m) => m.code).join(' ')}`.toLowerCase();
        if (!text.includes(q)) return false;
      }
      return true;
    });
  }, [matrix, walletFilter, searchQuery]);

  const unlockWalletSecretHex = async (walletId: string): Promise<string | null> => {
    if (unlockedSecretsById[walletId]) return unlockedSecretsById[walletId];
    try {
      const res = await fetch(`/api/wallets/${encodeURIComponent(walletId)}/secret`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Parallax-Confirm': 'reveal-secret',
        },
        body: JSON.stringify({ confirm: 'REVEAL' }),
      });
      if (!res.ok) return null;
      const json = await res.json();
      if (json.ok && json.secret) {
        setUnlockedSecretsById((prev) => ({ ...prev, [walletId]: json.secret }));
        return String(json.secret);
      }
      return null;
    } catch {
      return null;
    }
  };

  const buildOpsForOption = (opt: PreArrangedTransactionOption, draft: InlineEditDraft): StellarOperationInput[] => {
    const amount = (draft.amount ?? opt.defaultAmount ?? '1').trim();
    const rawDest =
      draft.destination === '__custom__'
        ? (draft.customDestination || '').trim()
        : (draft.destination ?? opt.defaultDestination ?? opt.sourceAddress).trim();
    const destination = rawDest || opt.sourceAddress;
    const asset =
      opt.assetCode === 'XLM' || !opt.assetIssuer
        ? ({ type: 'native' } as const)
        : ({ type: 'credit', code: opt.assetCode, issuer: opt.assetIssuer } as const);

    switch (opt.opKind) {
      case 'claimClaimableBalance':
        return [{ type: 'claimClaimableBalance', balanceId: opt.claimableId || '' }];
      case 'createClaimableBalance': {
        const predicate =
          draft.predicateMode === 'locked1h'
            ? ({
                type: 'not',
                predicate: { type: 'beforeAbsoluteTime', epoch: Math.floor(Date.now() / 1000) + 3600 },
              } as const)
            : ({ type: 'unconditional' } as const);
        return [
          {
            type: 'createClaimableBalance',
            asset,
            amount,
            claimants: [{ destination, predicate }],
          },
        ];
      }
      case 'pathPaymentStrictSend':
        return [
          {
            type: 'pathPaymentStrictSend',
            sendAsset: asset,
            sendMax: amount,
            destination: opt.sourceAddress,
            destAsset: { type: 'native' },
            destAmount: '0.01',
            path: [],
          },
        ];
      case 'accountMerge':
        return [{ type: 'accountMerge', destination }];
      case 'payment':
      default:
        return [
          {
            type: 'payment',
            destination,
            asset,
            amount,
          },
        ];
    }
  };

  const handleStageOption = async (opt: PreArrangedTransactionOption) => {
    setStagingOptionId(opt.id);
    try {
      const draft = draftsByOptionId[opt.id] || {};
      const ops = buildOpsForOption(opt, draft);

      // 1. Unlock all required loaded signer secrets
      const unlockedHexes: string[] = [];
      for (const s of opt.signers) {
        if (!s.hasSecret) continue;
        const hex = await unlockWalletSecretHex(s.walletId);
        if (hex) unlockedHexes.push(hex);
      }

      // 2. Fetch live Horizon sequence & fee preflight for opt.sourceAddress
      const pfRes = await fetch('/api/stellar/preflight', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          source: opt.sourceAddress,
          destination:
            opt.opKind === 'payment' || opt.opKind === 'accountMerge'
              ? draft.destination === '__custom__'
                ? draft.customDestination
                : draft.destination || opt.defaultDestination
              : undefined,
          operation: opt.opKind,
        }),
      });
      const pf = pfRes.ok ? await pfRes.json() : { ok: false, errors: ['Preflight unreachable'] };
      const seq = String(pf.source?.sequence || '0');
      const baseFee = Number(pf.network?.baseFee || 100);
      const fee = baseFee * Math.max(ops.length, 1);
      const passphrase = String(pf.network?.passphrase || 'Public Global Stellar Network ; September 2015');

      let xdrPreview = '';
      let txHash = '';
      if (unlockedHexes.length > 0) {
        const built = buildTransaction({
          source: opt.sourceAddress,
          sequence: seq,
          fee,
          passphrase,
          operations: ops,
        });
        const signed = signTransactionMulti(built, unlockedHexes, (s) => derivePublicKey(s, 'ed25519'));
        xdrPreview = signed.xdr;
        txHash = signed.hash;
      }

      const preflightErrors = Array.isArray(pf.errors) ? (pf.errors as string[]) : [];
      const signerNames = opt.signers.map((s) => `${s.walletName} (w:${s.weight})`).join(' + ');
      const errMsg =
        unlockedHexes.length === 0
          ? 'No authorized loaded signer secret could be unlocked for this source account.'
          : !opt.executableNow && opt.blockerReason
            ? opt.blockerReason
            : preflightErrors.length > 0
              ? preflightErrors.join(' · ')
              : null;

      onStageTx(
        {
          title: opt.title,
          chain: 'Stellar Public Network',
          signer: `${opt.sourceAddress} (signed by ${signerNames || 'unlocked signer'})`,
          humanSummary: `${opt.sourceName}: ${ops.map(formatOperationSummary).join(' + ')} · Signed by ${signerNames}`,
          details: [
            { label: 'Source Account', value: `${opt.sourceName} (${opt.sourceAddress})` },
            { label: 'Authorized Signer(s)', value: signerNames || 'None' },
            { label: 'Weight / Threshold', value: `${opt.weightCovered} / ${opt.thresholdRequired} (${opt.thresholdTier})` },
            { label: 'Operations', value: ops.map(formatOperationSummary).join(' + ') },
            { label: 'Sequence', value: seq },
            { label: 'Fee', value: `${fee} stroops` },
            { label: 'Transaction Hash', value: txHash || 'Requires unlocked signer key' },
          ],
          payloadPreview: xdrPreview || 'No unlocked signing seed available',
          error: errMsg,
          fields: { sequence: Number(seq), fee },
          canBroadcast: unlockedHexes.length > 0 && opt.weightCovered >= opt.thresholdRequired,
        },
        async (simulateOnly) => {
          const startedAt = new Date().toISOString();
          const submitRes = await fetch('/api/stellar/submit', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ envelopeXdr: xdrPreview, simulateOnly }),
          });
          const data = await submitRes.json();
          const runRecord: TxRunRecord = {
            id: `run-${Date.now()}`,
            label: opt.title,
            kind: ops.length > 1 ? 'batch' : 'single',
            process: 'autonomous-matrix',
            status: data.ok ? (simulateOnly ? 'simulated' : 'landed') : 'refused',
            network: 'Stellar Public Network',
            passphrase,
            source: opt.sourceAddress,
            signerAddress: opt.signers.map((s) => s.address).join(', ') || opt.sourceAddress,
            sequence: seq,
            fee,
            opCount: ops.length,
            operations: ops.map(formatOperationSummary),
            hash: data.hash || txHash,
            explorer: data.explorer,
            ledger: data.ledger,
            error: data.ok ? null : `${data.error || 'Refused'}${data.codes ? ` · ${data.codes}` : ''}`,
            codes: data.codes,
            signedXdr: xdrPreview,
            startedAt,
            endedAt: new Date().toISOString(),
          };
          await fetch('/api/tx-runs', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(runRecord),
          });
          if (data.ok && !simulateOnly) {
            void loadAutopilotMatrix(goalInput, false);
          }
          return { ok: Boolean(data.ok), error: runRecord.error || undefined };
        },
      );
    } finally {
      setStagingOptionId(null);
    }
  };

  const handleSendAiMessage = async (textOverride?: string) => {
    const text = (textOverride ?? chatInput).trim();
    if (!text || chatBusy) return;
    if (!textOverride) setChatInput('');

    const userMsg: AiChatMessage = {
      id: `msg-${Date.now()}-u`,
      role: 'user',
      text,
      at: new Date().toISOString(),
    };
    setChatMessages((prev) => [...prev, userMsg]);
    setChatBusy(true);
    setChatError(null);

    try {
      const compactContext = matrix
        ? {
            counts: matrix.counts,
            issuers: matrix.issuerAccounts.slice(0, 8).map((a) => ({
              name: a.walletNames[0],
              address: a.address,
              issuedAssets: a.issuedAssets,
              signers: a.authorizedLoadedSigners.map((s) => ({ name: s.walletName, weight: s.weight })),
            })),
            signerAuthorities: matrix.signerAuthorities.slice(0, 15).map((s) => ({
              signer: s.signerWalletName,
              target: s.targetName,
              weight: s.weightOnTarget,
              thresholds: { low: s.lowThreshold, med: s.medThreshold, high: s.highThreshold },
              assets: s.movableAssets.map((m) => `${m.balance} ${m.code}`),
              claimables: s.claimablesControllable,
            })),
            topOptions: matrix.options.slice(0, 15).map((o) => ({
              title: o.title,
              subcategory: o.subcategory,
              executableNow: o.executableNow,
              estimatedUsd: o.estimatedUsd,
              signers: o.signers.map((s) => s.walletName),
            })),
          }
        : null;

      const res = await fetch('/api/ai/assist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: text,
          history: chatMessages.map((m) => ({ role: m.role, text: m.text })),
          wizardContext: compactContext,
          hasFundedSigner: Boolean(matrix && matrix.counts.executableNow > 0),
        }),
      });
      const rawText = await res.text();
      let data: { ok?: boolean; code?: string; error?: string; reply?: string; model?: string } | null = null;
      try {
        data = JSON.parse(rawText);
      } catch {
        data = null;
      }
      if (!data || !res.ok || !data.ok) {
        setChatError({
          code: data?.code,
          message: data?.error || `AI Copilot returned HTTP ${res.status}: ${rawText.slice(0, 140)}`,
        });
        return;
      }
      setChatMessages((prev) => [
        ...prev,
        {
          id: `msg-${Date.now()}-m`,
          role: 'model',
          text: String(data.reply || ''),
          at: new Date().toISOString(),
          model: data.model,
        },
      ]);
    } catch (err) {
      setChatError({
        message: err instanceof Error ? err.message : 'Unable to reach /api/ai/assist.',
      });
    } finally {
      setChatBusy(false);
    }
  };

  const runExternalAddressCheck = async () => {
    const dest = extDestination.trim();
    if (!dest) return;
    setExtBusy(true);
    try {
      const res = await fetch('/api/wizard/diagnose', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          asset: extAsset,
          amount: extAmount,
          destination: dest,
          hasFundedSigner: Boolean(matrix && matrix.counts.executableNow > 0),
        }),
      });
      const json = (await res.json()) as DiagnoseResponse;
      setExtDiagnosis(json);
    } finally {
      setExtBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-6 px-5 py-10 sm:px-8">
      {/* Header */}
      <section className="flex flex-wrap items-end justify-between gap-4">
        <div className="max-w-3xl">
          <Eyebrow className="text-[#53eabc]">AI Transaction Autopilot</Eyebrow>
          <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-white sm:text-4xl">
            Preloaded issuers, signers, allies &amp; ready transactions.
          </h1>
          <p className="mt-2 text-sm leading-relaxed text-white/55">
            Automatically maps every loaded wallet and on-chain signer target across Stellar Horizon — showing which
            signers control which asset issuers, what assets each signer can move, pending claimable claims, and
            claimable creation authority without manual lookups.
          </p>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => void loadAutopilotMatrix(goalInput, true)}
            disabled={loadingMatrix}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-3.5 text-xs font-medium text-white/85 hover:bg-white/10 disabled:opacity-40 whitespace-nowrap"
          >
            {loadingMatrix ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
            Sync Live Matrix
          </button>
          <button
            type="button"
            onClick={() => onNavigate('/workflow?tab=claimables')}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-[#53eabc] px-3.5 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] whitespace-nowrap"
          >
            Open Workflow
            <ArrowRight className="size-3.5" />
          </button>
        </div>
      </section>

      {/* AI Goal Command & Executive Strategy Strip */}
      <section className="panel p-5 space-y-4">
        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="flex items-center gap-2.5">
            <Sparkles className="size-4 text-[#53eabc] shrink-0" aria-hidden="true" />
            <div>
              <h2 className="font-display text-base font-semibold text-white">
                AI Strategy &amp; Pre-Arranged Playbook
              </h2>
              <div className="text-xs text-white/45 tabular-nums">
                {matrix
                  ? `${matrix.loadedWalletCount} loaded wallet(s) · ${matrix.allyAccounts.length} active/ally account(s) · ${matrix.issuerAccounts.length} asset issuer(s) · ${matrix.counts.executableNow} executable now`
                  : 'Scanning loaded wallets, Horizon signers, issuers, and claimables…'}
              </div>
            </div>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void loadAutopilotMatrix(goalInput, true);
            }}
            className="flex flex-1 max-w-xl gap-2"
          >
            <input
              type="text"
              value={goalInput}
              onChange={(e) => setGoalInput(e.target.value)}
              placeholder="Ask AI to prioritize a goal (e.g. claim all unlocked assets, distribute from issuer)…"
              className="h-9 flex-1 rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white placeholder:text-white/30 focus:border-[#53eabc]/50 focus:outline-none"
            />
            <button
              type="submit"
              disabled={loadingMatrix}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-[#53eabc] px-4 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-40 whitespace-nowrap shrink-0"
            >
              {loadingMatrix ? <Loader2 className="size-3.5 animate-spin" /> : null}
              Prioritize Moves
            </button>
          </form>
        </div>

        {matrixError ? (
          <div className="rounded-xl border border-rose-400/25 bg-rose-400/10 p-3 text-xs text-rose-200">
            {matrixError}
          </div>
        ) : null}

        {aiAnalysis?.ok && aiAnalysis.executiveSummary ? (
          <div className="rounded-xl border border-[#53eabc]/25 bg-[#53eabc]/[0.05] p-3.5 text-xs leading-relaxed text-white/85">
            <div className="mb-1 flex items-center justify-between gap-2 text-[11px] text-[#53eabc]">
              <span className="font-semibold">Gemini Strategist Briefing</span>
              {aiAnalysis.model ? <span className="mono text-white/45">{aiAnalysis.model}</span> : null}
            </div>
            <p>{aiAnalysis.executiveSummary}</p>
          </div>
        ) : aiAnalysis && !aiAnalysis.ok && !loadingMatrix ? (
          <div className="rounded-xl border border-amber-400/25 bg-amber-400/10 p-3 text-xs text-amber-100">
            {aiAnalysis.code === 'MISSING_GEMINI_API_KEY'
              ? 'GEMINI_API_KEY is not configured in Settings > Secrets. Showing live deterministic Horizon matrix options below.'
              : `AI prioritization notice: ${aiAnalysis.error || 'Unable to run AI ranking'}. Live Horizon options remain ready below.`}
          </div>
        ) : null}
      </section>

      {/* Subcategory Tabs + Filters */}
      <section className="space-y-3">
        <div
          role="tablist"
          aria-label="Wallet and transaction subcategories"
          className="flex flex-wrap items-center gap-1.5 rounded-xl border border-white/[0.08] bg-white/[0.02] p-1.5"
        >
          {SUBCATEGORY_LABELS.map((tab) => {
            const count =
              !matrix
                ? 0
                : tab.id === 'all'
                  ? matrix.counts.all
                  : tab.id === 'asset-issuer'
                    ? matrix.counts.assetIssuer
                    : tab.id === 'signer-ally'
                      ? matrix.counts.signerAlly
                      : tab.id === 'claim-claimable'
                        ? matrix.counts.claimClaimable
                        : tab.id === 'create-claimable'
                          ? matrix.counts.createClaimable
                          : matrix.counts.swapTransfer;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setActiveTab(tab.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 tabular-nums ${
                  active
                    ? 'bg-[#53eabc] text-[#061812] font-semibold'
                    : 'text-white/65 hover:bg-white/[0.05] hover:text-white'
                }`}
              >
                {tab.label} ({count})
              </button>
            );
          })}
        </div>

        {/* Scope & Search Controls */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="pointer-events-none absolute left-3 top-2.5 size-3.5 text-white/35" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter by wallet, asset symbol, signer, or issuer address…"
              className="h-9 w-full rounded-lg border border-white/12 bg-black/50 pl-8 pr-3 text-xs text-white placeholder:text-white/30"
            />
          </div>

          <select
            aria-label="Filter by wallet or signer"
            value={walletFilter}
            onChange={(e) => setWalletFilter(e.target.value)}
            className="h-9 min-w-[220px] rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white/90"
          >
            <option value="all">All Loaded Wallets &amp; Working Allies</option>
            {walletFilterOptions.map((opt) => (
              <option key={opt.address} value={opt.address}>
                {opt.label}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => setExecutableOnly((v) => !v)}
            className={`h-9 rounded-lg border px-3 text-xs font-medium transition-colors whitespace-nowrap ${
              executableOnly
                ? 'border-[#53eabc]/50 bg-[#53eabc]/15 text-[#53eabc]'
                : 'border-white/12 bg-white/[0.03] text-white/70 hover:text-white'
            }`}
          >
            {executableOnly ? 'Showing Executable Only' : 'Include Gated Options'}
          </button>
        </div>
      </section>

      {/* Main Split: Pre-Arranged Matrix + Live Gemini Copilot */}
      <div className="grid gap-6 lg:grid-cols-[1.45fr_0.85fr] items-start">
        <div className="space-y-5">
          {/* Subcategory Directory View: Asset Issuers */}
          {(activeTab === 'all' || activeTab === 'asset-issuer') && filteredIssuers.length > 0 ? (
            <section className="panel p-5 space-y-3" data-testid="issuer-directory">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Layers className="size-4 text-[#53eabc]" aria-hidden="true" />
                  <h2 className="font-display text-base font-semibold text-white">
                    Preloaded Asset Issuers &amp; Authorized Signers ({filteredIssuers.length})
                  </h2>
                </div>
                <span className="text-xs text-white/45">Auto-discovered via wallet store &amp; Horizon</span>
              </div>

              <div className="overflow-x-auto rounded-xl border border-white/[0.07]">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-white/[0.07] bg-white/[0.02] text-[11px] text-white/45">
                      <th className="px-3.5 py-2.5 font-medium">Issuer Account</th>
                      <th className="px-3.5 py-2.5 font-medium">Issued Assets</th>
                      <th className="px-3.5 py-2.5 font-medium">Authorized Signers Loaded</th>
                      <th className="px-3.5 py-2.5 text-right font-medium">Free Reserve</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.05]">
                    {filteredIssuers.map((iss) => (
                      <tr
                        key={iss.address}
                        onClick={() => setWalletFilter(iss.address)}
                        className="cursor-pointer hover:bg-white/[0.03] transition-colors"
                      >
                        <td className="px-3.5 py-2.5">
                          <div className="font-medium text-white">{iss.walletNames[0]}</div>
                          <div className="mono text-[11px] text-white/45">
                            {iss.address.slice(0, 8)}…{iss.address.slice(-6)}
                            {iss.homeDomain ? ` · ${iss.homeDomain}` : ''}
                          </div>
                        </td>
                        <td className="px-3.5 py-2.5 tabular-nums text-white/85">
                          {iss.issuedAssets.map((ia) => `${ia.code} (${ia.holders} holders)`).join(', ') || 'Declared Issuer'}
                        </td>
                        <td className="px-3.5 py-2.5">
                          {iss.authorizedLoadedSigners.length > 0 ? (
                            <span className="text-[#53eabc]">
                              {iss.authorizedLoadedSigners
                                .map((s) => `${s.walletName} (w:${s.weight}/${iss.thresholds.medium})`)
                                .join(' · ')}
                            </span>
                          ) : (
                            <span className="text-amber-300">No loaded secret with weight</span>
                          )}
                        </td>
                        <td className="mono px-3.5 py-2.5 text-right text-white/80 tabular-nums">
                          {iss.freeReserveXlm.toFixed(2)} XLM
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ) : null}

          {/* Subcategory Directory View: Signer-to-Issuer & Working Ally Authority Matrix */}
          {(activeTab === 'all' || activeTab === 'signer-ally') && filteredSignerAuthorities.length > 0 ? (
            <section className="panel p-5 space-y-3" data-testid="signer-authority-directory">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Users className="size-4 text-[#53eabc]" aria-hidden="true" />
                  <h2 className="font-display text-base font-semibold text-white">
                    Signer-to-Target Authority &amp; Movable Assets ({filteredSignerAuthorities.length})
                  </h2>
                </div>
                <span className="text-xs text-white/45">Click any row to isolate moves</span>
              </div>

              <div className="overflow-x-auto rounded-xl border border-white/[0.07]">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-white/[0.07] bg-white/[0.02] text-[11px] text-white/45">
                      <th className="px-3.5 py-2.5 font-medium">Signer Key</th>
                      <th className="px-3.5 py-2.5 font-medium">Signs For (Target / Issuer)</th>
                      <th className="px-3.5 py-2.5 font-medium">Weight vs Threshold</th>
                      <th className="px-3.5 py-2.5 font-medium">Movable Assets</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.05]">
                    {filteredSignerAuthorities.slice(0, 20).map((auth) => (
                      <tr
                        key={`${auth.signerWalletId}:${auth.targetAddress}`}
                        onClick={() => setWalletFilter(auth.targetAddress)}
                        className="cursor-pointer hover:bg-white/[0.03] transition-colors"
                      >
                        <td className="px-3.5 py-2.5">
                          <div className="font-medium text-white">{auth.signerWalletName}</div>
                          <div className="mono text-[11px] text-white/45">
                            {auth.signerAddress.slice(0, 6)}…{auth.signerAddress.slice(-5)}
                          </div>
                        </td>
                        <td className="px-3.5 py-2.5">
                          <div className="text-white/90">{auth.targetName}</div>
                          <div className="text-[11px] text-white/45">
                            {auth.targetSubcategory === 'asset-issuer' ? 'Asset Issuer' : 'Working Ally'}
                            {' · '}
                            <span className="mono">{auth.targetAddress.slice(0, 6)}…{auth.targetAddress.slice(-4)}</span>
                          </div>
                        </td>
                        <td className="mono px-3.5 py-2.5 tabular-nums">
                          <span className={auth.canSignMediumAlone ? 'text-emerald-300' : 'text-amber-300'}>
                            w:{auth.weightOnTarget} / med:{auth.medThreshold} / high:{auth.highThreshold}
                          </span>
                          {!auth.canSignMediumAlone && auth.coSignersLoaded.length > 0 ? (
                            <div className="font-sans text-[11px] text-white/50">
                              Co-signers: {auth.coSignersLoaded.map((c) => c.walletName).join(', ')}
                            </div>
                          ) : null}
                        </td>
                        <td className="px-3.5 py-2.5 text-white/80 tabular-nums">
                          {auth.movableAssets
                            .slice(0, 4)
                            .map((m) => `${m.balance} ${m.code}`)
                            .join(' · ') || 'No positive balances'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          ) : null}

          {/* Pre-Arranged Executable Transaction Cards */}
          <section className="space-y-3" data-testid="prearranged-options-list">
            <div className="flex items-center justify-between gap-2">
              <Eyebrow className="text-[#53eabc]">
                Pre-Arranged Transaction Plays ({filteredOptions.length})
              </Eyebrow>
              {walletFilter !== 'all' ? (
                <button
                  type="button"
                  onClick={() => setWalletFilter('all')}
                  className="text-xs text-[#53eabc] hover:underline"
                >
                  Clear wallet filter
                </button>
              ) : null}
            </div>

            {loadingMatrix && !matrix ? (
              <div className="panel p-8 text-center text-xs text-white/55 space-y-2">
                <Loader2 className="mx-auto size-5 animate-spin text-[#53eabc]" />
                <div>Inspecting loaded wallets, issuers, Horizon signers, allies, and claimable balances…</div>
              </div>
            ) : filteredOptions.length === 0 ? (
              <div className="panel p-6 text-xs text-white/55 space-y-3">
                <p>
                  No transaction options match this filter right now. Load funded secret keys or signer wallets in Console
                  or Batch Keys, or clear your current filters.
                </p>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setActiveTab('all');
                      setWalletFilter('all');
                      setSearchQuery('');
                      setExecutableOnly(false);
                    }}
                    className="rounded-lg border border-white/15 px-3 py-1.5 text-xs text-white/85 hover:bg-white/10"
                  >
                    Reset Filters
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigate('/batch')}
                    className="rounded-lg bg-[#53eabc] px-3 py-1.5 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8]"
                  >
                    Upload / Load Keys
                  </button>
                </div>
              </div>
            ) : (
              <div className="space-y-3">
                {filteredOptions.map((opt) => {
                  const ann = annotationMap.get(opt.id);
                  const isRecommended = recommendedIdSet.has(opt.id);
                  const draft = draftsByOptionId[opt.id] || {};
                  const needsDestinationEdit =
                    opt.opKind === 'payment' || opt.opKind === 'createClaimableBalance' || opt.opKind === 'accountMerge';
                  const needsAmountEdit =
                    opt.opKind === 'payment' ||
                    opt.opKind === 'createClaimableBalance' ||
                    opt.opKind === 'pathPaymentStrictSend';
                  const currentDest = draft.destination ?? opt.defaultDestination;
                  const currentAmount = draft.amount ?? opt.defaultAmount;
                  const busyThis = stagingOptionId === opt.id;

                  return (
                    <article
                      key={opt.id}
                      className={`panel p-4 sm:p-5 space-y-3.5 ${
                        isRecommended ? 'border-[#53eabc]/40' : ''
                      }`}
                    >
                      {/* Clean Metadata Line + Title (zero pill enclosures) */}
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="space-y-1 min-w-0">
                          <div className="flex flex-wrap items-center gap-2 text-[11px] text-white/50">
                            <span className="font-medium text-[#53eabc]">
                              {opt.subcategory === 'asset-issuer'
                                ? 'Asset Issuer'
                                : opt.subcategory === 'signer-ally'
                                  ? 'Signer & Ally'
                                  : opt.subcategory === 'claim-claimable'
                                    ? 'Claim Balance'
                                    : opt.subcategory === 'create-claimable'
                                      ? 'Create Claimable'
                                      : 'Swap / Transfer'}
                            </span>
                            <span aria-hidden="true">·</span>
                            <span className="mono">{opt.opKind}</span>
                            <span aria-hidden="true">·</span>
                            <span>{opt.sourceRoleLabel}</span>
                            {isRecommended ? (
                              <>
                                <span aria-hidden="true">·</span>
                                <span className="font-medium text-emerald-300">AI Prioritized</span>
                              </>
                            ) : null}
                          </div>

                          <h3 className="font-display text-base font-semibold text-white">{opt.title}</h3>
                          <p className="text-xs text-white/55">{opt.subtitle}</p>
                        </div>

                        <div className="text-right shrink-0 tabular-nums">
                          {opt.estimatedUsd !== null ? (
                            <div className="mono text-sm font-semibold text-[#53eabc]">
                              {formatUsdValue(opt.estimatedUsd)}
                            </div>
                          ) : null}
                          <div
                            className={`text-[11px] font-medium ${
                              opt.executableNow ? 'text-emerald-300' : 'text-amber-300'
                            }`}
                          >
                            {opt.executableNow ? 'Ready to Sign & Broadcast' : 'Gated / Blocked'}
                          </div>
                        </div>
                      </div>

                      {ann?.rationale ? (
                        <div className="rounded-lg border border-white/[0.07] bg-white/[0.02] px-3 py-2 text-xs text-white/80">
                          <span className="font-semibold text-[#53eabc]">AI Rationale: </span>
                          {ann.rationale}
                        </div>
                      ) : null}

                      {/* Pre-Wired Source / Signer / Asset Strip */}
                      <div className="grid gap-3 border-y border-white/[0.07] py-3 text-xs sm:grid-cols-3">
                        <div>
                          <div className="text-[11px] text-white/45">Source Account</div>
                          <div className="mt-0.5 font-medium text-white truncate">{opt.sourceName}</div>
                          <div className="mono text-[11px] text-white/45 truncate">{opt.sourceAddress}</div>
                        </div>

                        <div>
                          <div className="text-[11px] text-white/45">
                            Authorized Signer ({opt.signingMode === 'multi-loaded-cosigners' ? 'Multi-Sig Co-Sign' : 'Key Match'})
                          </div>
                          <div className="mt-0.5 font-medium text-white truncate">
                            {opt.signers.map((s) => s.walletName).join(' + ') || 'No matching secret'}
                          </div>
                          <div className="mono text-[11px] text-white/50 tabular-nums">
                            Weight {opt.weightCovered} / {opt.thresholdRequired} ({opt.thresholdTier})
                          </div>
                        </div>

                        <div>
                          <div className="text-[11px] text-white/45">Asset &amp; Capacity</div>
                          <div className="mt-0.5 font-medium text-white tabular-nums">
                            {opt.availableBalance} {opt.assetCode}
                          </div>
                          <div className="mono text-[11px] text-white/45 truncate">
                            Limit: {opt.trustlineLimit}
                            {opt.assetIssuer ? ` · Issuer ${opt.assetIssuer.slice(0, 6)}…${opt.assetIssuer.slice(-4)}` : ''}
                          </div>
                        </div>
                      </div>

                      {/* Optional Pre-Populated Ally Destination & Amount Controls */}
                      {needsDestinationEdit || needsAmountEdit ? (
                        <div className="grid gap-3 sm:grid-cols-12 items-end">
                          {needsAmountEdit ? (
                            <label className="block sm:col-span-3">
                              <span className="text-[11px] text-white/50">Amount ({opt.assetCode})</span>
                              <input
                                type="text"
                                value={currentAmount}
                                onChange={(e) =>
                                  setDraftsByOptionId((prev) => ({
                                    ...prev,
                                    [opt.id]: { ...prev[opt.id], amount: e.target.value },
                                  }))
                                }
                                className="mono mt-1 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white tabular-nums"
                              />
                            </label>
                          ) : null}

                          {needsDestinationEdit ? (
                            <label className={`block ${needsAmountEdit ? 'sm:col-span-6' : 'sm:col-span-9'}`}>
                              <span className="text-[11px] text-white/50">Target / Claimant (Preloaded Allies)</span>
                              <select
                                value={currentDest}
                                onChange={(e) =>
                                  setDraftsByOptionId((prev) => ({
                                    ...prev,
                                    [opt.id]: { ...prev[opt.id], destination: e.target.value },
                                  }))
                                }
                                className="mt-1 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
                              >
                                {opt.suggestedAllyDestinations.map((d) => (
                                  <option key={d.address} value={d.address}>
                                    {d.label}
                                  </option>
                                ))}
                                <option value="__custom__">Enter custom G… address</option>
                              </select>
                              {currentDest === '__custom__' ? (
                                <input
                                  type="text"
                                  value={draft.customDestination || ''}
                                  onChange={(e) =>
                                    setDraftsByOptionId((prev) => ({
                                      ...prev,
                                      [opt.id]: { ...prev[opt.id], customDestination: e.target.value },
                                    }))
                                  }
                                  placeholder="G… destination Stellar address"
                                  className="mono mt-2 h-8 w-full rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
                                />
                              ) : null}
                            </label>
                          ) : null}

                          {opt.opKind === 'createClaimableBalance' ? (
                            <label className="block sm:col-span-3">
                              <span className="text-[11px] text-white/50">Claim Predicate</span>
                              <select
                                value={draft.predicateMode || 'unconditional'}
                                onChange={(e) =>
                                  setDraftsByOptionId((prev) => ({
                                    ...prev,
                                    [opt.id]: {
                                      ...prev[opt.id],
                                      predicateMode: e.target.value as 'unconditional' | 'locked1h',
                                    },
                                  }))
                                }
                                className="mt-1 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
                              >
                                <option value="unconditional">Immediate Claim</option>
                                <option value="locked1h">Unlock After 1 Hour</option>
                              </select>
                            </label>
                          ) : null}
                        </div>
                      ) : null}

                      <div className="flex flex-wrap items-center justify-between gap-3">
                        {opt.blockerReason ? (
                          <div className="flex items-center gap-1.5 text-xs text-amber-200/90">
                            <AlertTriangle className="size-3.5 shrink-0 text-amber-300" aria-hidden="true" />
                            <span>{opt.blockerReason}</span>
                          </div>
                        ) : (
                          <div className="flex items-center gap-1.5 text-xs text-emerald-300/90">
                            <CheckCircle2 className="size-3.5 shrink-0" aria-hidden="true" />
                            <span>Ready — signer weight verified against live Horizon thresholds.</span>
                          </div>
                        )}

                        <button
                          type="button"
                          disabled={busyThis || opt.signers.every((s) => !s.hasSecret)}
                          onClick={() => void handleStageOption(opt)}
                          className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-[#53eabc] px-4 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-35 whitespace-nowrap shrink-0"
                        >
                          {busyThis ? (
                            <Loader2 className="size-3.5 animate-spin" />
                          ) : opt.opKind === 'claimClaimableBalance' ? (
                            <Coins className="size-3.5" />
                          ) : (
                            <ShieldCheck className="size-3.5" />
                          )}
                          Stage &amp; Sign XDR
                        </button>
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </section>
        </div>

        {/* Right: Integrated Gemini Transaction Copilot */}
        <aside className="panel flex flex-col p-5 space-y-4 lg:sticky lg:top-24">
          <div className="flex items-start justify-between gap-3 border-b border-white/[0.07] pb-3.5">
            <div className="flex items-center gap-2.5">
              <Bot className="size-4 text-[#53eabc]" aria-hidden="true" />
              <div>
                <h2 className="font-display text-base font-semibold text-white">Autonomous Tx Copilot</h2>
                <p className="text-[11px] text-white/45">
                  Live Issuer, Signer &amp; Claimable Matrix ·{' '}
                  {geminiConfigured === false ? 'API key needed' : 'Gemini 4 Hydrogen'}
                </p>
              </div>
            </div>
            {chatMessages.length > 0 ? (
              <button
                type="button"
                onClick={() => {
                  setChatMessages([]);
                  setChatError(null);
                }}
                className="text-xs text-white/50 hover:text-white whitespace-nowrap"
              >
                Clear
              </button>
            ) : null}
          </div>

          <div className="space-y-1.5">
            <Eyebrow>Quick Matrix Queries</Eyebrow>
            <div className="flex flex-wrap gap-1.5">
              {[
                'Which loaded signers control asset issuers, and what assets can each move?',
                'List every pending claimable balance and which wallet key claims each one.',
                'Which assets can my wallets lock into new claimable balances right now?',
                'Rank my highest-USD executable moves across all working allies.',
              ].map((promptText) => (
                <button
                  key={promptText}
                  type="button"
                  disabled={chatBusy}
                  onClick={() => void handleSendAiMessage(promptText)}
                  className="rounded-md border border-white/12 bg-white/[0.03] px-2.5 py-1.5 text-left text-[11px] text-white/75 hover:bg-white/[0.08] hover:text-white disabled:opacity-40"
                >
                  {promptText}
                </button>
              ))}
            </div>
          </div>

          <div className="min-h-[260px] max-h-[420px] flex-1 space-y-3 overflow-y-auto rounded-xl border border-white/[0.07] bg-black/35 p-3.5">
            {chatMessages.length === 0 ? (
              <p className="text-xs leading-relaxed text-white/45">
                Ask anything about your preloaded issuers, co-signers, working allies, claimable balances, or execution
                order. The copilot reads the live transaction matrix automatically.
              </p>
            ) : (
              chatMessages.map((msg) => (
                <div
                  key={msg.id}
                  className={`rounded-lg px-3 py-2.5 text-xs leading-relaxed ${
                    msg.role === 'user'
                      ? 'ml-5 bg-[#53eabc]/12 text-white border border-[#53eabc]/25'
                      : 'mr-2 bg-white/[0.04] text-white/85 border border-white/[0.07]'
                  }`}
                >
                  <div className="mb-1 flex items-center justify-between gap-2 text-[10px] text-white/40">
                    <span>{msg.role === 'user' ? 'Operator' : 'AI Strategist'}</span>
                    {msg.model ? <span className="mono">{msg.model}</span> : null}
                  </div>
                  <div className="whitespace-pre-wrap">{msg.text}</div>
                </div>
              ))
            )}
            {chatBusy ? (
              <div className="flex items-center gap-2 text-xs text-white/55">
                <Loader2 className="size-3.5 animate-spin text-[#53eabc]" />
                Querying issuers, signers, and live balances…
              </div>
            ) : null}
          </div>

          {chatError ? (
            <div className="rounded-xl border border-rose-400/25 bg-rose-400/10 p-3 text-xs text-rose-200">
              {chatError.message}
            </div>
          ) : null}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleSendAiMessage();
            }}
            className="flex gap-2"
          >
            <input
              type="text"
              value={chatInput}
              onChange={(e) => setChatInput(e.target.value)}
              placeholder="Ask about signers, issuers, claimables…"
              aria-label="Ask the autonomous transaction copilot"
              className="h-10 flex-1 rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white placeholder:text-white/30 focus:border-[#53eabc]/50 focus:outline-none"
            />
            <button
              type="submit"
              disabled={chatBusy || !chatInput.trim()}
              aria-label="Send message to copilot"
              className="inline-flex h-10 items-center justify-center gap-1.5 rounded-lg bg-[#53eabc] px-3.5 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-40 whitespace-nowrap shrink-0"
            >
              <Send className="size-3.5" />
              Send
            </button>
          </form>
        </aside>
      </div>

      {/* Collapsible External Multi-Chain Address Diagnostic (empty by default, zero hardcoded test strings) */}
      <section className="panel p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <Eyebrow>External Address &amp; Multi-Chain Check</Eyebrow>
            <p className="mt-1 text-xs text-white/50">
              Optional: inspect any external Stellar, Bitcoin, EVM, or XRPL destination address and stage cross-chain
              transactions.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowExternalCheck((v) => !v)}
            className="rounded-lg border border-white/15 bg-white/[0.04] px-3 py-1.5 text-xs text-white/80 hover:bg-white/10 whitespace-nowrap"
          >
            {showExternalCheck ? 'Hide Checker' : 'Check External Address'}
          </button>
        </div>

        {showExternalCheck ? (
          <div className="space-y-4 border-t border-white/[0.07] pt-4">
            <div className="grid gap-3 sm:grid-cols-[110px_110px_1fr_auto] items-end">
              <label className="block">
                <span className="text-[11px] text-white/50">Asset</span>
                <input
                  type="text"
                  value={extAsset}
                  onChange={(e) => setExtAsset(e.target.value.toUpperCase())}
                  className="mono mt-1 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
                />
              </label>
              <label className="block">
                <span className="text-[11px] text-white/50">Amount</span>
                <input
                  type="text"
                  value={extAmount}
                  onChange={(e) => setExtAmount(e.target.value)}
                  className="mono mt-1 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
                />
              </label>
              <label className="block">
                <span className="text-[11px] text-white/50">Destination Address</span>
                <input
                  type="text"
                  value={extDestination}
                  onChange={(e) => setExtDestination(e.target.value)}
                  placeholder="Paste any G…, bc1…, 0x…, or r… address"
                  className="mono mt-1 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white placeholder:text-white/25"
                />
              </label>
              <button
                type="button"
                disabled={extBusy || !extDestination.trim()}
                onClick={() => void runExternalAddressCheck()}
                className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-[#53eabc] px-4 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-40 whitespace-nowrap"
              >
                {extBusy ? <Loader2 className="size-3.5 animate-spin" /> : <KeyRound className="size-3.5" />}
                Inspect Destination
              </button>
            </div>

            {extDiagnosis?.ok ? (
              <div className="rounded-xl border border-white/[0.08] bg-black/35 p-4 space-y-2 text-xs">
                <div className="font-semibold text-white">{extDiagnosis.plan.headline}</div>
                <p className="text-white/65">{extDiagnosis.plan.explanation}</p>
                {extDiagnosis.plan.options.length > 0 ? (
                  <div className="flex flex-wrap gap-2 pt-2">
                    {extDiagnosis.plan.options.map((o) => (
                      <button
                        key={o.id}
                        type="button"
                        onClick={() =>
                          setExtStagingModel({ model: o.chainModel, address: extDiagnosis.detected.address })
                        }
                        className="rounded-lg border border-[#53eabc]/35 bg-[#53eabc]/10 px-3 py-1.5 text-xs text-[#53eabc] hover:bg-[#53eabc]/20"
                      >
                        {o.title}
                      </button>
                    ))}
                  </div>
                ) : null}
              </div>
            ) : null}

            {extStagingModel ? (
              <MultiChainTxStaging
                initialChainModel={extStagingModel.model}
                initialAddress={extStagingModel.address}
                onStageConfirm={(staged) =>
                  onStageTx(staged, async (simulateOnly) => {
                    await fetch('/api/tx-runs', {
                      method: 'POST',
                      headers: { 'Content-Type': 'application/json' },
                      body: JSON.stringify({
                        id: `run-${Date.now()}`,
                        label: staged.title,
                        kind: 'single',
                        process: 'external-address-check',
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
          </div>
        ) : null}
      </section>
    </div>
  );
}
