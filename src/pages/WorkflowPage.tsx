import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Coins,
  Copy,
  Download,
  KeyRound,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  TrendingUp,
  Wrench,
} from 'lucide-react';
import { Eyebrow, StatusTag } from '../components/Layout';
import type { RevealPayload } from '../components/RevealGateModal';
import type { StagedConfirmation } from '../components/ApproveTxModal';
import { MultiChainTxStaging, type ChainModelType } from '../components/MultiChainTxStaging';
import {
  derivePublicKey,
  encodeStellarSecretSeed,
  hexToBytes,
  parseSecretsFromText,
} from '../lib/crypto';
import { buildTransaction, signTransaction, type StellarOperationInput } from '../lib/xdr';
import {
  buildOperationsForRoute,
  buildWorkflowQuestions,
  computeSupportedRoutes,
  evaluateAuthority,
  extractTopHoldings,
  formatOperationSummary,
  getInitialBuilderParams,
  type BuilderParams,
  type StellarPortfolio,
  type WorkflowAnswers,
} from '../lib/workflowEngine';
import type { WalletFileRecord } from '../lib/atlasEngine';
import { downloadTextFile, type TxRunRecord } from '../lib/textExport';
import { filterSecretBackedWallets, hasWalletSecret } from '../lib/walletPolicy';
import { formatUsdValue } from '../lib/masterTable';
import {
  assessClaimableCreationCapability,
  parseClaimableAssetParts,
  rankSmartActions,
  type BatchWalletClaimablesItem,
  type RankedSmartAction,
} from '../lib/claimablesAndRanking';

interface AssetProfile {
  issuer: string;
  homeDomain: string | null;
  tomlOk: boolean;
  tomlUrl: string | null;
  tomlError: string | null;
  declared: { code: string; issuer: string; declared: boolean; anchored: boolean; missing: string[] }[];
  principals: { name: string; key?: string }[];
  thresholds: StellarPortfolio['thresholds'];
  signers: StellarPortfolio['signers'];
}

type WorkflowSectionTab =
  | 'all'
  | 'claimables'
  | 'ranking'
  | 'issuers'
  | 'builder'
  | 'multichain'
  | 'remediation';

export function WorkflowPage({
  onReveal,
  onStageTx,
}: {
  onReveal: (payload: RevealPayload) => void;
  onStageTx: (staged: StagedConfirmation, onExecute: (simulateOnly: boolean) => Promise<{ ok: boolean; error?: string }>) => void;
}) {
  const [wallets, setWallets] = useState<WalletFileRecord[]>([]);
  const [selectedWalletId, setSelectedWalletId] = useState<string>('');
  const [pastedInput, setPastedInput] = useState<string>('');
  const [unlockedSecretsById, setUnlockedSecretsById] = useState<Record<string, string>>({});
  const [unlockingWalletId, setUnlockingWalletId] = useState<string | null>(null);
  const [portfolio, setPortfolio] = useState<StellarPortfolio | null>(null);
  const [loadingPortfolio, setLoadingPortfolio] = useState(false);

  const [sectionTab, setSectionTab] = useState<WorkflowSectionTab>(() => {
    if (typeof window !== 'undefined') {
      const sp = new URLSearchParams(window.location.search);
      const t = sp.get('tab');
      if (
        t === 'claimables' ||
        t === 'ranking' ||
        t === 'issuers' ||
        t === 'builder' ||
        t === 'multichain' ||
        t === 'remediation'
      ) {
        return t;
      }
    }
    return 'all';
  });

  // Batch preloaded claimables & prices across all saved Stellar wallets
  const [batchClaimables, setBatchClaimables] = useState<BatchWalletClaimablesItem[]>([]);
  const [batchLoading, setBatchLoading] = useState(false);
  const [prices, setPrices] = useState<Record<string, number>>({});

  const [profiles, setProfiles] = useState<AssetProfile[]>([]);
  const [answers, setAnswers] = useState<WorkflowAnswers>({
    intent: 'move',
    asset: 'XLM',
    speed: 'instant',
    counterparty: 'self',
  });
  const [selectedRouteId, setSelectedRouteId] = useState<string>('');
  const [builderParams, setBuilderParams] = useState<BuilderParams | null>(null);
  const [selectedCrossChain, setSelectedCrossChain] = useState<string>('stellar');

  // Preflight & XDR state
  const [preflight, setPreflight] = useState<{
    ok: boolean;
    errors: string[];
    network: { passphrase: string; baseFee: number; mainnet: boolean };
    source: { sequence: string; weight: number; needed: number; canSign: boolean };
  } | null>(null);
  const [preflightBusy, setPreflightBusy] = useState(false);
  const [signedPreview, setSignedPreview] = useState<{ xdr: string; hash: string } | null>(null);
  const [txRuns, setTxRuns] = useState<TxRunRecord[]>([]);
  const [expandedRunIds, setExpandedRunIds] = useState<Record<string, boolean>>({});
  const [showAllSteps, setShowAllSteps] = useState(false);

  // Trustline inline open form
  const [newTrustCode, setNewTrustCode] = useState('');
  const [newTrustIssuer, setNewTrustIssuer] = useState('');
  const [newTrustLimit, setNewTrustLimit] = useState('');

  // Remediation form & plan
  const [remForm, setRemForm] = useState({ code: '', issuer: '', domain: '', txHash: '' });
  const [remPlan, setRemPlan] = useState<Record<string, unknown> | null>(null);
  const [remBusy, setRemBusy] = useState(false);
  const [remError, setRemError] = useState<string | null>(null);
  const [copiedToml, setCopiedToml] = useState(false);

  // Multi-chain staging trigger state
  const [multiChainModel, setMultiChainModel] = useState<ChainModelType>('stellar');

  const fetchBatchClaimablesForWallets = async (wList: WalletFileRecord[]) => {
    const stellarAddrs = Array.from(
      new Set(
        wList
          .map((w) => w.addresses?.stellar)
          .filter((a): a is string => Boolean(a && /^G[A-Z2-7]{55}$/.test(a))),
      ),
    );
    if (stellarAddrs.length === 0) {
      setBatchClaimables([]);
      return;
    }
    setBatchLoading(true);
    try {
      const res = await fetch('/api/stellar/claimables/batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ addresses: stellarAddrs }),
      });
      if (res.ok) {
        const json = await res.json();
        const items = Array.isArray(json.accounts)
          ? json.accounts
          : Array.isArray(json.items)
            ? json.items
            : [];
        setBatchClaimables(items);
        if (json.prices && typeof json.prices === 'object') {
          setPrices((prev) => ({ ...prev, ...json.prices }));
        }
      }
    } catch {
      // keep existing state on transient failure
    } finally {
      setBatchLoading(false);
    }
  };

  const loadWalletsAndRuns = async () => {
    try {
      const [wRes, rRes, pRes] = await Promise.all([
        fetch('/api/wallets'),
        fetch('/api/tx-runs'),
        fetch('/api/prices'),
      ]);
      const wJson = await wRes.json();
      const rJson = await rRes.json();
      if (pRes.ok) {
        const pJson = await pRes.json();
        if (pJson.prices) setPrices(pJson.prices);
      }
      const wList = filterSecretBackedWallets((wJson.items || []) as WalletFileRecord[]);
      setWallets(wList);
      setTxRuns(rJson.items || []);

      const urlWalletParam =
        typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('wallet') : null;
      const urlTabParam =
        typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('tab') : null;
      if (
        urlTabParam === 'claimables' ||
        urlTabParam === 'ranking' ||
        urlTabParam === 'issuers' ||
        urlTabParam === 'builder' ||
        urlTabParam === 'multichain' ||
        urlTabParam === 'remediation'
      ) {
        setSectionTab(urlTabParam);
      }

      if (urlWalletParam) {
        const matched = wList.find((w) => w.addresses?.stellar === urlWalletParam);
        if (matched) setSelectedWalletId(matched.id);
      } else if (!selectedWalletId && !pastedInput) {
        const firstStellar = wList.find((w) => w.addresses?.stellar && hasWalletSecret(w));
        if (firstStellar) setSelectedWalletId(firstStellar.id);
      }

      void fetchBatchClaimablesForWallets(wList);
    } catch {
      // ignore initial fetch error
    }
  };

  useEffect(() => {
    void loadWalletsAndRuns();
  }, []);

  const selectedWallet = wallets.find((w) => w.id === selectedWalletId) || null;

  const ensureSecretUnlocked = async (wallet: WalletFileRecord | null): Promise<string | null> => {
    if (!wallet) return null;
    if (wallet.secret) return wallet.secret;
    if (unlockedSecretsById[wallet.id]) return unlockedSecretsById[wallet.id];
    if (!wallet.hasSecret) return null;
    setUnlockingWalletId(wallet.id);
    try {
      const res = await fetch(`/api/wallets/${encodeURIComponent(wallet.id)}/secret`, {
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
        setUnlockedSecretsById((prev) => ({ ...prev, [wallet.id]: json.secret }));
        return json.secret as string;
      }
      return null;
    } catch {
      return null;
    } finally {
      setUnlockingWalletId(null);
    }
  };

  // Derive active key material in-tab (strictly requires a secret key or BIP-39 phrase)
  const activeKey = useMemo(() => {
    if (selectedWallet?.addresses?.stellar && hasWalletSecret(selectedWallet)) {
      const hex =
        selectedWallet.curve === 'ed25519'
          ? selectedWallet.secret || unlockedSecretsById[selectedWallet.id] || null
          : null;
      return {
        hex,
        address: selectedWallet.addresses.stellar,
        addresses: selectedWallet.addresses,
        origin: 'wallet folder',
      };
    }
    const trimmed = pastedInput.trim();
    if (!trimmed) return null;
    const parsed = parseSecretsFromText(trimmed, 'workflow').find((r) => r.curve === 'ed25519');
    if (!parsed) return null;
    return {
      hex: parsed.secret,
      address: parsed.addresses.stellar,
      addresses: parsed.addresses,
      origin: 'pasted in this tab',
    };
  }, [selectedWallet, unlockedSecretsById, pastedInput]);

  const activeAddress = activeKey?.address || '';
  const activeSecretHex = activeKey?.hex || null;

  // Fetch live Horizon portfolio whenever activeAddress changes
  const refreshPortfolio = async (addr = activeAddress) => {
    if (!addr) {
      setPortfolio(null);
      return;
    }
    setLoadingPortfolio(true);
    try {
      const res = await fetch('/api/stellar/portfolio', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ stellar: addr, historyLimit: 10 }),
      });
      const data = (await res.json()) as StellarPortfolio;
      setPortfolio(data);
    } catch {
      setPortfolio({
        ok: false,
        exists: false,
        holdings: [],
        issuedAssets: [],
        signers: [],
        thresholds: null,
        claimables: [],
        pools: [],
        offers: [],
        error: 'Horizon could not be read',
      });
    } finally {
      setLoadingPortfolio(false);
    }
  };

  useEffect(() => {
    setPortfolio(null);
    void refreshPortfolio(activeAddress);
    setPreflight(null);
    setSignedPreview(null);
  }, [activeAddress]);

  // Asset list for Issuers & Signers inspection
  const assetList = useMemo(() => {
    const map = new Map<string, { code: string; issuer: string }>();
    for (const h of portfolio?.holdings || []) {
      if (h.issuer) map.set(`${h.code}:${h.issuer}`, { code: h.code, issuer: h.issuer });
    }
    for (const i of portfolio?.issuedAssets || []) {
      const iss = i.issuer || activeAddress;
      if (iss) map.set(`${i.code}:${iss}`, { code: i.code, issuer: iss });
    }
    return Array.from(map.values());
  }, [portfolio, activeAddress]);

  useEffect(() => {
    if (!assetList.length) {
      setProfiles([]);
      return;
    }
    fetch('/api/stellar/asset-profiles', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ assets: assetList }),
    })
      .then((r) => r.json())
      .then((d) => setProfiles(d.profiles || []))
      .catch(() => setProfiles([]));
  }, [assetList]);

  useEffect(() => {
    const top = extractTopHoldings(portfolio);
    if (top.length && !top.some((t) => t.id === answers.asset)) {
      setAnswers((prev) => ({ ...prev, asset: top[0].id }));
    }
  }, [portfolio]);

  const questions = useMemo(() => buildWorkflowQuestions(portfolio), [portfolio]);
  const routes = useMemo(
    () => computeSupportedRoutes({ portfolio, address: activeAddress, answers }),
    [portfolio, activeAddress, answers],
  );
  const activeRoute = routes.find((r) => r.id === selectedRouteId) || routes.find((r) => !r.blocked) || routes[0] || null;

  useEffect(() => {
    if (activeRoute) {
      setBuilderParams(getInitialBuilderParams(activeRoute.id, { portfolio, address: activeAddress, answers }));
    }
  }, [activeRoute?.id, activeAddress, portfolio]);

  const builderOps: StellarOperationInput[] = useMemo(() => {
    if (!activeRoute || !builderParams || !activeAddress) return [];
    return buildOperationsForRoute(activeRoute.id, builderParams, { address: activeAddress });
  }, [activeRoute, builderParams, activeAddress]);

  const authority = useMemo(() => evaluateAuthority(portfolio, activeAddress), [portfolio, activeAddress]);
  const claimableAssessment = useMemo(() => assessClaimableCreationCapability(portfolio), [portfolio]);

  const portfolioAccountsForRanking = useMemo(() => {
    const list: { name: string; portfolio: StellarPortfolio }[] = [];
    const seen = new Set<string>();
    if (portfolio?.address) {
      const wMatch = wallets.find((w) => w.addresses?.stellar === portfolio.address);
      list.push({ name: wMatch?.name || 'Active Wallet', portfolio });
      seen.add(portfolio.address);
    }
    for (const item of batchClaimables) {
      if (item.portfolio?.address && !seen.has(item.portfolio.address)) {
        const wMatch = wallets.find((w) => w.addresses?.stellar === item.address);
        list.push({ name: wMatch?.name || `${item.address.slice(0, 8)}…`, portfolio: item.portfolio });
        seen.add(item.address);
      }
    }
    return list;
  }, [portfolio, batchClaimables, wallets]);

  const smartRanking = useMemo(
    () => rankSmartActions(portfolioAccountsForRanking, prices),
    [portfolioAccountsForRanking, prices],
  );

  const totalIncomingClaimablesCount = useMemo(() => {
    const batchSum = batchClaimables.reduce((sum, item) => sum + (item.claimables?.length || 0), 0);
    return Math.max(batchSum, portfolio?.claimables?.length || 0);
  }, [batchClaimables, portfolio]);

  const handleGenerateSandboxKey = () => {
    const seed = new Uint8Array(32);
    crypto.getRandomValues(seed);
    const sSeed = encodeStellarSecretSeed(seed);
    setSelectedWalletId('');
    setPastedInput(sSeed);
  };

  const resolveActiveSigningHex = async (): Promise<string | null> => {
    if (activeSecretHex) return activeSecretHex;
    if (selectedWallet) {
      return ensureSecretUnlocked(selectedWallet);
    }
    return null;
  };

  const runPreflight = async () => {
    if (!activeAddress || !activeRoute) return;
    setPreflightBusy(true);
    try {
      const res = await fetch('/api/stellar/preflight', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          source: activeAddress,
          destination: builderParams?.destination || undefined,
          operation: activeRoute.op,
        }),
      });
      const pf = await res.json();
      setPreflight(pf);

      const signingHex = await resolveActiveSigningHex();
      if (signingHex) {
        const fee = (pf.network?.baseFee || 100) * Math.max(builderOps.length, 1);
        const built = buildTransaction({
          source: activeAddress,
          sequence: pf.source?.sequence || '0',
          fee,
          passphrase: pf.network?.passphrase || 'Public Global Stellar Network ; September 2015',
          operations: builderOps,
        });
        const signed = signTransaction(built, signingHex, (s) => derivePublicKey(s, 'ed25519'));
        setSignedPreview(signed);
      }
    } finally {
      setPreflightBusy(false);
    }
  };

  const stageOperationsForHitl = async (
    title: string,
    ops: StellarOperationInput[],
    summaryText: string,
    overrideAddress?: string,
  ) => {
    const targetAddr = overrideAddress || activeAddress;
    if (!targetAddr) return;

    let signingHex: string | null = null;
    if (overrideAddress && overrideAddress !== activeAddress) {
      const targetWallet = wallets.find((w) => w.addresses?.stellar === overrideAddress) || null;
      signingHex = await ensureSecretUnlocked(targetWallet);
    } else {
      signingHex = await resolveActiveSigningHex();
    }

    let seq = preflight?.source?.sequence || portfolio?.sequence || '0';
    let baseFee = preflight?.network?.baseFee || 100;
    let passphrase = preflight?.network?.passphrase || 'Public Global Stellar Network ; September 2015';
    let pfErrors: string[] = preflight?.errors || [];

    if (!preflight || targetAddr !== activeAddress) {
      try {
        const pfRes = await fetch('/api/stellar/preflight', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            source: targetAddr,
            operation: ops[0]?.type || 'payment',
          }),
        });
        if (pfRes.ok) {
          const pf = await pfRes.json();
          seq = pf.source?.sequence || seq;
          baseFee = pf.network?.baseFee || baseFee;
          passphrase = pf.network?.passphrase || passphrase;
          pfErrors = pf.errors || [];
        }
      } catch {
        // use fallback preflight state
      }
    }

    const fee = baseFee * Math.max(ops.length, 1);
    let xdrPreview = '';
    let txHash = '';
    if (signingHex) {
      const built = buildTransaction({ source: targetAddr, sequence: seq, fee, passphrase, operations: ops });
      const signed = signTransaction(built, signingHex, (s) => derivePublicKey(s, 'ed25519'));
      xdrPreview = signed.xdr;
      txHash = signed.hash;
      setSignedPreview(signed);
    }

    const preflightErr =
      !signingHex
        ? 'No Ed25519 signing seed unlocked in memory — unlock the wallet or paste an S… seed to sign.'
        : pfErrors.length > 0
          ? pfErrors.join(' · ')
          : null;

    onStageTx(
      {
        title,
        chain: 'Stellar Public Network',
        signer: targetAddr,
        humanSummary: summaryText,
        details: [
          { label: 'Operations', value: ops.map(formatOperationSummary).join(' + ') },
          { label: 'Sequence', value: seq },
          { label: 'Fee', value: `${fee} stroops` },
          { label: 'Transaction Hash', value: txHash || 'Requires secret key to sign' },
        ],
        payloadPreview: xdrPreview || 'No secret loaded in tab',
        error: preflightErr,
        fields: { sequence: Number(seq), fee },
        canBroadcast: Boolean(signingHex),
      },
      async (simulateOnly) => {
        const startedAt = new Date().toISOString();
        const res = await fetch('/api/stellar/submit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ envelopeXdr: xdrPreview, simulateOnly }),
        });
        const data = await res.json();
        const runRecord: TxRunRecord = {
          id: `run-${Date.now()}`,
          label: title,
          kind: ops.length > 1 ? 'batch' : 'single',
          process: 'workflow',
          status: data.ok ? (simulateOnly ? 'simulated' : 'landed') : 'refused',
          network: 'Stellar Public Network',
          passphrase,
          source: targetAddr,
          signerAddress: targetAddr,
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
          steps: [
            { name: 'Read the ledger', status: preflight?.ok ? 'ok' : 'warn', detail: `sequence ${seq} · fee ${fee} stroops`, at: startedAt },
            { name: 'Build the envelope', status: 'ok', detail: `${ops.length} operation(s)`, at: startedAt },
            { name: 'Sign in this tab', status: 'ok', detail: `Ed25519 signature by ${targetAddr}`, at: startedAt },
            {
              name: simulateOnly ? 'Verify locally (Dry Run)' : 'Submit to Horizon',
              status: data.ok ? 'ok' : 'failed',
              detail: data.ok ? String(data.hash) : `${data.error}${data.codes ? ` · ${data.codes}` : ''}`,
              at: new Date().toISOString(),
            },
          ],
        };
        await fetch('/api/tx-runs', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(runRecord),
        });
        setTxRuns((prev) => [runRecord, ...prev]);
        if (data.ok && !simulateOnly) {
          void refreshPortfolio(targetAddr);
          void fetchBatchClaimablesForWallets(wallets);
        }
        return { ok: data.ok, error: runRecord.error || undefined };
      },
    );
  };

  const handleExecuteRankedAction = async (act: RankedSmartAction) => {
    const matchedWallet = wallets.find((w) => w.addresses?.stellar === act.walletAddress);
    if (matchedWallet) setSelectedWalletId(matchedWallet.id);

    if (act.actionType === 'claim-balance' && act.claimableId) {
      await stageOperationsForHitl(
        `Claim ${act.amount} ${act.assetCode}`,
        [{ type: 'claimClaimableBalance', balanceId: act.claimableId }],
        `Claim pending claimable balance ${act.claimableId} (${act.amount} ${act.assetCode}) into ${act.walletAddress}.`,
        act.walletAddress,
      );
      return;
    }

    if (act.actionType === 'create-claimable') {
      const asset =
        act.assetCode === 'XLM' || !act.assetIssuer
          ? ({ type: 'native' } as const)
          : ({ type: 'credit', code: act.assetCode, issuer: act.assetIssuer } as const);
      setAnswers((prev) => ({
        ...prev,
        intent: 'lock',
        asset: act.assetCode === 'XLM' ? 'XLM' : `${act.assetCode}:${act.assetIssuer}`,
      }));
      setSelectedRouteId('claimable');
      setSectionTab('builder');
      await stageOperationsForHitl(
        `Create Claimable Balance (${act.assetCode})`,
        [
          {
            type: 'createClaimableBalance',
            asset,
            amount: '1',
            claimants: [{ destination: act.walletAddress, predicate: { type: 'unconditional' } }],
          },
        ],
        `Stage a 1 ${act.assetCode} claimable balance lock from ${act.walletAddress} (update recipient & amount before approving).`,
        act.walletAddress,
      );
      return;
    }

    if (act.actionType === 'dex-swap') {
      setAnswers((prev) => ({
        ...prev,
        intent: 'move',
        asset: act.assetCode === 'XLM' ? 'XLM' : `${act.assetCode}:${act.assetIssuer}`,
        speed: 'instant',
      }));
      setSelectedRouteId('instant-swap');
      setSectionTab('builder');
      return;
    }

    if (act.actionType === 'issuer-governance') {
      setRemForm((prev) => ({
        ...prev,
        code: act.assetCode,
        issuer: act.assetIssuer || act.walletAddress,
      }));
      setSectionTab('remediation');
      return;
    }

    if (act.actionType === 'account-merge') {
      setMultiChainModel('stellar');
      setSectionTab('multichain');
    }
  };

  const runRemediationDiagnose = async () => {
    setRemBusy(true);
    setRemError(null);
    try {
      const res = await fetch('/api/stellar/remediate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(remForm),
      });
      const data = await res.json();
      setRemPlan(data);
      if (!data.ok) setRemError(data.error || 'Issuer could not be read');
    } catch (err) {
      setRemError(err instanceof Error ? err.message : 'Remediation request failed');
    } finally {
      setRemBusy(false);
    }
  };

  // Focus selected asset in Signers panel
  const focusedAsset = useMemo(() => {
    const key = answers.asset || 'XLM';
    if (key === 'XLM') return { code: 'XLM', issuer: null };
    const [code, issuer] = key.split(':');
    return { code, issuer };
  }, [answers.asset]);

  const focusedProfile = useMemo(
    () => profiles.find((p) => p.issuer === (focusedAsset.issuer || activeAddress)) || null,
    [profiles, focusedAsset, activeAddress],
  );

  const focusedDeclared = useMemo(
    () => focusedProfile?.declared.find((d) => d.code === focusedAsset.code) || null,
    [focusedProfile, focusedAsset],
  );

  const openTrustlines = (portfolio?.holdings || []).filter((h) => h.issuer);

  const showSection = (id: Exclude<WorkflowSectionTab, 'all'>) =>
    sectionTab === 'all' || sectionTab === id;

  return (
    <div className="mx-auto max-w-6xl space-y-5 px-5 py-10 sm:px-8">
      {/* Header & Integrated Ledger Section Tabs */}
      <section className="space-y-4">
        <div>
          <Eyebrow>Workflow &amp; Account Intelligence</Eyebrow>
          <h1 className="mt-2 font-display text-3xl font-semibold tracking-tight text-white sm:text-4xl">
            Inspect claimables, signer authority, and ranked moves.
          </h1>
          <p className="mt-2 max-w-3xl text-sm leading-relaxed text-white/55">
            Pre-loaded claimable balances across every wallet, per-asset creation limits and reserves, signer threshold
            checks, and automated action ranking — all flowing straight into in-tab XDR signing and Human-in-the-Loop
            approval.
          </p>
        </div>

        {/* Integrated Workspace Filter Tabs */}
        <div
          role="tablist"
          aria-label="Workflow sections"
          className="flex flex-wrap items-center gap-1.5 rounded-xl border border-white/[0.08] bg-white/[0.02] p-1.5"
        >
          {(
            [
              { id: 'all', label: 'All Ledger Tools' },
              { id: 'claimables', label: `Claimable Balances (${totalIncomingClaimablesCount})` },
              { id: 'ranking', label: `Ranked Moves (${smartRanking.actions.filter((a) => a.permitted).length})` },
              { id: 'issuers', label: 'Issuers & Signers' },
              { id: 'builder', label: 'XDR Route Builder' },
              { id: 'multichain', label: 'Multi-Chain Staging' },
              { id: 'remediation', label: 'Remediation' },
            ] as { id: WorkflowSectionTab; label: string }[]
          ).map((t) => {
            const active = sectionTab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setSectionTab(t.id)}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-[#53eabc] text-[#061812] font-semibold'
                    : 'text-white/60 hover:bg-white/[0.05] hover:text-white'
                }`}
              >
                {t.label}
              </button>
            );
          })}
        </div>
      </section>

      {/* Wallet & Secret Loader */}
      <section className="panel p-5">
        <div className="flex flex-wrap items-end gap-3">
          <label className="min-w-[220px] flex-1">
            <Eyebrow>Wallet from the folder ({wallets.filter((w) => w.addresses?.stellar).length})</Eyebrow>
            <select
              aria-label="Wallet from the folder"
              value={selectedWalletId}
              onChange={(e) => {
                setSelectedWalletId(e.target.value);
                setPastedInput('');
              }}
              className="mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white/90"
            >
              <option value="">Paste a secret seed or phrase instead</option>
              {wallets
                .filter((w) => w.addresses?.stellar && hasWalletSecret(w))
                .map((w) => (
                  <option key={w.id} value={w.id}>
                    {w.name}
                  </option>
                ))}
            </select>
          </label>

          <label className="min-w-[240px] flex-1">
            <Eyebrow>Or a Stellar secret key / BIP-39 phrase in this tab</Eyebrow>
            <input
              type="text"
              aria-label="Stellar secret key or BIP-39 phrase"
              value={pastedInput}
              onChange={(e) => {
                setPastedInput(e.target.value);
                setSelectedWalletId('');
              }}
              placeholder="S… secret seed, 64-hex secret, or BIP-39 phrase"
              spellCheck={false}
              className="mono mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white placeholder:text-white/25"
            />
            {/^G[A-Z2-7]{55}$/i.test(pastedInput.trim()) ? (
              <span className="mt-1 block text-[11px] text-amber-300">
                Public addresses are not wallets here — paste an S… secret seed, 64-hex key, or BIP-39 phrase.
              </span>
            ) : null}
          </label>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleGenerateSandboxKey}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-3 text-xs text-white/85 hover:bg-white/10 whitespace-nowrap"
            >
              <Sparkles className="size-3.5 text-[#53eabc]" />
              New Sandbox Keypair
            </button>
            <button
              type="button"
              onClick={() => {
                void refreshPortfolio(activeAddress);
                void fetchBatchClaimablesForWallets(wallets);
              }}
              disabled={loadingPortfolio && !activeAddress}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-3 text-xs text-white/85 hover:bg-white/10 disabled:opacity-40 whitespace-nowrap"
            >
              {loadingPortfolio || batchLoading ? (
                <Loader2 className="size-3.5 animate-spin" />
              ) : (
                <RefreshCw className="size-3.5" />
              )}
              Re-read Horizon
            </button>
          </div>
        </div>

        {activeAddress ? (
          <div className="mt-4 grid gap-3 rounded-xl border border-white/[0.07] bg-black/35 p-3.5 sm:grid-cols-2">
            <div>
              <Eyebrow>Address derived in this tab</Eyebrow>
              <p className="mono mt-1 break-all text-xs text-[#53eabc]">{activeAddress}</p>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <Eyebrow>Signing key status</Eyebrow>
                <p className="mt-1 text-xs text-white/75">
                  {activeSecretHex
                    ? `Secret unlocked in memory (${activeKey?.origin}) — ready to sign`
                    : selectedWallet?.hasSecret
                      ? 'Encrypted at rest on server — click Unlock to Sign or Reveal'
                      : 'Read-only mode — paste an S… seed to sign transactions'}
                </p>
              </div>
              <div className="flex items-center gap-2">
                {!activeSecretHex && selectedWallet?.hasSecret ? (
                  <button
                    type="button"
                    disabled={unlockingWalletId === selectedWallet.id}
                    onClick={() => void ensureSecretUnlocked(selectedWallet)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-[#53eabc]/35 bg-[#53eabc]/10 px-3 py-1.5 text-[11px] font-medium text-[#53eabc] hover:bg-[#53eabc]/20 whitespace-nowrap"
                  >
                    {unlockingWalletId === selectedWallet.id ? (
                      <Loader2 className="size-3 animate-spin" />
                    ) : (
                      <KeyRound className="size-3" />
                    )}
                    Unlock Signer
                  </button>
                ) : null}
                {activeSecretHex || selectedWallet?.hasSecret ? (
                  <button
                    type="button"
                    onClick={() =>
                      onReveal({
                        title: 'Reveal Stellar Secret Seed',
                        label: 'Stellar Secret Seed (S…)',
                        value: activeSecretHex ? encodeStellarSecretSeed(hexToBytes(activeSecretHex)) : '',
                        secondaryLabel: 'Raw 32-byte Seed Hex',
                        secondaryValue: activeSecretHex || undefined,
                        walletId: !activeSecretHex ? selectedWallet?.id : undefined,
                        address: activeAddress,
                      })
                    }
                    className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400/25 bg-amber-400/10 px-3 py-1.5 text-[11px] font-medium text-amber-200 hover:bg-amber-400/20 whitespace-nowrap"
                  >
                    <KeyRound className="size-3" />
                    View Private Key
                  </button>
                ) : null}
              </div>
            </div>
          </div>
        ) : null}
      </section>

      {/* Claimable Balances & Creation Authority Ledger */}
      {showSection('claimables') ? (
        <section className="panel p-5 space-y-5" data-testid="claimable-balances-panel">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <Eyebrow className="text-[#53eabc]">Claimable Balances Ledger &amp; Creation Authority</Eyebrow>
              <h2 className="mt-1 font-display text-xl font-semibold text-white">
                Incoming claimables, asset creation limits, and XLM reserve headroom.
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-white/50">
                Pre-loads claimable balances across every loaded Stellar wallet and checks signer thresholds,
                authorization flags, trustline limits, and the 0.5 XLM per-claimant reserve required to mint claimable
                locks.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <StatusTag tone={claimableAssessment.freeXlmHeadroom >= 0.5 ? 'good' : 'warn'}>
                Free reserve: {claimableAssessment.freeXlmHeadroom.toFixed(2)} XLM
              </StatusTag>
              <StatusTag tone="info">
                Max new claimants: {claimableAssessment.maxNewClaimantsSupported}
              </StatusTag>
            </div>
          </div>

          {/* Per-Wallet Batch Claimables Preloaded Across Portfolio */}
          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <Eyebrow>Incoming Claimables Across All Loaded Wallets ({totalIncomingClaimablesCount})</Eyebrow>
              {batchLoading ? (
                <span className="inline-flex items-center gap-1 text-[11px] text-white/50">
                  <Loader2 className="size-3 animate-spin" /> Syncing Horizon claimables…
                </span>
              ) : null}
            </div>

            {(() => {
              const rows: { address: string; walletName: string; cb: NonNullable<StellarPortfolio['claimables']>[number] }[] = [];
              const seenCb = new Set<string>();
              if (portfolio?.address) {
                const wName = wallets.find((w) => w.addresses?.stellar === portfolio.address)?.name || 'Active Wallet';
                for (const cb of portfolio.claimables || []) {
                  seenCb.add(`${portfolio.address}:${cb.id}`);
                  rows.push({ address: portfolio.address, walletName: wName, cb });
                }
              }
              for (const item of batchClaimables) {
                const wName = wallets.find((w) => w.addresses?.stellar === item.address)?.name || item.address.slice(0, 10);
                for (const cb of item.claimables || []) {
                  const key = `${item.address}:${cb.id}`;
                  if (seenCb.has(key)) continue;
                  seenCb.add(key);
                  rows.push({ address: item.address, walletName: wName, cb });
                }
              }

              if (rows.length === 0) {
                return (
                  <div className="panel-tight px-4 py-4 text-xs text-white/50">
                    No pending incoming claimable balances detected across your loaded Stellar wallets right now.
                  </div>
                );
              }

              return (
                <div className="grid gap-2.5 md:grid-cols-2">
                  {rows.map(({ address, walletName, cb }) => {
                    const parsed = parseClaimableAssetParts(cb.asset);
                    return (
                      <div key={`${address}-${cb.id}`} className="panel-tight flex items-center justify-between gap-3 p-3.5">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-display text-sm font-semibold text-white">
                              {cb.amount} {parsed.code}
                            </span>
                            <StatusTag tone={cb.claimableNow !== false ? 'good' : 'warn'}>
                              {cb.claimableNow !== false ? 'claimable now' : 'time/predicate locked'}
                            </StatusTag>
                            {cb.valueUsd !== null && cb.valueUsd !== undefined ? (
                              <span className="mono text-[11px] text-[#53eabc]">{formatUsdValue(cb.valueUsd)}</span>
                            ) : null}
                          </div>
                          <div className="mono truncate text-[10px] text-white/50">
                            Wallet: {walletName} ({address.slice(0, 8)}…{address.slice(-6)})
                          </div>
                          <div className="mono truncate text-[10px] text-white/35">Balance ID: {cb.id}</div>
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            void stageOperationsForHitl(
                              `Claim ${cb.amount} ${parsed.code}`,
                              [{ type: 'claimClaimableBalance', balanceId: cb.id }],
                              `Claim ${cb.amount} ${parsed.code} (${cb.id}) into ${address}.`,
                              address,
                            )
                          }
                          className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-[#53eabc] px-3 py-1.5 text-[11px] font-semibold text-[#061812] hover:bg-[#6ef0c8]"
                        >
                          <Coins className="size-3" />
                          Stage Claim
                        </button>
                      </div>
                    );
                  })}
                </div>
              );
            })()}
          </div>

          {/* Per-Asset Authority & Creation Limits for Active Wallet */}
          <div className="space-y-2.5 border-t border-white/[0.07] pt-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Eyebrow>
                Can Active Wallet Create Claimables? · Asset-by-Asset Authority &amp; Limits
              </Eyebrow>
              <span className="mono text-[11px] text-white/55">
                Base reserve {claimableAssessment.minimumReserveXlm.toFixed(2)} XLM ({claimableAssessment.subentryCount} subentries) · Weight {claimableAssessment.signerWeight}/{claimableAssessment.medThreshold}
              </span>
            </div>

            {claimableAssessment.perAssetCapabilities.length === 0 ? (
              <p className="text-xs text-white/45">
                Load or fund a Stellar wallet above to evaluate asset trustline limits and claimable-balance creation
                authority.
              </p>
            ) : (
              <div className="overflow-x-auto rounded-xl border border-white/[0.07]">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-white/[0.07] bg-white/[0.02] text-[10px] uppercase tracking-wider text-white/40">
                      <th className="px-3.5 py-2.5 font-medium">Asset</th>
                      <th className="px-3.5 py-2.5 font-medium">Role</th>
                      <th className="px-3.5 py-2.5 font-medium">Spendable Balance</th>
                      <th className="px-3.5 py-2.5 font-medium">Trustline Limit</th>
                      <th className="px-3.5 py-2.5 font-medium">Create Claimable Authority</th>
                      <th className="px-3.5 py-2.5 text-right font-medium">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.05]">
                    {claimableAssessment.perAssetCapabilities.map((cap) => (
                      <tr key={`${cap.code}:${cap.issuer || 'native'}`} className="hover:bg-white/[0.02]">
                        <td className="px-3.5 py-2.5">
                          <div className="font-medium text-white">{cap.code}</div>
                          {cap.issuer ? (
                            <div className="mono text-[10px] text-white/40 truncate max-w-[160px]" title={cap.issuer}>
                              {cap.issuer}
                            </div>
                          ) : null}
                        </td>
                        <td className="px-3.5 py-2.5">
                          <StatusTag tone={cap.role === 'issuer' ? 'info' : 'neutral'}>{cap.role}</StatusTag>
                        </td>
                        <td className="mono px-3.5 py-2.5 text-white/85 tabular-nums">{cap.balance}</td>
                        <td className="mono px-3.5 py-2.5 text-white/60 text-[11px]">{cap.limit}</td>
                        <td className="px-3.5 py-2.5">
                          {cap.canCreateClaimable ? (
                            <StatusTag tone="good">Authorized (0.5 XLM reserve ok)</StatusTag>
                          ) : (
                            <span className="text-[11px] text-amber-200/85">{cap.blockedReason}</span>
                          )}
                        </td>
                        <td className="px-3.5 py-2.5 text-right">
                          <button
                            type="button"
                            disabled={!cap.canCreateClaimable}
                            onClick={() => {
                              setAnswers((prev) => ({
                                ...prev,
                                intent: 'lock',
                                asset: cap.code === 'XLM' ? 'XLM' : `${cap.code}:${cap.issuer}`,
                              }));
                              setSelectedRouteId('claimable');
                              setSectionTab('builder');
                            }}
                            className="rounded border border-[#53eabc]/30 bg-[#53eabc]/10 px-2.5 py-1 text-[11px] font-medium text-[#53eabc] hover:bg-[#53eabc]/20 disabled:opacity-35"
                          >
                            Load Lock Builder →
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      ) : null}

      {/* Highest-Valued Assets & Smart Action Ranking */}
      {showSection('ranking') ? (
        <section className="panel p-5 space-y-4" data-testid="smart-action-ranking">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <Eyebrow className="text-[#53eabc]">Automated Portfolio Priority</Eyebrow>
              <h2 className="mt-1 font-display text-xl font-semibold text-white">
                Highest-valued assets &amp; permitted transactional moves.
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-white/50">
                Automatically ranks claims, DEX swaps, claimable locks, issuer governance, and account sweeps by live USD
                impact and verified signer/issuer authority.
              </p>
            </div>
            {smartRanking.highestAssetSummary ? (
              <div className="rounded-xl border border-[#53eabc]/30 bg-[#53eabc]/[0.06] px-3.5 py-2 text-right">
                <div className="text-[10px] uppercase tracking-wider text-white/50">Top Valued Asset</div>
                <div className="mono text-sm font-semibold text-[#53eabc]">
                  {smartRanking.highestAssetSummary.balance} {smartRanking.highestAssetSummary.code}
                  {smartRanking.highestAssetSummary.estimatedUsd !== null
                    ? ` (${formatUsdValue(smartRanking.highestAssetSummary.estimatedUsd)})`
                    : ''}
                </div>
                <div className="mono text-[10px] text-white/45">{smartRanking.highestAssetSummary.walletName}</div>
              </div>
            ) : null}
          </div>

          {smartRanking.actions.length === 0 ? (
            <div className="panel-tight px-4 py-4 text-xs text-white/50">
              Load or fund at least one Stellar wallet to rank permitted high-value moves automatically.
            </div>
          ) : (
            <div className="space-y-2">
              {smartRanking.actions.slice(0, 8).map((act, idx) => (
                <div
                  key={act.id}
                  className="panel-tight flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="mono text-[11px] text-white/35">#{String(idx + 1).padStart(2, '0')}</span>
                      <TrendingUp className="size-3.5 text-[#53eabc]" />
                      <span className="text-xs font-semibold text-white">{act.title}</span>
                      <StatusTag tone={act.role === 'issuer' ? 'info' : 'neutral'}>{act.role}</StatusTag>
                      <StatusTag tone={act.permitted ? 'good' : 'warn'}>
                        {act.permitted ? 'permitted' : 'threshold gated'}
                      </StatusTag>
                      {act.estimatedUsd !== null ? (
                        <span className="mono text-xs font-medium text-[#53eabc]">
                          {formatUsdValue(act.estimatedUsd)}
                        </span>
                      ) : null}
                    </div>
                    <div className="text-[11px] text-white/55">
                      {act.walletName} · {act.authoritySummary} — {act.reason}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={!act.permitted}
                    onClick={() => void handleExecuteRankedAction(act)}
                    className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-[#53eabc] px-3 py-1.5 text-[11px] font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-35"
                  >
                    Stage Move
                    <ArrowRight className="size-3" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      ) : null}

      {/* Asset Issuers & Signers (2-column grid) */}
      {showSection('issuers') ? (
        <>
          <section className="grid gap-4 lg:grid-cols-2">
            {/* Asset Issuers */}
            <div className="panel p-5">
              <div className="flex items-center justify-between gap-2">
                <Eyebrow>Asset Issuers</Eyebrow>
                <StatusTag tone="neutral">{assetList.length} assets</StatusTag>
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-white/45">
                Official minting wallet for each asset touched by this account and live{' '}
                <span className="mono">stellar.toml</span> verification.
              </p>
              <div className="mt-3 space-y-2">
                {assetList.length === 0 ? (
                  <p className="py-4 text-xs text-white/40">No issued assets detected on this account yet.</p>
                ) : (
                  assetList.map((item) => {
                    const prof = profiles.find((p) => p.issuer === item.issuer);
                    const decl = prof?.declared.find((d) => d.code === item.code);
                    return (
                      <div key={`${item.code}:${item.issuer}`} className="panel-tight p-3">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-display text-sm font-semibold text-white">{item.code}</span>
                          <div className="flex items-center gap-1.5">
                            <StatusTag tone={decl?.declared ? 'good' : prof?.tomlOk ? 'warn' : 'bad'}>
                              {decl?.declared ? 'in toml' : prof?.tomlOk ? 'missing from toml' : 'no toml'}
                            </StatusTag>
                            {decl?.anchored ? <StatusTag tone="info">anchored</StatusTag> : null}
                          </div>
                        </div>
                        <div className="mt-1.5 text-[10px] uppercase tracking-wider text-white/35">Minter wallet</div>
                        <div className="mono break-all text-[11px] text-white/75">{item.issuer}</div>
                        <div className="mt-1.5 text-[10px] uppercase tracking-wider text-white/35">Home domain</div>
                        <div className="mono break-all text-[11px] text-white/60">
                          {prof?.homeDomain || '— none published —'}
                        </div>
                        {prof?.tomlUrl ? (
                          <a
                            href={prof.tomlUrl}
                            target="_blank"
                            rel="noreferrer"
                            className="mono mt-1 block break-all text-[10px] text-[#53eabc]/80 underline"
                          >
                            {prof.tomlUrl}
                          </a>
                        ) : null}
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            {/* Signers & TOML Fields */}
            <div className="panel p-5">
              <div className="flex items-center justify-between gap-2">
                <Eyebrow>Signers & Registry Fields</Eyebrow>
                <StatusTag tone={focusedProfile?.signers?.length ? 'good' : 'neutral'}>
                  {focusedProfile?.signers?.length ? `${focusedProfile.signers.length} keys` : 'native / no issuer'}
                </StatusTag>
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-white/45">
                {focusedAsset.code}
                {focusedAsset.issuer
                  ? ` · issued by ${focusedAsset.issuer.slice(0, 12)}…`
                  : ' is the native asset — minted by the ledger itself.'}
              </p>

              <div className="mt-3 grid gap-2.5 sm:grid-cols-2">
                <div className="panel-tight p-3 space-y-1.5">
                  <div>
                    <div className="text-[10px] uppercase tracking-wider text-white/35">Asset symbol</div>
                    <div className="font-display text-sm font-semibold text-white">{focusedAsset.code}</div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase tracking-wider text-white/35">Asset domain</div>
                    <div className="mono break-all text-[11px] text-white/65">{focusedProfile?.homeDomain || '—'}</div>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase tracking-wider text-white/35">Minting wallet</div>
                    <div className="mono break-all text-[10px] text-white/65">{focusedAsset.issuer || 'the ledger'}</div>
                  </div>
                </div>

                <div className="panel-tight p-3">
                  <div className="text-[10px] uppercase tracking-wider text-white/35 mb-1.5">
                    TOML fields wallets require
                  </div>
                  <div className="space-y-1">
                    {['code', 'issuer', 'display_decimals', 'name', 'desc', 'is_asset_anchored', 'anchored_asset', 'image'].map(
                      (field) => {
                        const missing = !focusedDeclared || focusedDeclared.missing.includes(field);
                        return (
                          <div key={field} className="flex items-center justify-between text-[11px]">
                            <span className="mono text-white/60">{field}</span>
                            <span className={missing ? 'text-rose-300' : 'text-emerald-300'}>
                              {missing ? 'missing' : 'present'}
                            </span>
                          </div>
                        );
                      },
                    )}
                  </div>
                </div>
              </div>
            </div>
          </section>

          {/* Trustlines & Account Authority (2-column grid) */}
          <section className="grid gap-4 lg:grid-cols-2">
            {/* Trustlines */}
            <div className="panel p-5">
              <div className="flex items-center justify-between gap-2">
                <Eyebrow>Trustlines</Eyebrow>
                <StatusTag tone="neutral">{openTrustlines.length} open</StatusTag>
              </div>
              <p className="mt-1.5 text-xs text-white/45">
                Every non-XLM asset requires an open trustline. Closing a zero-balance trustline reclaims its base reserve.
              </p>

              <div className="mt-3 space-y-1.5">
                {openTrustlines.length === 0 ? (
                  <p className="py-2 text-xs text-white/40">No trustlines open on this account.</p>
                ) : (
                  openTrustlines.map((tl) => {
                    const isZero = Number(tl.balance) === 0;
                    return (
                      <div key={tl.asset} className="panel-tight flex items-center justify-between gap-3 p-2.5">
                        <div className="min-w-0">
                          <div className="font-display text-xs font-semibold text-white">{tl.code}</div>
                          <div className="mono truncate text-[10px] text-white/40">{tl.issuer}</div>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <span className="mono text-xs text-white/85">{tl.balance}</span>
                          <button
                            type="button"
                            disabled={!isZero || (!activeSecretHex && !selectedWallet?.hasSecret)}
                            onClick={() =>
                              void stageOperationsForHitl(
                                `Close ${tl.code} Trustline`,
                                [{ type: 'changeTrust', asset: { type: 'credit', code: tl.code, issuer: tl.issuer! }, limit: '0' }],
                                `Remove the zero-balance trustline for ${tl.code} (${tl.issuer}) and reclaim base reserve.`,
                              )
                            }
                            className="rounded border border-white/15 px-2 py-1 text-[11px] text-white/80 hover:bg-white/10 disabled:opacity-35"
                          >
                            Close
                          </button>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>

              <div className="mt-3 rounded-xl border border-white/[0.07] bg-black/30 p-3">
                <Eyebrow>Open a trustline</Eyebrow>
                <div className="mt-2 grid gap-2 sm:grid-cols-3">
                  <input
                    type="text"
                    value={newTrustCode}
                    onChange={(e) => setNewTrustCode(e.target.value.toUpperCase())}
                    placeholder="Code (e.g. USDC)"
                    className="mono h-8 rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
                  />
                  <input
                    type="text"
                    value={newTrustIssuer}
                    onChange={(e) => setNewTrustIssuer(e.target.value)}
                    placeholder="Issuer G…"
                    className="mono h-8 rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white sm:col-span-2"
                  />
                  <input
                    type="text"
                    value={newTrustLimit}
                    onChange={(e) => setNewTrustLimit(e.target.value)}
                    placeholder="Limit (blank = max)"
                    className="mono h-8 rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white sm:col-span-2"
                  />
                  <button
                    type="button"
                    disabled={!newTrustCode || !newTrustIssuer}
                    onClick={() =>
                      void stageOperationsForHitl(
                        `Open ${newTrustCode} Trustline`,
                        [
                          {
                            type: 'changeTrust',
                            asset: { type: 'credit', code: newTrustCode, issuer: newTrustIssuer },
                            limit: newTrustLimit || undefined,
                          },
                        ],
                        `Open a trustline on ${activeAddress} for ${newTrustCode} issued by ${newTrustIssuer}.`,
                      )
                    }
                    className="h-8 rounded-lg bg-[#53eabc] px-3 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-40"
                  >
                    Stage Trustline
                  </button>
                </div>
              </div>
            </div>

            {/* Account Authority */}
            <div className="panel p-5">
              <div className="flex items-center justify-between gap-2">
                <Eyebrow>Account Authority & Thresholds</Eyebrow>
                <StatusTag tone={portfolio?.exists ? (authority.canMedium ? 'good' : 'warn') : 'neutral'}>
                  {portfolio?.exists ? `Weight ${authority.weight} / Med ${authority.thresholds.medium}` : 'Unfunded'}
                </StatusTag>
              </div>

              <div className="mt-3 grid grid-cols-4 gap-2 text-center">
                {[
                  { label: 'Master', val: authority.masterWeight },
                  { label: 'Low', val: authority.thresholds.low },
                  { label: 'Medium', val: authority.thresholds.medium },
                  { label: 'High', val: authority.thresholds.high },
                ].map((t) => (
                  <div key={t.label} className="rounded-lg border border-white/[0.07] bg-black/30 py-2">
                    <div className="mono text-sm font-semibold text-white">{t.val}</div>
                    <div className="text-[10px] uppercase tracking-wider text-white/40">{t.label}</div>
                  </div>
                ))}
              </div>

              <div className="mt-3 space-y-1.5">
                <Eyebrow>Signers ({authority.signers.length})</Eyebrow>
                {authority.signers.length === 0 ? (
                  <p className="text-xs text-white/40">No ledger signers loaded (fund account or select an active mainnet account).</p>
                ) : (
                  authority.signers.map((s) => (
                    <div key={s.key} className="panel-tight flex items-center justify-between gap-2 px-3 py-2">
                      <span className="mono truncate text-[11px] text-white/75">{s.key}</span>
                      <span className="mono shrink-0 text-xs text-[#53eabc]">weight {s.weight}</span>
                    </div>
                  ))
                )}
              </div>

              <div className="mt-4 grid grid-cols-2 gap-2 border-t border-white/[0.07] pt-3 text-xs">
                <div>
                  <span className="text-white/45">Claimable balances:</span>{' '}
                  <span className="mono text-white">{portfolio?.claimables.length || 0}</span>
                </div>
                <div>
                  <span className="text-white/45">Open DEX offers:</span>{' '}
                  <span className="mono text-white">{portfolio?.offers.length || 0}</span>
                </div>
              </div>
            </div>
          </section>
        </>
      ) : null}

      {/* Guided Questions, Routes & XDR Builder */}
      {showSection('builder') ? (
        <>
          <section className="panel p-5">
            <Eyebrow>Four Questions</Eyebrow>
            <h2 className="mt-1 font-display text-lg font-semibold text-white">
              Narrow the Stellar ledger down to the exact route that fits.
            </h2>
            <div className="mt-4 grid gap-4 md:grid-cols-2 lg:grid-cols-4">
              {questions.map((q) => (
                <div key={q.id} className="space-y-2">
                  <div className="text-xs font-medium text-white/85">{q.prompt}</div>
                  <div className="space-y-1.5">
                    {q.options.map((opt) => {
                      const selected = answers[q.id] === opt.id;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          onClick={() => setAnswers((prev) => ({ ...prev, [q.id]: opt.id }))}
                          className={`flex w-full items-start justify-between gap-2 rounded-lg border px-3 py-2 text-left transition-colors ${
                            selected
                              ? 'border-[#53eabc]/60 bg-[#53eabc]/10 text-white'
                              : 'border-white/[0.08] bg-black/30 text-white/65 hover:border-white/20 hover:text-white'
                          }`}
                        >
                          <div className="min-w-0">
                            <div className="text-xs font-medium">{opt.label}</div>
                            {opt.detail ? <div className="mono truncate text-[10px] text-white/40">{opt.detail}</div> : null}
                          </div>
                          <span
                            className={`mt-1 size-2 shrink-0 rounded-full border ${
                              selected ? 'border-[#53eabc] bg-[#53eabc]' : 'border-white/30'
                            }`}
                          />
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          </section>

          <section className="panel p-5">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <Eyebrow>Every route this network genuinely supports</Eyebrow>
              <span className="mono text-[11px] text-white/40">
                {routes.length} routes · gated by account signer weight
              </span>
            </div>

            <div className="mt-4 grid gap-3 lg:grid-cols-2">
              {routes.map((route) => {
                const isSelected = activeRoute?.id === route.id;
                return (
                  <div
                    key={route.id}
                    className={`rounded-xl border p-4 transition-colors ${
                      isSelected ? 'border-[#53eabc]/45 bg-[#53eabc]/[0.05]' : 'border-white/[0.08] bg-black/25'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <h3 className="font-display text-sm font-semibold text-white">{route.title}</h3>
                      <div className="flex shrink-0 items-center gap-1.5">
                        {route.recommended ? <StatusTag tone="good">matches answers</StatusTag> : null}
                        <StatusTag tone={route.blocked ? 'bad' : 'neutral'}>
                          {route.blocked ? 'blocked' : 'ready'}
                        </StatusTag>
                      </div>
                    </div>
                    <p className="mt-1.5 text-xs leading-relaxed text-white/55">{route.summary}</p>
                    <ol className="mt-2.5 space-y-0.5">
                      {route.steps.map((s, idx) => (
                        <li key={idx} className="mono text-[11px] text-white/50">
                          {String(idx + 1).padStart(2, '0')} · {s}
                        </li>
                      ))}
                    </ol>
                    {route.note ? (
                      <p className="mt-2 rounded-lg border border-amber-400/20 bg-amber-400/[0.06] px-2.5 py-1.5 text-[11px] text-amber-200/85">
                        {route.note}
                      </p>
                    ) : null}

                    <div className="mt-3 flex items-center justify-between gap-2">
                      {route.blocked ? (
                        <span className="text-[11px] text-rose-300/90">{route.blocked}</span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-[11px] text-emerald-300/85">
                          <CheckCircle2 className="size-3.5" />
                          weight meets threshold {route.threshold}
                        </span>
                      )}
                      <button
                        type="button"
                        onClick={() => setSelectedRouteId(route.id)}
                        className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-white/15 bg-white/[0.05] px-2.5 py-1.5 text-xs font-medium text-white hover:bg-white/10"
                      >
                        {isSelected ? 'In builder' : 'Load into builder'}
                        <ArrowRight className="size-3" />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          {activeKey?.addresses ? (
            <section className="panel p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Eyebrow>Equivalent Ed25519 Addresses for Loaded Key</Eyebrow>
                <select
                  aria-label="Select derived network address"
                  value={selectedCrossChain}
                  onChange={(e) => setSelectedCrossChain(e.target.value)}
                  className="mono h-8 rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
                >
                  {Object.keys(activeKey.addresses).map((net) => (
                    <option key={net} value={net}>
                      {net}
                    </option>
                  ))}
                </select>
              </div>
              <div className="mono mt-2.5 break-all rounded-lg border border-white/[0.06] bg-black/35 px-3 py-2 text-xs text-[#53eabc]">
                {activeKey.addresses[selectedCrossChain] || '—'}
              </div>
            </section>
          ) : null}

          {activeRoute && builderParams ? (
            <section className="panel p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <Eyebrow>Stellar Transaction Builder</Eyebrow>
                  <h2 className="mt-1 font-display text-xl font-semibold text-white">{activeRoute.title}</h2>
                </div>
                <div className="flex items-center gap-2">
                  <StatusTag tone={activeSecretHex || selectedWallet?.hasSecret ? 'good' : 'warn'}>
                    {activeSecretHex
                      ? 'key unlocked in tab'
                      : selectedWallet?.hasSecret
                        ? 'encrypted key (auto-unlocks on sign)'
                        : 'read-only (no secret)'}
                  </StatusTag>
                  {preflight ? (
                    <StatusTag tone={preflight.ok ? 'good' : 'bad'}>
                      {preflight.ok ? 'ledger preflight ok' : 'preflight blocked'}
                    </StatusTag>
                  ) : null}
                </div>
              </div>

              <div className="mt-4 grid gap-5 lg:grid-cols-[1.15fr_1fr]">
                <div className="space-y-3">
                  <div>
                    <Eyebrow>Operation List</Eyebrow>
                    <div className="mt-2 space-y-1.5">
                      {builderOps.map((op, i) => (
                        <div key={i} className="panel-tight flex items-center justify-between gap-2 px-3 py-2">
                          <span className="mono text-xs text-white/80">
                            {String(i + 1).padStart(2, '0')} · {formatOperationSummary(op)}
                          </span>
                          <span className="mono text-[10px] text-white/40">{op.type}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="grid gap-3 sm:grid-cols-2">
                    <label className="block sm:col-span-2">
                      <Eyebrow>Destination / Recipient</Eyebrow>
                      <input
                        type="text"
                        value={builderParams.destination}
                        onChange={(e) => setBuilderParams({ ...builderParams, destination: e.target.value })}
                        placeholder="G…"
                        className="mono mt-1 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
                      />
                    </label>

                    <label className="block">
                      <Eyebrow>{activeRoute.id === 'instant-swap' ? 'Send Max' : 'Amount'}</Eyebrow>
                      <input
                        type="text"
                        value={activeRoute.id === 'instant-swap' ? builderParams.sendMax : builderParams.amount}
                        onChange={(e) =>
                          activeRoute.id === 'instant-swap'
                            ? setBuilderParams({ ...builderParams, sendMax: e.target.value })
                            : setBuilderParams({ ...builderParams, amount: e.target.value })
                        }
                        className="mono mt-1 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
                      />
                    </label>

                    <label className="block">
                      <Eyebrow>
                        {activeRoute.id === 'instant-swap'
                          ? 'Dest Min (XLM)'
                          : activeRoute.id === 'resting-offer'
                            ? 'Price (XLM)'
                            : 'Asset'}
                      </Eyebrow>
                      {activeRoute.id === 'instant-swap' || activeRoute.id === 'resting-offer' ? (
                        <input
                          type="text"
                          value={activeRoute.id === 'instant-swap' ? builderParams.destAmount : builderParams.price}
                          onChange={(e) =>
                            activeRoute.id === 'instant-swap'
                              ? setBuilderParams({ ...builderParams, destAmount: e.target.value })
                              : setBuilderParams({ ...builderParams, price: e.target.value })
                          }
                          className="mono mt-1 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
                        />
                      ) : (
                        <input
                          type="text"
                          value={builderParams.assetKey}
                          onChange={(e) => setBuilderParams({ ...builderParams, assetKey: e.target.value })}
                          className="mono mt-1 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
                        />
                      )}
                    </label>
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5 pt-2">
                    <button
                      type="button"
                      onClick={runPreflight}
                      disabled={preflightBusy || !activeAddress}
                      className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.05] px-3.5 text-xs font-medium text-white hover:bg-white/10 disabled:opacity-40"
                    >
                      {preflightBusy ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
                      Read the ledger
                    </button>

                    <button
                      type="button"
                      disabled={!activeAddress || !builderOps.length}
                      onClick={() =>
                        void stageOperationsForHitl(
                          `${activeRoute.title} (${builderOps.length} op)`,
                          builderOps,
                          `Execute "${activeRoute.title}" from ${activeAddress}: ${builderOps.map(formatOperationSummary).join(', ')}.`,
                        )
                      }
                      className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-[#53eabc] px-4 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-40"
                    >
                      <ShieldCheck className="size-3.5" />
                      Stage &amp; Approve Transaction
                    </button>
                  </div>
                </div>

                {/* XDR & Preflight Inspector */}
                <div className="space-y-3 rounded-xl border border-white/[0.07] bg-black/35 p-4">
                  <Eyebrow>XDR Envelope &amp; Ledger Preflight</Eyebrow>
                  {preflight ? (
                    <div className="space-y-1.5 text-xs">
                      <div className="mono text-white/75">
                        Sequence: {preflight.source?.sequence} · Base fee: {preflight.network?.baseFee} stroops
                      </div>
                      {preflight.errors?.length ? (
                        <div className="rounded-lg border border-rose-400/25 bg-rose-400/10 p-2.5 text-[11px] text-rose-200">
                          {preflight.errors.join(' · ')}
                        </div>
                      ) : null}
                    </div>
                  ) : (
                    <p className="text-xs text-white/45">
                      Click &ldquo;Read the ledger&rdquo; to fetch live sequence &amp; base fee and sign an XDR envelope in this tab.
                    </p>
                  )}

                  {signedPreview ? (
                    <div>
                      <div className="text-[10px] uppercase tracking-wider text-white/40">Signed Envelope (Base64 XDR)</div>
                      <pre className="mono mt-1 max-h-36 overflow-auto break-all whitespace-pre-wrap rounded-lg border border-white/10 bg-black/50 p-2.5 text-[10px] text-[#53eabc]/90">
                        {signedPreview.xdr}
                      </pre>
                      <div className="mono mt-1.5 break-all text-[10px] text-white/45">Tx Hash: {signedPreview.hash}</div>
                    </div>
                  ) : null}
                </div>
              </div>
            </section>
          ) : null}
        </>
      ) : null}

      {/* Context-Aware Multi-Chain Tx Staging */}
      {showSection('multichain') ? (
        <MultiChainTxStaging
          initialChainModel={multiChainModel}
          initialAddress={activeAddress}
          onStageConfirm={(staged) =>
            onStageTx(staged, async (simulateOnly) => {
              const runRecord: TxRunRecord = {
                id: `run-${Date.now()}`,
                label: staged.title,
                kind: 'single',
                process: 'multi-chain-staging',
                status: simulateOnly ? 'simulated' : 'staged',
                network: staged.chain,
                source: staged.signer,
                signerAddress: staged.signer,
                operations: [staged.humanSummary],
                startedAt: new Date().toISOString(),
                endedAt: new Date().toISOString(),
                steps: [
                  { name: 'Sync live network state', status: 'ok', detail: staged.chain, at: new Date().toISOString() },
                  { name: 'HITL Human Verification', status: 'ok', detail: simulateOnly ? 'Dry-run verified' : 'Staged payload verified', at: new Date().toISOString() },
                ],
              };
              await fetch('/api/tx-runs', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(runRecord),
              });
              setTxRuns((prev) => [runRecord, ...prev]);
              return { ok: true };
            })
          }
        />
      ) : null}

      {/* Workflow Run Log */}
      {sectionTab === 'all' ? (
        <section className="panel p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <Eyebrow>Workflow Run Log</Eyebrow>
              <p className="mt-1 text-xs text-white/45">
                Every submission, dry-run, or staged payload recorded with ledger preflight and outcome.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <StatusTag tone="neutral">{txRuns.length} run(s)</StatusTag>
              <button
                type="button"
                onClick={() => setShowAllSteps((v) => !v)}
                className="rounded-lg border border-white/12 px-3 py-1.5 text-xs text-white/75 hover:bg-white/[0.05]"
              >
                {showAllSteps ? 'Hide steps' : 'Show all steps'}
              </button>
            </div>
          </div>

          <div className="mt-3 space-y-2">
            {txRuns.length === 0 ? (
              <p className="py-4 text-xs text-white/40">No workflow runs recorded yet.</p>
            ) : (
              txRuns.slice(0, 10).map((run) => {
                const open = showAllSteps || !!expandedRunIds[run.id];
                return (
                  <div key={run.id} className="rounded-xl border border-white/[0.07] bg-black/30">
                    <div className="flex flex-wrap items-center gap-2 px-3.5 py-2.5">
                      <StatusTag
                        tone={
                          run.status === 'landed'
                            ? 'good'
                            : run.status === 'refused'
                              ? 'bad'
                              : run.status === 'simulated' || run.status === 'staged'
                                ? 'info'
                                : 'warn'
                        }
                      >
                        {run.status}
                      </StatusTag>
                      <span className="text-xs font-medium text-white/90">{run.label}</span>
                      <span className="mono text-[11px] text-white/40">
                        {run.kind} · {run.opCount || run.operations?.length || 1} op
                      </span>
                      <button
                        type="button"
                        onClick={() => setExpandedRunIds((prev) => ({ ...prev, [run.id]: !prev[run.id] }))}
                        className="ml-auto inline-flex items-center gap-1 text-xs text-white/55 hover:text-white"
                      >
                        {open ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
                        Steps
                      </button>
                    </div>

                    {open && run.steps?.length ? (
                      <ol className="space-y-1 border-t border-white/[0.06] px-3.5 py-2.5">
                        {run.steps.map((st, idx) => (
                          <li key={idx} className="flex flex-wrap items-baseline gap-3 text-[11px]">
                            <span className="mono text-white/30">{String(idx + 1).padStart(2, '0')}</span>
                            <span className="w-40 text-white/80">{st.name}</span>
                            <span className="mono flex-1 break-all text-white/50">{st.detail}</span>
                          </li>
                        ))}
                      </ol>
                    ) : null}
                  </div>
                );
              })
            )}
          </div>
        </section>
      ) : null}

      {/* Asset Recognition Remediation */}
      {showSection('remediation') ? (
        <section className="panel p-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <Eyebrow>Remediation</Eyebrow>
              <h2 className="mt-1 font-display text-xl font-semibold text-white">
                Repair an asset the network has not recognised.
              </h2>
              <p className="mt-1 max-w-2xl text-xs leading-relaxed text-white/50">
                Checks the issuer&apos;s <span className="mono">home_domain</span> on Horizon, live{' '}
                <span className="mono">/.well-known/stellar.toml</span>, and{' '}
                <span className="mono">[[CURRENCIES]]</span> entry, and generates the exact TOML block and{' '}
                <span className="mono">setOptions</span> repair transaction.
              </p>
            </div>
            <button
              type="button"
              onClick={() =>
                setRemForm({
                  code: 'USDC',
                  issuer: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
                  domain: 'circle.com',
                  txHash: '',
                })
              }
              className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-3 py-1.5 text-xs text-white/80 hover:bg-white/10"
            >
              <Wrench className="size-3.5" />
              Use the USDC reference
            </button>
          </div>

          <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <label className="block">
              <Eyebrow>Asset Code</Eyebrow>
              <input
                type="text"
                value={remForm.code}
                onChange={(e) => setRemForm({ ...remForm, code: e.target.value.toUpperCase() })}
                placeholder="USDC"
                className="mono mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
              />
            </label>
            <label className="block">
              <Eyebrow>Issuer Address (G…)</Eyebrow>
              <input
                type="text"
                value={remForm.issuer}
                onChange={(e) => setRemForm({ ...remForm, issuer: e.target.value })}
                placeholder="GA5ZSE…"
                className="mono mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
              />
            </label>
            <label className="block">
              <Eyebrow>Domain (optional override)</Eyebrow>
              <input
                type="text"
                value={remForm.domain}
                onChange={(e) => setRemForm({ ...remForm, domain: e.target.value })}
                placeholder="circle.com"
                className="mono mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
              />
            </label>
            <div className="flex items-end">
              <button
                type="button"
                disabled={remBusy || !remForm.code || !remForm.issuer}
                onClick={runRemediationDiagnose}
                className="inline-flex h-9 w-full items-center justify-center gap-1.5 rounded-lg bg-[#53eabc] px-4 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] disabled:opacity-40"
              >
                {remBusy ? <Loader2 className="size-3.5 animate-spin" /> : null}
                Inspect Issuer &amp; TOML
              </button>
            </div>
          </div>

          {remError ? <p className="mt-3 text-xs text-rose-300">{remError}</p> : null}

          {remPlan && remPlan.ok ? (
            <div className="mt-4 grid gap-4 lg:grid-cols-2">
              <div className="space-y-2 rounded-xl border border-white/[0.07] bg-black/35 p-4">
                <div className="flex items-center justify-between">
                  <Eyebrow>Registry Verification Checks</Eyebrow>
                  <StatusTag tone={remPlan.verdict === 'recognised' ? 'good' : 'warn'}>
                    {String(remPlan.verdict)}
                  </StatusTag>
                </div>
                {((remPlan.checks as { id: string; label: string; detail: string; status: string }[]) || []).map((c) => (
                  <div key={c.id} className="flex items-center justify-between gap-2 border-b border-white/[0.05] py-2 text-xs">
                    <div>
                      <div className="text-white/85">{c.label}</div>
                      <div className="mono text-[10px] text-white/45">{c.detail}</div>
                    </div>
                    <StatusTag tone={c.status === 'ok' ? 'good' : 'bad'}>{c.status}</StatusTag>
                  </div>
                ))}
                <p className="pt-1 text-xs text-white/55">{String(remPlan.guidance || '')}</p>
              </div>

              <div className="space-y-2 rounded-xl border border-white/[0.07] bg-black/35 p-4">
                <div className="flex items-center justify-between gap-2">
                  <Eyebrow>Entry for /.well-known/stellar.toml</Eyebrow>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard.writeText(String(remPlan.tomlDocument || ''));
                        setCopiedToml(true);
                        setTimeout(() => setCopiedToml(false), 1500);
                      }}
                      className="inline-flex items-center gap-1 text-xs text-white/65 hover:text-white"
                    >
                      {copiedToml ? <Check className="size-3 text-[#53eabc]" /> : <Copy className="size-3" />}
                      {copiedToml ? 'Copied' : 'Copy full file'}
                    </button>
                    <button
                      type="button"
                      onClick={() => downloadTextFile('stellar.toml', String(remPlan.tomlDocument || ''))}
                      className="inline-flex items-center gap-1 text-xs text-white/65 hover:text-white"
                    >
                      <Download className="size-3" />
                      Download
                    </button>
                  </div>
                </div>
                <pre className="mono max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-white/[0.06] bg-black/50 p-3 text-[10px] leading-relaxed text-white/75">
                  {String(remPlan.tomlBlock || '')}
                </pre>
              </div>
            </div>
          ) : null}
        </section>
      ) : null}
    </div>
  );
}
