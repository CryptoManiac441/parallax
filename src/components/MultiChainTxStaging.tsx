import React, { useEffect, useState } from 'react';
import { Loader2, RefreshCw, ShieldCheck } from 'lucide-react';
import { Eyebrow } from './Layout';
import type { StagedConfirmation } from './ApproveTxModal';
import { NETWORK_REGISTRY } from '../lib/networks';
import { NETWORK_CONTROLLER_EVM_IDS } from '../lib/rpcFailover';

export type ChainModelType = 'bitcoin' | 'evm' | 'xrpl' | 'stellar' | 'solana' | 'cosmos';

interface GasTierFee {
  maxFeePerGas: number;
  maxPriorityFeePerGas: number;
}

interface EvmGasResponse {
  ok: boolean;
  source?: string;
  estimatedBaseFee?: number;
  tiers?: {
    low: GasTierFee;
    medium: GasTierFee;
    high: GasTierFee;
  };
}

const CONTROLLER_EVM_OPTIONS = NETWORK_CONTROLLER_EVM_IDS.map((id) => {
  const def = NETWORK_REGISTRY.find((n) => n.id === id);
  return { id, name: def?.name || id, chainId: def?.chainId };
});

const COSMOS_CHAIN_OPTIONS = [
  { id: 'injective', name: 'Injective (inj1…)', denom: 'inj' },
  { id: 'dymension', name: 'Dymension (dym1…)', denom: 'adym' },
  { id: 'zetachain', name: 'ZetaChain Cosmos (zeta1…)', denom: 'azeta' },
];

const TEMPLATE_OPTIONS: Record<ChainModelType, { id: string; label: string }[]> = {
  bitcoin: [
    { id: 'standard-transfer', label: 'Standard UTXO Transfer' },
    { id: 'utxo-consolidation', label: 'UTXO Consolidation (Sweep)' },
  ],
  evm: [
    { id: 'native-transfer', label: 'Native Asset Transfer' },
    { id: 'erc20-transfer', label: 'ERC-20 Token Transfer' },
    { id: 'erc20-approve', label: 'Token Approval (approve)' },
    { id: 'erc20-swap', label: 'DEX Swap / Bridge Routing' },
  ],
  solana: [
    { id: 'sol-transfer', label: 'SOL SystemProgram Transfer' },
    { id: 'spl-transfer', label: 'SPL Token Transfer' },
  ],
  cosmos: [
    { id: 'bank-send', label: 'Cosmos MsgSend' },
    { id: 'delegate', label: 'Staking MsgDelegate' },
  ],
  xrpl: [
    { id: 'payment', label: 'XRPL Payment' },
    { id: 'trustset', label: 'Trust Line (TrustSet)' },
  ],
  stellar: [
    { id: 'payment', label: 'Stellar Payment' },
    { id: 'changeTrust', label: 'Change Trust (changeTrust)' },
    { id: 'accountMerge', label: 'Account Merge' },
  ],
};

function decimalUnitsToBaseUnits(amountStr: string, decimals: number): bigint {
  const clean = (amountStr || '0').trim();
  if (!/^\d*(?:\.\d*)?$/.test(clean) || clean === '' || clean === '.') return 0n;
  const [wholeRaw, fracRaw = ''] = clean.split('.');
  const dec = Math.max(0, Math.min(18, Math.floor(decimals)));
  const fracPadded = (fracRaw + '0'.repeat(dec)).slice(0, dec);
  const combined = `${wholeRaw || '0'}${fracPadded}`.replace(/^0+/, '') || '0';
  return BigInt(combined);
}

function pad32Bytes(hexNoPrefix: string): string {
  return hexNoPrefix.replace(/^0x/i, '').toLowerCase().padStart(64, '0').slice(-64);
}

function encodeErc20Calldata(fn: 'transfer' | 'approve', addr: string, amountUnits: string, decimals = 6): string {
  const selector = fn === 'transfer' ? '0xa9059cbb' : '0x095ea7b3';
  const cleanAddr = pad32Bytes(addr || '0');
  const rawVal = decimalUnitsToBaseUnits(amountUnits || '1', decimals).toString(16).padStart(64, '0');
  return `${selector}${cleanAddr}${rawVal}`;
}

function encodeErc20SwapCalldata(params: {
  amountIn: string;
  decimals: number;
  slippagePct: string;
  tokenIn: string;
  tokenOut: string;
  recipient: string;
  deadline: number;
}): string {
  // swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin, address[] path, address to, uint256 deadline)
  const amtIn = decimalUnitsToBaseUnits(params.amountIn || '1', params.decimals);
  const slipBps = BigInt(Math.min(5000, Math.max(0, Math.round(Number(params.slippagePct || '0.5') * 100))));
  const amtOutMin = (amtIn * BigInt(10000 - Number(slipBps))) / 10000n;
  const headOffset = (5n * 32n).toString(16).padStart(64, '0'); // 0xa0
  const toWord = pad32Bytes(params.recipient || '0');
  const deadlineWord = BigInt(Math.max(0, Math.floor(params.deadline))).toString(16).padStart(64, '0');
  const pathLenWord = (2n).toString(16).padStart(64, '0');
  const tokenInWord = pad32Bytes(params.tokenIn || '0');
  const tokenOutWord = pad32Bytes(params.tokenOut || '0');
  return (
    '0x38ed1739' +
    amtIn.toString(16).padStart(64, '0') +
    amtOutMin.toString(16).padStart(64, '0') +
    headOffset +
    toWord +
    deadlineWord +
    pathLenWord +
    tokenInWord +
    tokenOutWord
  );
}

export function MultiChainTxStaging({
  initialChainModel = 'evm',
  initialAddress = '',
  initialTemplate,
  defaultDestination,
  defaultAmount,
  onStageConfirm,
}: {
  initialChainModel?: ChainModelType;
  initialAddress?: string;
  initialTemplate?: string;
  defaultDestination?: string;
  defaultAmount?: string;
  onStageConfirm: (staged: StagedConfirmation) => void;
}) {
  const [chainModel, setChainModel] = useState<ChainModelType>(initialChainModel);
  const [evmChainId, setEvmChainId] = useState('ethereum');
  const [cosmosChainId, setCosmosChainId] = useState('injective');
  const [template, setTemplate] = useState(initialTemplate || TEMPLATE_OPTIONS[initialChainModel][0].id);
  const [signerAddress, setSignerAddress] = useState(initialAddress);
  const [destination, setDestination] = useState(defaultDestination || initialAddress);
  const [amount, setAmount] = useState(defaultAmount || '0.01');
  const [tokenContract, setTokenContract] = useState('0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48');
  const [tokenDecimals, setTokenDecimals] = useState('6');
  const [splMint, setSplMint] = useState('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v');
  const [validatorAddress, setValidatorAddress] = useState('');
  const [assetCode, setAssetCode] = useState(initialChainModel === 'xrpl' ? 'USD' : 'USDC');
  const [issuerAddr, setIssuerAddr] = useState(
    initialChainModel === 'xrpl'
      ? 'rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B'
      : 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
  );
  const [limitVal, setLimitVal] = useState('1000000');
  const [slippagePct, setSlippagePct] = useState('0.5');

  const [loadingState, setLoadingState] = useState(false);
  const [liveFields, setLiveFields] = useState<Record<string, string | number>>({});
  const [gasInfo, setGasInfo] = useState<EvmGasResponse | null>(null);
  const [selectedGasTier, setSelectedGasTier] = useState<'low' | 'medium' | 'high'>('medium');
  const [statusNote, setStatusNote] = useState<string | null>(null);

  useEffect(() => {
    setChainModel(initialChainModel);
    const firstTpl = initialTemplate || TEMPLATE_OPTIONS[initialChainModel][0].id;
    setTemplate(firstTpl);
    if (initialChainModel === 'xrpl') {
      setIssuerAddr((prev) => (prev.startsWith('G') ? 'rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B' : prev));
      setAssetCode((prev) => (prev === 'USDC' ? 'USD' : prev));
    } else if (initialChainModel === 'stellar') {
      setIssuerAddr((prev) => (prev.startsWith('r') ? 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN' : prev));
    }
  }, [initialChainModel, initialTemplate]);

  useEffect(() => {
    if (initialAddress) {
      setSignerAddress(initialAddress);
      if (defaultDestination) {
        setDestination(defaultDestination);
      } else if (!destination) {
        setDestination(initialAddress);
      }
    }
  }, [initialAddress, defaultDestination]);

  useEffect(() => {
    if (defaultAmount) setAmount(defaultAmount);
  }, [defaultAmount]);

  const fetchLiveContext = async (model = chainModel, tpl = template, addr = signerAddress) => {
    setLoadingState(true);
    setStatusNote(null);
    try {
      if (model === 'stellar') {
        setGasInfo(null);
        const res = await fetch('/api/stellar/preflight', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ source: addr || issuerAddr, operation: tpl }),
        });
        const data = await res.json();
        setLiveFields({
          sequence: data.source?.sequence || '0',
          baseFee: data.network?.baseFee || 100,
          weight: data.source?.weight ?? 0,
          needed: data.source?.needed ?? 0,
        });
        setStatusNote(data.ok ? 'Stellar sequence & fee synced from Horizon' : (data.errors || []).join(' · '));
      } else {
        const chainParam = model === 'evm' ? evmChainId : model === 'cosmos' ? cosmosChainId : model;
        const [stageRes, gasRes] = await Promise.all([
          fetch('/api/tx/stage', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ chain: chainParam, address: addr, template: tpl }),
          }),
          model === 'evm' ? fetch(`/api/evm/gas/${evmChainId}`).catch(() => null) : Promise.resolve(null),
        ]);
        const data = await stageRes.json();
        const gasData = gasRes && gasRes.ok ? ((await gasRes.json()) as EvmGasResponse) : null;
        if (gasData?.ok && gasData.tiers) {
          setGasInfo(gasData);
        } else {
          setGasInfo(null);
        }
        if (data.ok && data.preFilled) {
          const chosenTier = gasData?.tiers?.[selectedGasTier];
          setLiveFields(
            chosenTier
              ? {
                  ...data.preFilled,
                  maxFeePerGas: chosenTier.maxFeePerGas,
                  maxPriorityFeePerGas: chosenTier.maxPriorityFeePerGas,
                }
              : data.preFilled,
          );
          setStatusNote(
            model === 'evm' && gasData?.source
              ? `Live EVM state synced · ${gasData.source}`
              : `Live ${String(chainParam).toUpperCase()} state synced and pre-filled`,
          );
        } else {
          setStatusNote(data.error || 'Could not query live RPC state');
        }
      }
    } catch (err) {
      setStatusNote(err instanceof Error ? err.message : 'RPC state query failed');
    } finally {
      setLoadingState(false);
    }
  };

  const applyGasTier = (tier: 'low' | 'medium' | 'high') => {
    setSelectedGasTier(tier);
    const chosen = gasInfo?.tiers?.[tier];
    if (chosen) {
      setLiveFields((prev) => ({
        ...prev,
        maxFeePerGas: chosen.maxFeePerGas,
        maxPriorityFeePerGas: chosen.maxPriorityFeePerGas,
      }));
    }
  };

  useEffect(() => {
    void fetchLiveContext(chainModel, template, initialAddress || signerAddress);
  }, [chainModel, template, evmChainId, cosmosChainId, initialAddress]);

  const handleStageForApproval = () => {
    const signer = signerAddress || String(liveFields.from || liveFields.Account || liveFields.signer || '(unassigned)');
    if (chainModel === 'bitcoin') {
      const feeSats = Number(liveFields.estimatedFeeSats || 2500);
      const isSweep = template === 'utxo-consolidation';
      const amtSats = isSweep ? Number(liveFields.amountSats || 0) : Math.round(Number(amount || '0') * 1e8);
      onStageConfirm({
        title: isSweep ? 'Bitcoin UTXO Consolidation (Sweep)' : 'Bitcoin Standard UTXO Transfer',
        chain: 'Bitcoin Mainnet (BIP-84 P2WPKH)',
        signer,
        humanSummary: isSweep
          ? `Consolidate ${liveFields.utxosSelected || 0} dust UTXO(s) back to your SegWit address ${destination || signer}, deducting ${feeSats} sats miner fee (${liveFields.feeRateSatVb || 18} sat/vB).`
          : `Send ${amtSats} satoshis from selected UTXOs to ${destination || signer} with ${feeSats} sats miner fee and automatic change return.`,
        details: [
          { label: 'Template', value: template },
          { label: 'Input UTXOs Selected', value: String(liveFields.utxosSelected ?? 0) },
          { label: 'Output Amount', value: `${amtSats} sats` },
          { label: 'Change Address', value: String(liveFields.changeAddress || signer) },
          { label: 'Miner Fee', value: `${feeSats} sats (${liveFields.feeRateSatVb || 18} sat/vB)` },
        ],
        fields: { ...liveFields, amount: amtSats, feeRateSatVb: Number(liveFields.feeRateSatVb || 18) },
        payloadPreview: JSON.stringify(
          {
            model: 'UTXO',
            inputs: liveFields.utxosSelected ?? 0,
            outputs: [{ address: destination || signer, valueSats: amtSats }],
            changeAddress: liveFields.changeAddress || signer,
            feeRateSatVb: liveFields.feeRateSatVb || 18,
          },
          null,
          2,
        ),
        error: amtSats <= 0 || Number(liveFields.utxosSelected || 0) === 0 ? 'underfunded: 0 spendable UTXOs / 0 sats available' : null,
        canBroadcast: false,
      });
      return;
    }

    if (chainModel === 'solana') {
      const lamports = Math.round(Number(amount || '0') * 1e9);
      const liveLamports = Number(liveFields.lamports ?? 0);
      const recentBlockhash = String(liveFields.recentBlockhash || 'pending-rpc-sync');
      const isSpl = template === 'spl-transfer';
      onStageConfirm({
        title: isSpl ? 'Solana SPL Token Transfer' : 'Solana Mainnet SOL Transfer',
        chain: 'Solana Mainnet-Beta',
        signer,
        humanSummary: isSpl
          ? `Transfer ${amount} SPL token(s) (Mint ${splMint}) from ${signer} to ${destination || signer} using live blockhash ${recentBlockhash.slice(0, 12)}…`
          : `Transfer ${amount} SOL (${lamports} lamports) from ${signer} to ${destination || signer} using SystemProgram.transfer (5,000 lamports fee).`,
        details: [
          { label: 'Recent Blockhash', value: recentBlockhash },
          { label: 'Slot', value: String(liveFields.slot ?? '—') },
          { label: 'Available SOL', value: `${(liveLamports / 1e9).toFixed(6)} SOL (${liveLamports} lamports)` },
          { label: 'Network Fee', value: `${liveFields.feeLamports ?? 5000} lamports` },
          ...(isSpl ? [{ label: 'SPL Mint', value: splMint }] : []),
        ],
        fields: { ...liveFields, amount, lamports },
        error: liveLamports < (isSpl ? 5000 : lamports + 5000) ? `Insufficient SOL balance (${(liveLamports / 1e9).toFixed(6)} SOL available for transfer + 5,000 lamports fee).` : null,
        canBroadcast: false,
        payloadPreview: JSON.stringify(
          {
            network: 'solana-mainnet-beta',
            feePayer: signer,
            recentBlockhash,
            instruction: isSpl
              ? { program: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', mint: splMint, from: signer, to: destination || signer, amount }
              : { program: '11111111111111111111111111111111', fromPubkey: signer, toPubkey: destination || signer, lamports },
            feeLamports: Number(liveFields.feeLamports ?? 5000),
          },
          null,
          2,
        ),
      });
      return;
    }

    if (chainModel === 'cosmos') {
      const chainMeta = COSMOS_CHAIN_OPTIONS.find((c) => c.id === cosmosChainId) || COSMOS_CHAIN_OPTIONS[0];
      const isDelegate = template === 'delegate';
      const baseAmount = String(liveFields.baseBalance || '0');
      onStageConfirm({
        title: isDelegate ? `${chainMeta.name} MsgDelegate` : `${chainMeta.name} Bank MsgSend`,
        chain: `${chainMeta.name} Mainnet`,
        signer,
        humanSummary: isDelegate
          ? `Delegate ${amount} (${chainMeta.denom}) from ${signer} to validator ${validatorAddress || '(select validator)'}.`
          : `Send ${amount} (${chainMeta.denom}) from ${signer} to ${destination || signer} at sequence ${liveFields.sequence ?? 0}.`,
        details: [
          { label: 'Chain', value: chainMeta.name },
          { label: 'Account Number / Seq', value: `${liveFields.accountNumber ?? 0} / ${liveFields.sequence ?? 0}` },
          { label: 'Denom Balance', value: `${baseAmount} ${chainMeta.denom}` },
          { label: 'Gas Fee Estimate', value: `${liveFields.feeAmount ?? '5000'} ${chainMeta.denom}` },
        ],
        fields: { ...liveFields, amount },
        error: Number(baseAmount) <= 0 ? `Account ${signer || '(unassigned)'} has 0 ${chainMeta.denom} on ${chainMeta.name}.` : null,
        canBroadcast: false,
        payloadPreview: JSON.stringify(
          {
            chainId: liveFields.chainId || cosmosChainId,
            signer,
            accountNumber: liveFields.accountNumber ?? 0,
            sequence: liveFields.sequence ?? 0,
            msg: isDelegate
              ? {
                  typeUrl: '/cosmos.staking.v1beta1.MsgDelegate',
                  delegatorAddress: signer,
                  validatorAddress: validatorAddress || 'injvaloper1...',
                  amount: { denom: chainMeta.denom, amount },
                }
              : {
                  typeUrl: '/cosmos.bank.v1beta1.MsgSend',
                  fromAddress: signer,
                  toAddress: destination || signer,
                  amount: [{ denom: chainMeta.denom, amount }],
                },
          },
          null,
          2,
        ),
      });
      return;
    }

    if (chainModel === 'evm') {
      const decimalsNum = Number(tokenDecimals || '6');
      const deadlineVal = Number(liveFields.deadline || Math.floor(Date.now() / 1000) + 1200);
      const calldata =
        template === 'erc20-transfer'
          ? encodeErc20Calldata('transfer', destination || signer, amount, decimalsNum)
          : template === 'erc20-approve'
            ? encodeErc20Calldata('approve', destination || signer, limitVal, decimalsNum)
            : template === 'erc20-swap'
              ? encodeErc20SwapCalldata({
                  amountIn: amount,
                  decimals: decimalsNum,
                  slippagePct,
                  tokenIn: tokenContract,
                  tokenOut: '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2',
                  recipient: destination || signer,
                  deadline: deadlineVal,
                })
              : '0x';
      onStageConfirm({
        title: `EVM ${TEMPLATE_OPTIONS.evm.find((t) => t.id === template)?.label || template}`,
        chain: `EVM · ${evmChainId}`,
        signer,
        humanSummary:
          template === 'native-transfer'
            ? `Transfer ${amount} native coin from ${signer} to ${destination || signer} at nonce ${liveFields.nonce ?? 0} with gas limit 21,000.`
            : template === 'erc20-approve'
              ? `Grant spender ${destination || signer} allowance of ${limitVal} units (${decimalsNum} dec) on token contract ${tokenContract}.`
              : template === 'erc20-swap'
                ? `Execute DEX swap via router for ${amount} units (${decimalsNum} dec) with ${slippagePct}% slippage protection and 20-minute deadline.`
                : `Transfer ${amount} ERC-20 tokens (${decimalsNum} dec, ${tokenContract}) to ${destination || signer}.`,
        details: [
          { label: 'Nonce', value: String(liveFields.nonce ?? 0) },
          { label: 'Gas Limit', value: String(liveFields.gasLimit ?? 21000) },
          { label: 'Max Fee / Priority', value: `${liveFields.maxFeePerGas ?? 14} / ${liveFields.maxPriorityFeePerGas ?? 2} Gwei` },
          { label: 'To / Contract', value: template === 'native-transfer' ? destination || signer : tokenContract },
        ],
        fields: { ...liveFields, amount },
        canBroadcast: false,
        payloadPreview: JSON.stringify(
          {
            from: signer,
            to: template === 'native-transfer' ? destination || signer : tokenContract,
            value: template === 'native-transfer' ? `${amount} native` : '0',
            data: calldata,
            nonce: liveFields.nonce ?? 0,
            gasLimit: liveFields.gasLimit ?? 21000,
            maxFeePerGas: `${liveFields.maxFeePerGas ?? 14} Gwei`,
            maxPriorityFeePerGas: `${liveFields.maxPriorityFeePerGas ?? 2} Gwei`,
          },
          null,
          2,
        ),
      });
      return;
    }

    if (chainModel === 'xrpl') {
      const isTrust = template === 'trustset';
      const lls = liveFields.LastLedgerSequence ?? 'pending-sync';
      onStageConfirm({
        title: isTrust ? 'XRPL TrustSet Operation' : 'XRPL Payment Transaction',
        chain: 'XRP Ledger (Mainnet)',
        signer,
        humanSummary: isTrust
          ? `Open or update XRPL trustline for currency ${assetCode} issued by ${issuerAddr} with limit ${limitVal}.`
          : `Send ${amount} XRP (${Math.round(Number(amount || '1') * 1e6)} drops) from ${signer} to ${destination || signer}.`,
        details: [
          { label: 'Sequence', value: String(liveFields.Sequence ?? 1) },
          { label: 'LastLedgerSequence', value: String(lls) },
          { label: 'Fee (Drops)', value: String(liveFields.Fee ?? 'pending') },
          { label: isTrust ? 'Issuer' : 'Destination', value: isTrust ? issuerAddr : destination || signer },
        ],
        fields: { ...liveFields, amount },
        canBroadcast: false,
        payloadPreview: JSON.stringify(
          isTrust
            ? {
                TransactionType: 'TrustSet',
                Account: signer,
                Fee: String(liveFields.Fee ?? '12'),
                Sequence: liveFields.Sequence ?? 1,
                ...(liveFields.LastLedgerSequence ? { LastLedgerSequence: liveFields.LastLedgerSequence } : {}),
                LimitAmount: { currency: assetCode, issuer: issuerAddr, value: limitVal },
              }
            : {
                TransactionType: 'Payment',
                Account: signer,
                Destination: destination || signer,
                Amount: String(Math.round(Number(amount || '1') * 1e6)),
                Fee: String(liveFields.Fee ?? '12'),
                Sequence: liveFields.Sequence ?? 1,
                ...(liveFields.LastLedgerSequence ? { LastLedgerSequence: liveFields.LastLedgerSequence } : {}),
              },
          null,
          2,
        ),
      });
      return;
    }

    // Stellar staging payload
    onStageConfirm({
      title: `Stellar ${template}`,
      chain: 'Stellar Public Network',
      signer,
      humanSummary:
        template === 'changeTrust'
          ? `Authorize trustline on ${signer} for ${assetCode} (${issuerAddr}) up to limit ${limitVal}.`
          : template === 'accountMerge'
            ? `Merge Stellar account ${signer} into destination ${destination}, transferring remaining XLM reserve.`
            : `Send ${amount} ${assetCode} from ${signer} to ${destination || signer}.`,
      details: [
        { label: 'Sequence', value: String(liveFields.sequence ?? '0') },
        { label: 'Base Fee', value: `${liveFields.baseFee ?? 100} stroops` },
        { label: 'Asset', value: template === 'payment' ? `${assetCode}:${issuerAddr}` : assetCode },
      ],
      fields: { ...liveFields, amount },
      canBroadcast: false,
      payloadPreview: JSON.stringify(
        {
          sourceAccount: signer,
          sequence: liveFields.sequence ?? '0',
          fee: liveFields.baseFee ?? 100,
          operation: template,
          destination: destination || signer,
          asset: assetCode,
          issuer: issuerAddr,
          amount,
          limit: limitVal,
        },
        null,
        2,
      ),
    });
  };

  return (
    <div className="panel p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <Eyebrow>Context-Aware Transaction Staging</Eyebrow>
          <h3 className="mt-1 font-display text-lg font-semibold text-white">
            Auto-filled Multi-Chain Payloads (Zero Auto-Broadcast)
          </h3>
          <p className="mt-1 text-xs text-white/45">
            Automatically fetches live nonces, blockhashes, sequences, UTXOs, and EIP-1559/sat-vB/lamport/stroop fees
            before staging for human approval.
          </p>
        </div>

        <button
          type="button"
          onClick={() => fetchLiveContext(chainModel, template, signerAddress)}
          disabled={loadingState}
          className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-white/[0.04] px-3 py-1.5 text-xs text-white/80 hover:bg-white/10"
        >
          {loadingState ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
          Sync Live State
        </button>
      </div>

      {/* Chain Model Selector */}
      <div className="mt-4 flex flex-wrap gap-2">
        {(['bitcoin', 'evm', 'solana', 'cosmos', 'xrpl', 'stellar'] as ChainModelType[]).map((m) => (
          <button
            key={m}
            type="button"
            onClick={() => {
              setChainModel(m);
              setTemplate(TEMPLATE_OPTIONS[m][0].id);
              if (m === 'xrpl' && issuerAddr.startsWith('G')) {
                setIssuerAddr('rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B');
                setAssetCode('USD');
              } else if (m === 'stellar' && issuerAddr.startsWith('r')) {
                setIssuerAddr('GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN');
                setAssetCode('USDC');
              }
            }}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium uppercase tracking-wide transition-colors ${
              chainModel === m
                ? 'bg-[#53eabc] text-[#061812]'
                : 'border border-white/10 bg-white/[0.03] text-white/65 hover:text-white'
            }`}
          >
            {m === 'bitcoin'
              ? 'Bitcoin (UTXO)'
              : m === 'evm'
                ? 'EVM Chains'
                : m === 'solana'
                  ? 'Solana'
                  : m === 'cosmos'
                    ? 'Cosmos / INJ'
                    : m === 'xrpl'
                      ? 'XRPL'
                      : 'Stellar'}
          </button>
        ))}
      </div>

      <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {chainModel === 'evm' ? (
          <label className="block">
            <span className="eyebrow">EVM Network ({CONTROLLER_EVM_OPTIONS.length})</span>
            <select
              value={evmChainId}
              onChange={(e) => setEvmChainId(e.target.value)}
              className="mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
            >
              {CONTROLLER_EVM_OPTIONS.map((net) => (
                <option key={net.id} value={net.id}>
                  {net.name} {net.chainId ? `(${net.chainId})` : ''}
                </option>
              ))}
            </select>
          </label>
        ) : null}

        {chainModel === 'cosmos' ? (
          <label className="block">
            <span className="eyebrow">Cosmos / IBC Network</span>
            <select
              value={cosmosChainId}
              onChange={(e) => setCosmosChainId(e.target.value)}
              className="mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
            >
              {COSMOS_CHAIN_OPTIONS.map((net) => (
                <option key={net.id} value={net.id}>
                  {net.name}
                </option>
              ))}
            </select>
          </label>
        ) : null}

        <label className="block">
          <span className="eyebrow">Transaction Template</span>
          <select
            value={template}
            onChange={(e) => setTemplate(e.target.value)}
            className="mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-2.5 text-xs text-white"
          >
            {TEMPLATE_OPTIONS[chainModel].map((t) => (
              <option key={t.id} value={t.id}>
                {t.label}
              </option>
            ))}
          </select>
        </label>

        <label className="block">
          <span className="eyebrow">Signer Public Address</span>
          <input
            type="text"
            value={signerAddress}
            onChange={(e) => setSignerAddress(e.target.value)}
            placeholder={
              chainModel === 'evm'
                ? '0x…'
                : chainModel === 'bitcoin'
                  ? 'bc1q…'
                  : chainModel === 'solana'
                    ? 'Solana Base58 pubkey…'
                    : chainModel === 'cosmos'
                      ? 'inj1…'
                      : chainModel === 'xrpl'
                        ? 'r…'
                        : 'G…'
            }
            className="mono mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
          />
        </label>

        <label className="block">
          <span className="eyebrow">
            {template === 'erc20-approve'
              ? 'Spender Contract'
              : template === 'delegate'
                ? 'Validator Address'
                : 'Destination / Recipient'}
          </span>
          <input
            type="text"
            value={template === 'delegate' ? validatorAddress : destination}
            onChange={(e) => (template === 'delegate' ? setValidatorAddress(e.target.value) : setDestination(e.target.value))}
            placeholder={template === 'delegate' ? 'injvaloper1…' : 'Recipient address'}
            className="mono mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
          />
        </label>

        <label className="block">
          <span className="eyebrow">{template === 'changeTrust' || template === 'trustset' ? 'Limit' : 'Amount'}</span>
          <input
            type="text"
            value={template === 'changeTrust' || template === 'trustset' || template === 'erc20-approve' ? limitVal : amount}
            onChange={(e) =>
              template === 'changeTrust' || template === 'trustset' || template === 'erc20-approve'
                ? setLimitVal(e.target.value)
                : setAmount(e.target.value)
            }
            className="mono mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
          />
        </label>

        {chainModel === 'solana' && template === 'spl-transfer' ? (
          <label className="block">
            <span className="eyebrow">SPL Token Mint Address</span>
            <input
              type="text"
              value={splMint}
              onChange={(e) => setSplMint(e.target.value)}
              className="mono mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
            />
          </label>
        ) : null}

        {chainModel === 'evm' && template !== 'native-transfer' ? (
          <>
            <label className="block">
              <span className="eyebrow">Token / Router Contract</span>
              <input
                type="text"
                value={tokenContract}
                onChange={(e) => setTokenContract(e.target.value)}
                className="mono mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
              />
            </label>
            <label className="block">
              <span className="eyebrow">Token Decimals</span>
              <input
                type="number"
                min={0}
                max={18}
                value={tokenDecimals}
                onChange={(e) => setTokenDecimals(e.target.value)}
                className="mono mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
              />
            </label>
          </>
        ) : null}

        {chainModel === 'evm' && template === 'erc20-swap' ? (
          <label className="block">
            <span className="eyebrow">Slippage Tolerance (%)</span>
            <input
              type="text"
              value={slippagePct}
              onChange={(e) => setSlippagePct(e.target.value)}
              className="mono mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
            />
          </label>
        ) : null}

        {(chainModel === 'stellar' || chainModel === 'xrpl') && (
          <>
            <label className="block">
              <span className="eyebrow">Asset / Currency Code</span>
              <input
                type="text"
                value={assetCode}
                onChange={(e) => setAssetCode(e.target.value.toUpperCase())}
                className="mono mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
              />
            </label>
            <label className="block">
              <span className="eyebrow">Issuer Address</span>
              <input
                type="text"
                value={issuerAddr}
                onChange={(e) => setIssuerAddr(e.target.value)}
                className="mono mt-1.5 h-9 w-full rounded-lg border border-white/12 bg-black/50 px-3 text-xs text-white"
              />
            </label>
          </>
        )}
      </div>

      {/* EIP-1559 Suggested Gas Fee Tiers (Infura Gas API / RPC Failover) */}
      {chainModel === 'evm' && gasInfo?.tiers ? (
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.07] bg-black/30 px-3.5 py-2.5">
          <div className="text-[11px] text-white/55">
            <span className="eyebrow text-[#53eabc]">EIP-1559 Gas Tiers</span>
            {typeof gasInfo.estimatedBaseFee === 'number' ? (
              <span className="mono ml-2 text-white/45">Base {gasInfo.estimatedBaseFee} Gwei</span>
            ) : null}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {(['low', 'medium', 'high'] as const).map((tier) => {
              const t = gasInfo.tiers![tier];
              const active = selectedGasTier === tier;
              return (
                <button
                  key={tier}
                  type="button"
                  onClick={() => applyGasTier(tier)}
                  className={`rounded-lg px-2.5 py-1 text-[11px] font-medium ${
                    active
                      ? 'bg-[#53eabc] text-[#061812]'
                      : 'border border-white/12 bg-white/[0.03] text-white/70 hover:text-white'
                  }`}
                >
                  <span className="uppercase">{tier}</span>{' '}
                  <span className="mono">{t.maxFeePerGas} Gwei</span>
                </button>
              );
            })}
          </div>
        </div>
      ) : null}

      {/* Live Pre-Filled State Strip */}
      <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/[0.07] bg-black/35 px-4 py-3">
        <div className="flex flex-wrap items-center gap-4 text-[11px] text-white/60">
          {Object.entries(liveFields).slice(0, 5).map(([k, v]) => (
            <span key={k} className="mono">
              <span className="text-white/35">{k}:</span> <span className="text-white/85">{String(v)}</span>
            </span>
          ))}
          {statusNote ? <span className="text-[#53eabc]/80">{statusNote}</span> : null}
        </div>

        <button
          type="button"
          onClick={handleStageForApproval}
          className="inline-flex items-center gap-1.5 rounded-lg bg-[#53eabc] px-4 py-2 text-xs font-semibold text-[#061812] hover:bg-[#6ef0c8] whitespace-nowrap"
        >
          <ShieldCheck className="size-3.5" />
          Review & Approve Transaction
        </button>
      </div>
    </div>
  );
}
