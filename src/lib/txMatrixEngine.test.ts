import test from 'node:test';
import assert from 'node:assert/strict';
import { buildTransactionMatrix } from './txMatrixEngine';
import { buildTransaction, signTransactionMulti } from './xdr';
import { derivePublicKey, encodeStellarPublicKey, hexToBytes } from './crypto';
import type { WalletFileRecord } from './atlasEngine';
import type { StellarPortfolio } from './workflowEngine';

function pubFromSeedHex(seedHex: string): string {
  return encodeStellarPublicKey(derivePublicKey(hexToBytes(seedHex), 'ed25519'));
}

test('buildTransactionMatrix maps asset issuers, cross-account signers, working allies, and claimables automatically', () => {
  const issuerSeed = '11'.repeat(32);
  const signerASeed = '22'.repeat(32);
  const signerBSeed = '33'.repeat(32);
  const allyHolderSeed = '44'.repeat(32);

  const issuerAddr = pubFromSeedHex(issuerSeed);
  const signerAAddr = pubFromSeedHex(signerASeed);
  const signerBAddr = pubFromSeedHex(signerBSeed);
  const allyHolderAddr = pubFromSeedHex(allyHolderSeed);

  const wallets: WalletFileRecord[] = [
    {
      id: 'w-signer-a',
      name: 'Signer Alpha (0 XLM own key)',
      role: 'signer',
      curve: 'ed25519',
      hasSecret: true,
      addresses: { stellar: signerAAddr },
    },
    {
      id: 'w-signer-b',
      name: 'Signer Beta (Co-Signer)',
      role: 'signer',
      curve: 'ed25519',
      hasSecret: true,
      addresses: { stellar: signerBAddr },
    },
    {
      id: 'w-holder',
      name: 'Ally Treasury Holder',
      role: 'holder',
      curve: 'ed25519',
      hasSecret: true,
      addresses: { stellar: allyHolderAddr },
    },
  ];

  // Notice: issuerAddr was NOT manually uploaded as a wallet — it was discovered on-chain via ?signer=signerAAddr!
  const issuerPortfolio: StellarPortfolio = {
    ok: true,
    exists: true,
    address: issuerAddr,
    sequence: '100',
    homeDomain: 'treasury.example.com',
    subentryCount: 1,
    holdings: [{ asset: 'native', code: 'XLM', issuer: null, balance: '50.0000000' }],
    issuedAssets: [{ code: 'BTC', issuer: issuerAddr, holders: 12, amount: '5.5000000' }],
    signers: [
      { key: issuerAddr, weight: 0, type: 'ed25519_public_key' },
      { key: signerAAddr, weight: 10, type: 'ed25519_public_key' },
      { key: signerBAddr, weight: 10, type: 'ed25519_public_key' },
    ],
    thresholds: { low_threshold: 10, med_threshold: 10, high_threshold: 20, master_weight: 0 },
    claimables: [
      {
        id: '00000000aaabbbccc',
        asset: `BTC:${issuerAddr}`,
        amount: '0.25',
        claimableNow: true,
        claimants: [{ destination: issuerAddr }],
      },
    ],
    pools: [],
    offers: [],
  };

  const holderPortfolio: StellarPortfolio = {
    ok: true,
    exists: true,
    address: allyHolderAddr,
    sequence: '200',
    subentryCount: 1,
    holdings: [
      { asset: 'native', code: 'XLM', issuer: null, balance: '25.0000000' },
      { asset: `BTC:${issuerAddr}`, code: 'BTC', issuer: issuerAddr, balance: '1.2500000', limit: '100', authorized: true },
    ],
    issuedAssets: [],
    signers: [{ key: allyHolderAddr, weight: 10, type: 'ed25519_public_key' }],
    thresholds: { low_threshold: 1, med_threshold: 1, high_threshold: 1, master_weight: 10 },
    claimables: [],
    pools: [],
    offers: [],
  };

  const matrix = buildTransactionMatrix({
    wallets,
    accounts: [
      { address: issuerAddr, portfolio: issuerPortfolio, discoveredViaSigner: true },
      { address: signerAAddr, portfolio: { ok: true, exists: false, address: signerAAddr, holdings: [], issuedAssets: [], signers: [], thresholds: null, claimables: [], pools: [], offers: [] } },
      { address: allyHolderAddr, portfolio: holderPortfolio },
    ],
    prices: { BTC: 95000, XLM: 0.4 },
  });

  assert.equal(matrix.issuerAccounts.length, 1);
  assert.equal(matrix.issuerAccounts[0].address, issuerAddr);

  const signerAAuth = matrix.signerAuthorities.find((s) => s.signerWalletId === 'w-signer-a' && s.targetAddress === issuerAddr);
  assert.ok(signerAAuth, 'Signer Alpha must automatically map to discovered Issuer');
  assert.ok(signerAAuth.canSignMediumAlone);
  assert.ok(!signerAAuth.canSignHighAlone);
  assert.equal(signerAAuth.issuedAssetsControlled[0], 'BTC');

  const claimOpt = matrix.options.find((o) => o.opKind === 'claimClaimableBalance' && o.sourceAddress === issuerAddr);
  assert.ok(claimOpt?.executableNow);
  assert.equal(claimOpt?.signers[0].walletId, 'w-signer-a');

  const issuerDist = matrix.options.find((o) => o.subcategory === 'asset-issuer' && o.opKind === 'payment');
  assert.ok(issuerDist?.executableNow);
  assert.equal(issuerDist?.defaultDestination, allyHolderAddr);

  const createCb = matrix.options.find((o) => o.subcategory === 'create-claimable' && o.sourceAddress === issuerAddr);
  assert.ok(createCb?.executableNow);

  const mergeOpt = matrix.options.find((o) => o.opKind === 'accountMerge' && o.sourceAddress === issuerAddr);
  assert.equal(mergeOpt, undefined, 'Account with subentries cannot accountMerge');
});

test('signTransactionMulti attaches multiple decorated Ed25519 signatures cleanly', () => {
  const seed1 = '55'.repeat(32);
  const seed2 = '66'.repeat(32);
  const src = pubFromSeedHex(seed1);
  const built = buildTransaction({
    source: src,
    sequence: '10',
    fee: 100,
    operations: [{ type: 'claimClaimableBalance', balanceId: '00000000' + 'ab'.repeat(32) }],
  });
  const signed = signTransactionMulti(built, [seed1, seed2], (s) => derivePublicKey(s, 'ed25519'));
  assert.ok(signed.xdr.length > 40);
  assert.equal(signed.hash.length, 64);
});
