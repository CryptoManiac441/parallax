import test from 'node:test';
import assert from 'node:assert/strict';
import {
  detectAddressNetwork,
  parseTransferIntent,
  evaluateTransferPlan,
} from './transferWizard';

test('detectAddressNetwork identifies Stellar G... vs Bitcoin bc1/1/3 vs EVM vs XRPL', () => {
  const stellar = detectAddressNetwork('GDUVIJSSFQS43X5ALA2JF7H3XHUFYIDABBC7IGI7GLNMQ3AXKEBF6K56');
  assert.equal(stellar.valid, true);
  assert.equal(stellar.family, 'stellar');
  assert.equal(stellar.checksumVerified, true);

  const btcBech32 = detectAddressNetwork('bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh');
  assert.equal(btcBech32.valid, true);
  assert.equal(btcBech32.family, 'bitcoin');
  assert.equal(btcBech32.checksumVerified, true);

  const btcLegacy = detectAddressNetwork('1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa');
  assert.equal(btcLegacy.valid, true);
  assert.equal(btcLegacy.family, 'bitcoin');

  const evm = detectAddressNetwork('0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045');
  assert.equal(evm.valid, true);
  assert.equal(evm.family, 'evm');

  const badStellar = detectAddressNetwork('GDUVIJSSFQS43X5ALA2JF7H3XHUFYIDABBC7IGI7GLNMQ3AXKEBF6K57');
  assert.equal(badStellar.valid, false);
  assert.equal(badStellar.family, 'stellar');
});

test('parseTransferIntent parses natural request "send 1 bitcoin to GDUVI..."', () => {
  const parsed = parseTransferIntent(
    'first real test is to send 1 bitcoin to GDUVIJSSFQS43X5ALA2JF7H3XHUFYIDABBC7IGI7GLNMQ3AXKEBF6K56',
  );
  assert.equal(parsed.amount, '1');
  assert.equal(parsed.requestedAsset, 'BTC');
  assert.equal(parsed.requestedFamily, 'bitcoin');
  assert.equal(parsed.destination, 'GDUVIJSSFQS43X5ALA2JF7H3XHUFYIDABBC7IGI7GLNMQ3AXKEBF6K56');
});

test('evaluateTransferPlan flags BTC -> Stellar mismatch and surfaces Stellar BTC trustline option', () => {
  const destination = 'GDUVIJSSFQS43X5ALA2JF7H3XHUFYIDABBC7IGI7GLNMQ3AXKEBF6K56';
  const detected = detectAddressNetwork(destination);
  const plan = evaluateTransferPlan({
    requestedAsset: 'BTC',
    requestedFamily: 'bitcoin',
    amount: '1',
    detected,
    liveAccount: {
      family: 'stellar',
      exists: true,
      nativeBalance: '103.9993169',
      nativeSymbol: 'XLM',
      homeDomain: 'lobstr.co',
      matchingHoldings: [
        {
          code: 'BTC',
          issuer: 'GBVOL67TMUQBGL4TZYNMY3ZQ5WGQYFPFD5VJRWXR72VA33VFNL225PL5',
          balance: '0.0000000',
          authorized: true,
        },
      ],
      allHoldings: [
        {
          code: 'BTC',
          issuer: 'GBVOL67TMUQBGL4TZYNMY3ZQ5WGQYFPFD5VJRWXR72VA33VFNL225PL5',
          balance: '0.0000000',
          authorized: true,
        },
      ],
    },
    hasFundedSigner: false,
  });

  assert.equal(plan.verdict, 'mismatch');
  assert.ok(plan.blockers.some((b) => /mismatch/i.test(b)));
  const stellarBtcOption = plan.options.find((o) => o.id === 'stellar-anchored-asset');
  assert.ok(stellarBtcOption);
  assert.equal(stellarBtcOption.recommended, true);
  assert.equal(stellarBtcOption.assetCode, 'BTC');
  assert.equal(stellarBtcOption.assetIssuer, 'GBVOL67TMUQBGL4TZYNMY3ZQ5WGQYFPFD5VJRWXR72VA33VFNL225PL5');
  assert.ok(plan.options.some((o) => o.id === 'fix-to-native-btc'));
});

test('evaluateTransferPlan handles valid Bitcoin destination cleanly', () => {
  const detected = detectAddressNetwork('bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh');
  const plan = evaluateTransferPlan({
    requestedAsset: 'BTC',
    requestedFamily: 'bitcoin',
    amount: '1',
    detected,
    liveAccount: {
      family: 'bitcoin',
      exists: true,
      nativeBalance: '0.25',
      nativeSymbol: 'BTC',
      utxoCount: 2,
      feeEstimate: '18 sat/vB',
    },
    hasFundedSigner: false,
  });

  assert.equal(plan.verdict, 'incomplete');
  assert.equal(plan.options[0]?.actionType, 'stage-bitcoin');
});
