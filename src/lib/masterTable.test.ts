import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeHoldingUsd,
  enrichHeldAssets,
  formatAssetAmount,
  formatUsdValue,
  resolveSpotPriceUsd,
} from './masterTable';

test('resolveSpotPriceUsd maps native & wrapped symbols and stablecoins cleanly', () => {
  const prices = { BTC: 95000, ETH: 3400, XLM: 0.42, USDC: 1.0 };
  assert.equal(resolveSpotPriceUsd('BTC', prices), 95000);
  assert.equal(resolveSpotPriceUsd('BTCLN', prices), 95000);
  assert.equal(resolveSpotPriceUsd('yXLM', prices), 0.42);
  assert.equal(resolveSpotPriceUsd('PYUSD', {}), 1);
  assert.equal(resolveSpotPriceUsd('UNKNOWN_TOKEN', prices), null);
});

test('enrichHeldAssets sorts by USD value descending and computes portfolio total', () => {
  const prices = { XLM: 0.4, ETH: 3000, USDC: 1 };
  const result = enrichHeldAssets(
    [
      { code: 'ETH', issuer: 'GBVOL...', balance: '0.0001600', authorized: true },
      { code: 'USDC', issuer: 'GDC7X...', balance: '1006024.7200000', authorized: true },
      { code: 'XLM', issuer: null, balance: '103.9993169', authorized: true },
      { code: 'AQUA', issuer: 'GBNZI...', balance: '0.0000000', authorized: true },
    ],
    prices,
  );

  assert.equal(result.nonZeroAssets.length, 3);
  assert.equal(result.nonZeroAssets[0].code, 'USDC');
  assert.equal(result.nonZeroAssets[0].valueUsd, 1006024.72);
  assert.equal(result.nonZeroAssets[1].code, 'XLM');
  assert.equal(result.nonZeroAssets[1].valueUsd, 41.6);
  assert.equal(result.nonZeroAssets[2].code, 'ETH');
  assert.equal(result.nonZeroAssets[2].valueUsd, 0.48);
  assert.equal(result.totalUsd, 1006066.8);
  assert.equal(formatUsdValue(result.totalUsd), '$1,006,066.80');
  assert.equal(formatAssetAmount('1006024.7200000'), '1,006,024.72');
  assert.equal(computeHoldingUsd('1', 'XLM', prices).valueUsd, 0.4);
});
