import test from 'node:test';
import assert from 'node:assert/strict';
import { filterSecretBackedWallets, hasWalletSecret, resolveSecretRecord } from './walletPolicy';

const SANDBOX_HEX = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';

test('hasWalletSecret rejects public-only, watch-only, and empty secret records', () => {
  assert.equal(
    hasWalletSecret({
      curve: 'ed25519',
      addresses: { stellar: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN' },
    }),
    false,
  );
  assert.equal(
    hasWalletSecret({
      secret: 'GDUVIJSSFQS43X5ALA2JF7H3XHUFYIDABBC7IGI7GLNMQ3AXKEBF6K56',
      curve: 'ed25519',
    }),
    false,
  );
  assert.equal(hasWalletSecret({ secret: '', curve: 'ed25519' }), false);
  assert.equal(hasWalletSecret({ secret: 'too-short', curve: 'secp256k1' }), false);
  assert.equal(hasWalletSecret(null), false);
});

test('hasWalletSecret and resolveSecretRecord accept valid 64-hex secrets and derive matching addresses', () => {
  const rec = resolveSecretRecord(SANDBOX_HEX, undefined, 'ed25519');
  assert.ok(rec);
  assert.equal(rec.curve, 'ed25519');
  assert.ok(rec.addresses.stellar?.startsWith('G'));
  assert.equal(
    hasWalletSecret({
      secret: SANDBOX_HEX,
      curve: 'ed25519',
      addresses: rec.addresses,
    }),
    true,
  );
});

test('filterSecretBackedWallets strips public-only registry and watch wallets cleanly', () => {
  const filtered = filterSecretBackedWallets([
    {
      id: 'wallet-circle-usdc-issuer',
      name: 'Circle USDC Issuer (Live Mainnet)',
      curve: 'ed25519',
      addresses: { stellar: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN' },
    },
    {
      id: 'watch-btc-bc1q',
      name: 'Watch BTC',
      curve: 'secp256k1',
      addresses: { bitcoin: 'bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh' },
    },
    {
      id: 'wallet-sandbox-rfc8032-v1',
      name: 'Sandbox Keypair',
      curve: 'ed25519',
      secret: SANDBOX_HEX,
    },
  ]);

  assert.equal(filtered.length, 1);
  assert.equal(filtered[0].id, 'wallet-sandbox-rfc8032-v1');
});
