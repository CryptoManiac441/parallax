import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeChunkToScannableText, inspectBinaryContainerMetadata, scanUploadedFiles } from './fileScanner';

const VALID_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const VALID_HEX = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';

test('decodeChunkToScannableText extracts secrets embedded inside binary PNG-like byte buffers', () => {
  const pngHeader = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x01, 0x02]);
  const payload = new TextEncoder().encode(`HIDDEN_KEY=${VALID_HEX}\nSEED: ${VALID_MNEMONIC}`);
  const combined = new Uint8Array(pngHeader.length + payload.length);
  combined.set(pngHeader, 0);
  combined.set(payload, pngHeader.length);

  const decoded = decodeChunkToScannableText(combined);
  assert.ok(decoded.includes(VALID_HEX));
  assert.ok(decoded.includes(VALID_MNEMONIC));

  const meta = inspectBinaryContainerMetadata(pngHeader, combined, combined.length);
  assert.equal(meta.formatHint, 'PNG Image');
});

test('scanUploadedFiles processes arbitrary file formats without size or key-count caps', async () => {
  const keys = Array.from({ length: 40 }, (_, i) => {
    const suffix = i.toString(16).padStart(2, '0');
    return `9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f${suffix}`;
  });
  const blob1 = new File([keys.join('\n')], 'keys-dump.customext', { type: 'application/x-custom' });
  const binaryPrefix = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);
  const trailingText = new TextEncoder().encode(`\n${VALID_MNEMONIC}\n`);
  const pngBytes = new Uint8Array(binaryPrefix.length + trailingText.length);
  pngBytes.set(binaryPrefix, 0);
  pngBytes.set(trailingText, binaryPrefix.length);
  const blob2 = new File([pngBytes], 'cover.png', { type: 'image/png' });

  const result = await scanUploadedFiles([blob1, blob2]);
  assert.equal(result.fileCount, 2);
  assert.equal(result.mnemonics.length, 1);
  assert.equal(result.mnemonics[0].mnemonic, VALID_MNEMONIC);
  // 40 distinct 64-hex keys * 2 curves (ed25519 + secp256k1) + 4 derived mnemonic accounts
  assert.ok(result.secrets.length >= 80);
  assert.equal(result.fileArtifacts[1].formatHint, 'PNG Image');
  assert.equal(result.fileArtifacts[1].trailingBytesCount, trailingText.length);
});

test('parseSecretsFromText skips tx/block/claimable hashes to avoid key explosion while preserving genuine keys', async () => {
  const { parseSecretsFromText } = await import('./crypto');
  const fakeTxHash = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const fakeBlockHash = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  const fakeClaimable = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc';
  const input = [
    `txHash: 0x${fakeTxHash}`,
    `"blockHash": "0x${fakeBlockHash}"`,
    `claimable_id: ${fakeClaimable}`,
    `HIDDEN_KEY=${VALID_HEX}`,
  ].join('\n');

  const records = parseSecretsFromText(input, 'log-dump');
  assert.equal(records.length, 2); // VALID_HEX on ed25519 + secp256k1 only
  assert.ok(records.every((r) => r.secret === VALID_HEX));
});

test('parseSecretsFromText skips tx/block/claimable hashes to avoid key explosion while preserving genuine keys', async () => {
  const { parseSecretsFromText } = await import('./crypto');
  const fakeTxHash = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const fakeBlockHash = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  const fakeClaimable = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc';
  const input = [
    `txHash: 0x${fakeTxHash}`,
    `"blockHash": "0x${fakeBlockHash}"`,
    `claimable_id: ${fakeClaimable}`,
    `HIDDEN_KEY=${VALID_HEX}`,
  ].join('\n');

  const records = parseSecretsFromText(input, 'log-dump');
  assert.equal(records.length, 2); // VALID_HEX on ed25519 + secp256k1 only
  assert.ok(records.every((r) => r.secret === VALID_HEX));
});
