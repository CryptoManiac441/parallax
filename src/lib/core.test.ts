import test from 'node:test';
import assert from 'node:assert/strict';
import {
  bytesToHex,
  deriveAllAddresses,
  deriveFromSeedAtPath,
  deriveMultiChainMatrix,
  derivePublicKey,
  encodeStellarPublicKey,
  encodeStellarSecretSeed,
  extractMnemonicsFromText,
  hexToBytes,
  isValidBip39Mnemonic,
  isValidStellarAddress,
  isValidStellarSecret,
  mnemonicToSeedBytes,
  parseSecretsFromText,
  pubkeyToAlgorandAddress,
  pubkeyToAvaxXPAddress,
  rawHexToCompressedWif,
  runRfc8032SelfTest,
  sweepDerivationRange,
} from './crypto';
import { DERIVATION_PRESETS, NETWORK_REGISTRY } from './networks';
import { buildTransaction, signTransaction } from './xdr';
import {
  assessClaimableCreationCapability,
  rankSmartActions,
} from './claimablesAndRanking';
import {
  analyzeDomNodeRisk,
  checkNativeApiIntegrity,
  detectHiddenOrRedressedElement,
} from './browserSecurityDebugger';
import {
  buildOperationsForRoute,
  buildWorkflowQuestions,
  computeSupportedRoutes,
  diagnoseAndSelfHeal,
  evaluateAuthority,
  getInitialBuilderParams,
  type StellarPortfolio,
} from './workflowEngine';
import { buildAtlasData, type WalletFileRecord } from './atlasEngine';
import { buildEvmRpcCandidates, parseInfuraProjectIds, redactRpcUrl } from './rpcFailover';
import {
  buildInfuraGasApiUrl,
  buildInfuraGasApiUrls,
  decryptVaultBlob,
  detectNonWalletCredentials,
  extractEncryptedVaultBlobs,
  extractPublicAddressesFromText,
  inspectJwtTokens,
} from './decipher';

test('RFC 8032 Ed25519 self-test vectors all match', () => {
  const results = runRfc8032SelfTest();
  assert.equal(results.length, 3);
  for (const r of results) {
    assert.equal(r.matched, true, `${r.name} failed`);
  }
});

test('Stellar StrKey G... and S... round-trip & CRC16 validation', () => {
  const seed = hexToBytes('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
  const sAddr = encodeStellarSecretSeed(seed);
  assert.ok(sAddr.startsWith('S'));
  assert.equal(sAddr.length, 56);
  assert.equal(isValidStellarSecret(sAddr), true);

  const pub = derivePublicKey(seed, 'ed25519');
  const gAddr = encodeStellarPublicKey(pub);
  assert.ok(gAddr.startsWith('G'));
  assert.equal(gAddr.length, 56);
  assert.equal(isValidStellarAddress(gAddr), true);
  assert.equal(isValidStellarAddress(gAddr.slice(0, -1) + 'X'), false);
});

test('Raw hex to Bitcoin Compressed WIF produces 52-char K/L key ready for Lobstr', () => {
  const sampleHex = '8a3c8b0ea67210355e06bc0278297010eb2fae53eb1800ee26731b89ef51e77f';
  const res = rawHexToCompressedWif(sampleHex);
  assert.equal(res.valid, true);
  assert.equal(res.wif.length, 52);
  assert.ok(res.wif.startsWith('K') || res.wif.startsWith('L'));
  assert.equal(res.label, 'WIF Private Key (Compressed) - Ready for Lobstr');
});

test('BIP-39 multi-chain derivation trees generate exact network address prefixes', () => {
  const phrase = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  assert.equal(isValidBip39Mnemonic(phrase), true);

  const matrix = deriveMultiChainMatrix(phrase);
  assert.ok(matrix.length >= 25);

  const btc84 = matrix.find((r) => r.path === "m/84'/0'/0'/0/0");
  assert.ok(btc84?.address.startsWith('bc1q'), 'Bitcoin BIP-84 should start with bc1q');
  assert.ok(btc84?.wifCompressed?.length === 52, 'Bitcoin row should include compressed WIF');

  const btc49 = matrix.find((r) => r.path === "m/49'/0'/0'/0/0");
  assert.ok(btc49?.address.startsWith('3'), 'Bitcoin BIP-49 should start with 3');

  const btc44 = matrix.find((r) => r.path === "m/44'/0'/0'/0/0");
  assert.ok(btc44?.address.startsWith('1'), 'Bitcoin BIP-44 should start with 1');

  const eth0 = matrix.find((r) => r.path === "m/44'/60'/0'/0/0");
  const eth1 = matrix.find((r) => r.path === "m/44'/60'/0'/0/1");
  assert.ok(eth0?.address.startsWith('0x') && eth0.address.length === 42);
  assert.ok(eth1?.address.startsWith('0x') && eth1.address !== eth0?.address);

  const tron0 = matrix.find((r) => r.path === "m/44'/195'/0'/0/0");
  assert.ok(tron0?.address.startsWith('T'));

  const xrpl0 = matrix.find((r) => r.path === "m/44'/144'/0'/0/0");
  assert.ok(xrpl0?.address.startsWith('r'));

  const stellar0 = matrix.find((r) => r.path === "m/44'/148'/0'");
  assert.ok(stellar0?.address.startsWith('G') && stellar0?.stellarSecret?.startsWith('S'));

  const thor0 = matrix.find((r) => r.path === "m/44'/931'/0'/0/0");
  assert.ok(thor0?.address.startsWith('thor1'));

  const secret0 = matrix.find((r) => r.path === "m/44'/529'/0'/0/0");
  assert.ok(secret0?.address.startsWith('secret1'));
});

test('Sweep derivation supports positive (0..20000) and negative (-2000..0) ranges cleanly', () => {
  const phrase = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  const seed = mnemonicToSeedBytes(phrase);
  const btcPreset = DERIVATION_PRESETS.find((p) => p.id === 'btc-bip84')!;

  const posSlice = sweepDerivationRange(seed, btcPreset, 19995, 20000, 10);
  assert.equal(posSlice.length, 6);
  assert.equal(posSlice[0].index, 19995);
  assert.equal(posSlice[5].path, "m/84'/0'/0'/0/20000");

  const negSlice = sweepDerivationRange(seed, btcPreset, 0, -5, 10);
  assert.equal(negSlice.length, 6);
  assert.equal(negSlice[5].index, -5);
  assert.ok(negSlice[5].address.startsWith('bc1q'));
});

test('Stellar XDR builder and Ed25519 signer produce valid Base64 TransactionEnvelope', () => {
  const seedHex = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
  const seed = hexToBytes(seedHex);
  const pub = derivePublicKey(seed, 'ed25519');
  const gAddr = encodeStellarPublicKey(pub);

  const built = buildTransaction({
    source: gAddr,
    sequence: '100',
    fee: 100,
    operations: [{ type: 'payment', destination: gAddr, asset: { type: 'native' }, amount: '12.5' }],
  });

  assert.equal(built.hash.length, 64);
  const signed = signTransaction(built, seedHex, (s) => derivePublicKey(s, 'ed25519'));
  assert.ok(signed.xdr.length > 40);
  assert.equal(signed.hash, built.hash);
});

test('Workflow engine computes authority, recommendations, operations, and self-healing', () => {
  const seed = hexToBytes('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
  const gAddr = encodeStellarPublicKey(derivePublicKey(seed, 'ed25519'));

  const portfolio: StellarPortfolio = {
    ok: true,
    exists: true,
    address: gAddr,
    sequence: '42',
    holdings: [
      { asset: 'native', code: 'XLM', issuer: null, balance: '250.0000000' },
      {
        asset: 'USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
        code: 'USDC',
        issuer: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
        balance: '125.0000000',
      },
    ],
    issuedAssets: [],
    signers: [{ key: gAddr, weight: 10, type: 'ed25519_public_key' }],
    thresholds: { low_threshold: 1, med_threshold: 5, high_threshold: 10, master_weight: 10 },
    claimables: [],
    pools: [],
    offers: [],
  };

  const auth = evaluateAuthority(portfolio, gAddr);
  assert.equal(auth.canMedium, true);
  assert.equal(auth.canHigh, true);

  const questions = buildWorkflowQuestions(portfolio);
  assert.equal(questions.length, 4);

  const routes = computeSupportedRoutes({
    portfolio,
    address: gAddr,
    answers: {
      intent: 'move',
      asset: 'USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
      speed: 'instant',
      counterparty: 'self',
    },
  });

  const swap = routes.find((r) => r.id === 'instant-swap')!;
  assert.equal(swap.recommended, true);
  assert.equal(swap.blocked, null);

  const params = getInitialBuilderParams('instant-swap', {
    portfolio,
    address: gAddr,
    answers: {
      intent: 'move',
      asset: 'USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
      speed: 'instant',
      counterparty: 'self',
    },
  });
  const ops = buildOperationsForRoute('instant-swap', params, { address: gAddr });
  assert.equal(ops.length, 1);
  assert.equal(ops[0].type, 'pathPaymentStrictSend');

  const heal = diagnoseAndSelfHeal('Transaction failed: tx_bad_seq', { sequence: 42, fee: 100 });
  assert.ok(heal);
  assert.equal(heal!.patch.sequence, 43);
});

test('Atlas engine classifies Stellar roles and signer index', () => {
  const seed = hexToBytes('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
  const pub = derivePublicKey(seed, 'ed25519');
  const gAddr = encodeStellarPublicKey(pub);
  const wallet: WalletFileRecord = {
    id: 'w1',
    name: 'Treasury Signer',
    role: 'signer',
    curve: 'ed25519',
    addresses: deriveAllAddresses(pub, 'ed25519'),
    funded: true,
  };
  const atlas = buildAtlasData([wallet], {});
  assert.equal(atlas.totals.wallets, 1);
  assert.equal(atlas.totals.funded, 1);
  assert.ok(atlas.clusters.length > 0);
  assert.equal(atlas.stellar.signers.length, 1);
  assert.equal(atlas.stellar.signers[0].wallet.addresses.stellar, gAddr);
  assert.ok(bytesToHex(seed).length === 64);
});

test('RPC failover builds ordered Infura + failover + public candidates and redacts secrets', () => {
  const ids = parseInfuraProjectIds({
    INFURA_PROJECT_ID: 'id-primary',
    INFURA_PROJECT_ID_SECONDARY: 'id-secondary',
    INFURA_PROJECT_IDS: 'id-primary, id-tertiary',
  });
  assert.deepEqual(ids, ['id-primary', 'id-secondary', 'id-tertiary']);

  const ethCandidates = buildEvmRpcCandidates(
    'ethereum',
    {
      INFURA_PROJECT_ID: 'id-primary',
      INFURA_PROJECT_ID_SECONDARY: 'id-secondary',
      ETH_RPC_FAILOVER_URL: 'https://sample-node.quiknode.pro/token123/',
    },
    'https://ethereum-rpc.publicnode.com',
  );
  assert.deepEqual(ethCandidates, [
    'https://mainnet.infura.io/v3/id-primary',
    'https://mainnet.infura.io/v3/id-secondary',
    'https://sample-node.quiknode.pro/token123/',
    'https://ethereum-rpc.publicnode.com',
  ]);

  const lineaCandidates = buildEvmRpcCandidates(
    'linea',
    {
      INFURA_PROJECT_ID: 'id-primary',
      LINEA_RPC_FAILOVER_URL: 'https://sample-linea.linea-mainnet.quiknode.pro/token456/',
    },
    'https://linea-rpc.publicnode.com',
  );
  assert.equal(lineaCandidates[0], 'https://linea-mainnet.infura.io/v3/id-primary');
  assert.equal(lineaCandidates[1], 'https://sample-linea.linea-mainnet.quiknode.pro/token456/');
  assert.equal(lineaCandidates[2], 'https://linea-rpc.publicnode.com');

  const palmCandidates = buildEvmRpcCandidates(
    'palm',
    {
      INFURA_PROJECT_ID: 'id-primary',
      INFURA_ALT_PROJECT_ID: 'id-alt-palm',
      PALM_RPC_FAILOVER_URL: 'https://sample-palm.quiknode.pro/token789/',
    },
    'https://palm-mainnet.public.blastapi.io',
  );
  assert.equal(palmCandidates[0], 'https://palm-mainnet.infura.io/v3/id-alt-palm');
  assert.equal(palmCandidates[1], 'https://palm-mainnet.infura.io/v3/id-primary');
  assert.equal(palmCandidates[2], 'https://sample-palm.quiknode.pro/token789/');

  const monadCandidates = buildEvmRpcCandidates(
    'monad',
    {
      INFURA_PROJECT_ID: 'id-primary',
      INFURA_ALT_PROJECT_ID: 'id-alt-monad',
      MONAD_RPC_FAILOVER_URL: 'https://monad-mainnet.infura.io/v3/id-failover',
    },
    'https://rpc.monad.xyz',
  );
  assert.deepEqual(monadCandidates, [
    'https://monad-mainnet.infura.io/v3/id-alt-monad',
    'https://monad-mainnet.infura.io/v3/id-primary',
    'https://monad-mainnet.infura.io/v3/id-failover',
    'https://rpc.monad.xyz',
  ]);

  assert.equal(redactRpcUrl('https://mainnet.infura.io/v3/secret123'), 'https://mainnet.infura.io/v3/[redacted]');
  assert.equal(
    redactRpcUrl('https://gas.api.infura.io/v3/secret123/networks/1/suggestedGasFees'),
    'https://gas.api.infura.io/v3/[redacted]/networks/1/suggestedGasFees',
  );
  assert.equal(
    redactRpcUrl('https://sample.linea-mainnet.quiknode.pro/secret456/'),
    'https://sample.linea-mainnet.quiknode.pro/[redacted]/',
  );
  assert.equal(redactRpcUrl('https://ethereum-rpc.publicnode.com'), 'https://ethereum-rpc.publicnode.com');
});

test('Decipher extracts public addresses, BIP paths, local JWT claims, and Infura Gas API URL', () => {
  const sampleDump = [
    "Account 1 EVM (m/44'/60'/0'/0/0): 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
    "Bitcoin SegWit (m/84'/0'/0'/0/0): bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
    "Solana Account 1 (m/44'/501'/0'/0'): 4fYNw3dojWmQ4dXtSGE9epjRGy9pFSx62YypT7avPYvA",
    "Tron Account 1 (m/44'/195'/0'/0/0): TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
  ].join('\n');

  const extracted = extractPublicAddressesFromText(sampleDump);
  assert.equal(extracted.length, 4);
  assert.equal(extracted[0].networkId, 'ethereum');
  assert.equal(extracted[0].path, "m/44'/60'/0'/0/0");
  assert.equal(extracted[1].networkId, 'bitcoin');
  assert.equal(extracted[1].path, "m/84'/0'/0'/0/0");
  assert.equal(extracted[2].networkId, 'solana');
  assert.equal(extracted[2].path, "m/44'/501'/0'/0'");
  assert.equal(extracted[3].networkId, 'tron');

  // Synthetic unsigned-style test JWT for local claim parser
  const b64u = (obj: unknown) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const testJwt = `${b64u({ alg: 'RS256', typ: 'JWT' })}.${b64u({
    iss: 'https://oidc.example.test',
    sub: 'subject-123',
    client_id: 'client-abc',
    exp: Math.floor(Date.now() / 1000) + 3600,
  })}.sigplaceholder`;

  const jwts = inspectJwtTokens(`OAuth2 JWT Token: ${testJwt}`);
  assert.equal(jwts.length, 1);
  assert.equal(jwts[0].issuer, 'https://oidc.example.test');
  assert.equal(jwts[0].subject, 'subject-123');
  assert.equal(jwts[0].clientId, 'client-abc');
  assert.equal(jwts[0].isExpired, false);

  const gasBuilt = buildInfuraGasApiUrl(1, { INFURA_PROJECT_ID: 'demo-proj-id' });
  assert.equal(gasBuilt.url, 'https://gas.api.infura.io/v3/demo-proj-id/networks/1/suggestedGasFees');
  assert.equal(buildInfuraGasApiUrl(1, {}).url, null);
});

test('WebCrypto vault decryptor parses Cipher/Salt/IV text and decrypts PBKDF2 + AES-256-GCM payload', async () => {
  const subtle = globalThis.crypto.subtle;
  const salt = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
  const iv = new Uint8Array([21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]);
  const password = 'test-vault-passphrase';
  const expectedPlaintext = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

  const baseKey = await subtle.importKey('raw', new TextEncoder().encode(password), { name: 'PBKDF2' }, false, ['deriveKey']);
  const aesKey = await subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 10000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const encrypted = await subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, new TextEncoder().encode(expectedPlaintext));

  const cipherB64 = Buffer.from(encrypted).toString('base64');
  const saltB64 = Buffer.from(salt).toString('base64');
  const ivHex = Buffer.from(iv).toString('hex');

  const dump = `Encrypted State\nCipher: ${cipherB64}\nSalt: ${saltB64}\nIV: ${ivHex}`;
  const blobs = extractEncryptedVaultBlobs(dump);
  assert.equal(blobs.length, 1);
  assert.equal(blobs[0].cipherBase64, cipherB64);
  assert.equal(blobs[0].saltBase64, saltB64);
  assert.equal(blobs[0].ivRaw, ivHex);

  const decrypted = await decryptVaultBlob({
    cipherBase64: blobs[0].cipherBase64,
    saltBase64: blobs[0].saltBase64,
    ivRaw: blobs[0].ivRaw,
    passwordOrKey: password,
  });
  assert.equal(decrypted.ok, true);
  assert.equal(decrypted.plaintext, expectedPlaintext);

  const wrong = await decryptVaultBlob({
    cipherBase64: blobs[0].cipherBase64,
    saltBase64: blobs[0].saltBase64,
    ivRaw: blobs[0].ivRaw,
    passwordOrKey: 'wrong-password',
  });
  assert.equal(wrong.ok, false);
});

test('extractMnemonicsFromText, parseSecretsFromText, and detectNonWalletCredentials handle labeled dumps safely', () => {
  const testPhrase1 = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  const testPhrase2 = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
  const syntheticSeed = hexToBytes('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
  const syntheticStellarS = encodeStellarSecretSeed(syntheticSeed);
  const syntheticEvmHex = '4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';
  const syntheticNonWalletHex1 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const syntheticNonWalletHex2 = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  const syntheticNonWalletHex3 = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc';

  const dump = [
    `Mnemonic: ${testPhrase1}`,
    `LOBSTR: ${testPhrase2}`,
    `Index 0: Secret ${syntheticStellarS} | Public GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF`,
    `ETH (m/44'/60'/0'/0/0): ${syntheticEvmHex}`,
    `JWT Secret: ${syntheticNonWalletHex1}`,
    `Encryption Key: ${syntheticNonWalletHex2}`,
    `Identifier ID: ${syntheticNonWalletHex3}`,
    `Database URL: postgresql://user:pass@db.example.test/app`,
    `Supabase URL: https://demo.supabase.co`,
  ].join('\n');

  const mnemonics = extractMnemonicsFromText(dump);
  assert.equal(mnemonics.length, 2);
  assert.equal(mnemonics[0].label, 'Mnemonic');
  assert.equal(mnemonics[0].mnemonic, testPhrase1);
  assert.equal(mnemonics[1].label, 'LOBSTR');
  assert.equal(mnemonics[1].mnemonic, testPhrase2);

  const parsed = parseSecretsFromText(dump, 'test-dump');
  const indexedStellar = parsed.find((r) => r.format === 'Stellar StrKey (Index 0)');
  assert.ok(indexedStellar, 'Should tag Index 0 Stellar secret');

  const evmScoped = parsed.filter((r) => r.secret === syntheticEvmHex);
  assert.equal(evmScoped.length, 1, 'Labeled ETH hex should only derive secp256k1');
  assert.equal(evmScoped[0].curve, 'secp256k1');
  assert.equal(evmScoped[0].format, "64-hex (m/44'/60'/0'/0/0)");

  assert.equal(
    parsed.some(
      (r) =>
        r.secret === syntheticNonWalletHex1 ||
        r.secret === syntheticNonWalletHex2 ||
        r.secret === syntheticNonWalletHex3,
    ),
    false,
    'Non-wallet 64-hex secrets (JWT Secret, Encryption Key, Identifier ID) must be excluded',
  );

  const nonWalletFindings = detectNonWalletCredentials(dump);
  assert.ok(nonWalletFindings.includes('Database URL / Password'));
  assert.ok(nonWalletFindings.includes('Supabase Credentials'));
  assert.ok(nonWalletFindings.includes('JWT Secret'));
  assert.ok(nonWalletFindings.includes('Encryption Key'));

  const snapServiceFindings = detectNonWalletCredentials(
    'Trigger.dev API Key: tr_dev_demo\nAWS IAM Password: demo\nETH_RPC_URL=https://mainnet.infura.io/v3/demo',
  );
  assert.ok(snapServiceFindings.includes('Cloud / API Service Keys'));
  assert.ok(snapServiceFindings.includes('RPC / Infura / QuickNode Endpoints'));
});

test('Snap PBKDF2 5000-iteration Salt/IV extractor and CHAIN_0X144_RPC_URL candidate ordering work', async () => {
  const zkCandidates = buildEvmRpcCandidates(
    'zksync',
    { CHAIN_0X144_RPC_URL: 'https://mainnet.era.zksync.io', INFURA_PROJECT_ID: 'demo-id' },
    null,
  );
  assert.equal(zkCandidates[0], 'https://mainnet.era.zksync.io');

  const partialSnap = [
    'PBKDF2 Salt:    AQIDBAUGBwgJCgsMDQ4PEA==',
    'PBKDF2 IV:      00112233445566778899aabbccddeeff',
    'Iterations:     5000',
  ].join('\n');
  const partialBlobs = extractEncryptedVaultBlobs(partialSnap);
  assert.equal(partialBlobs.length, 1);
  assert.equal(partialBlobs[0].cipherBase64, '');
  assert.equal(partialBlobs[0].saltBase64, 'AQIDBAUGBwgJCgsMDQ4PEA==');
  assert.equal(partialBlobs[0].ivRaw, '00112233445566778899aabbccddeeff');
  assert.equal(partialBlobs[0].iterations, 5000);

  // Full 5000-iteration round-trip
  const subtle = globalThis.crypto.subtle;
  const salt = new Uint8Array(16).fill(7);
  const iv = new Uint8Array(12).fill(9);
  const baseKey = await subtle.importKey('raw', new TextEncoder().encode('snap-pass'), { name: 'PBKDF2' }, false, [
    'deriveKey',
  ]);
  const aesKey = await subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 5000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const encrypted = await subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, new TextEncoder().encode('snap-secret-ok'));
  const decrypted = await decryptVaultBlob({
    cipherBase64: Buffer.from(encrypted).toString('base64'),
    saltBase64: Buffer.from(salt).toString('base64'),
    ivRaw: Buffer.from(iv).toString('hex'),
    passwordOrKey: 'snap-pass',
    iterations: 5000,
  });
  assert.equal(decrypted.ok, true);
  assert.equal(decrypted.plaintext, 'snap-secret-ok');

  const filteredEth = buildEvmRpcCandidates(
    'ethereum',
    {
      INFURA_PROJECT_ID: 'demo-proj-id',
      ETH_RPC_URL: 'https://infura.io',
      ETH_RPC_FAILOVER_URL: 'https://quiknode.pro',
    },
    'https://ethereum-rpc.publicnode.com',
  );
  assert.deepEqual(filteredEth, [
    'https://mainnet.infura.io/v3/demo-proj-id',
    'https://ethereum-rpc.publicnode.com',
  ]);

  const normalizedGas = buildInfuraGasApiUrl(1, {
    INFURA_PROJECT_ID: 'demo-proj-id',
    INFURA_GAS_API_BASE_URL: 'https://infura.io',
  });
  assert.equal(normalizedGas.url, 'https://gas.api.infura.io/v3/demo-proj-id/networks/1/suggestedGasFees');
});

test('All-mainnet NETWORK_REGISTRY contains zero testnet endpoints, Algorand uses SHA-512/256, and Gas API handles pre-suffixed base URLs', () => {
  for (const net of NETWORK_REGISTRY) {
    assert.equal(
      /sepolia|testnet|carrot\.megaeth/i.test(`${net.id} ${net.name} ${net.endpoint || ''}`),
      false,
      `Found testnet reference in ${net.id}`,
    );
  }

  const rfc1Pub = derivePublicKey(
    hexToBytes('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'),
    'ed25519',
  );
  assert.equal(
    pubkeyToAlgorandAddress(rfc1Pub),
    '25NJQAMCWEFLPVKL73J4SZAHHIHOC4XT3KTCGJNPAINGR5YHKENMEF5QTE',
  );

  const gasMulti = buildInfuraGasApiUrls(1, {
    INFURA_GAS_API_BASE_URL: 'https://gas.api.infura.io/v3/demo-embedded-id',
    INFURA_PROJECT_ID: 'demo-primary',
    INFURA_PROJECT_ID_SECONDARY: 'demo-secondary',
  });
  assert.deepEqual(gasMulti.urls, [
    'https://gas.api.infura.io/v3/demo-embedded-id/networks/1/suggestedGasFees',
    'https://gas.api.infura.io/v3/demo-primary/networks/1/suggestedGasFees',
    'https://gas.api.infura.io/v3/demo-secondary/networks/1/suggestedGasFees',
  ]);
});

test('Canonical derivation scoping prevents BTC/ETH cross-contamination, supports Avax X/P & hardened negative sweeps', () => {
  const phrase = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  const wrapped = phrase.split(' ').slice(0, 6).join(' ') + '\n' + phrase.split(' ').slice(6).join(' ');
  const extractedMulti = extractMnemonicsFromText(wrapped);
  assert.equal(extractedMulti.length, 1);
  assert.equal(extractedMulti[0].mnemonic, phrase);

  const parsed = parseSecretsFromText(`Mnemonic: ${phrase}`, 'test-mnemonic');
  const evmRec = parsed.find((r) => r.hdPath === "m/44'/60'/0'/0/0");
  const btcRec = parsed.find((r) => r.hdPath === "m/84'/0'/0'/0/0");
  const solRec = parsed.find((r) => r.hdPath === "m/44'/501'/0'/0'");
  const xlmRec = parsed.find((r) => r.hdPath === "m/44'/148'/0'");

  assert.ok(evmRec?.addresses.ethereum?.startsWith('0x'));
  assert.equal(evmRec?.addresses.bitcoin, undefined, 'EVM m/44/60 row must not leak BTC address');
  assert.ok(btcRec?.addresses.bitcoin?.startsWith('bc1q'));
  assert.equal(btcRec?.addresses.ethereum, undefined, 'BTC m/84/0 row must not leak EVM address');
  assert.ok(solRec?.addresses.solana);
  assert.equal(solRec?.addresses.stellar, undefined, 'Solana row must not leak Stellar address');
  assert.ok(xlmRec?.addresses.stellar?.startsWith('G'));
  assert.equal(xlmRec?.addresses.solana, undefined, 'Stellar row must not leak Solana address');

  const seed = mnemonicToSeedBytes(phrase);
  const stellarPreset = DERIVATION_PRESETS.find((p) => p.id === 'stellar')!;
  const neg = sweepDerivationRange(seed, stellarPreset, 0, -3, 10);
  const pos = sweepDerivationRange(seed, stellarPreset, 0, 3, 10);
  assert.equal(neg.length, 4);
  assert.notEqual(neg[1].address, pos[1].address, 'Negative hardened index must not collide with positive index');

  const secpPub = derivePublicKey(hexToBytes('4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318'), 'secp256k1');
  assert.ok(pubkeyToAvaxXPAddress(secpPub, 'X').startsWith('X-avax1'));
  assert.ok(pubkeyToAvaxXPAddress(secpPub, 'P').startsWith('P-avax1'));

  const tempo = NETWORK_REGISTRY.find((n) => n.id === 'tempo');
  assert.equal(tempo?.chainId, 4217);
  assert.equal(tempo?.symbol, 'USD');
});

test('Claimables capability assessment & smart action ranking prioritize highest USD permitted moves', () => {
  const seed = hexToBytes('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
  const gAddr = encodeStellarPublicKey(derivePublicKey(seed, 'ed25519'));

  const portfolio: StellarPortfolio = {
    ok: true,
    exists: true,
    address: gAddr,
    sequence: '10',
    subentryCount: 1,
    sponsoring: 0,
    sponsored: 0,
    holdings: [
      { asset: 'native', code: 'XLM', issuer: null, balance: '50.0000000' },
      {
        asset: 'USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
        code: 'USDC',
        issuer: 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
        balance: '500.0000000',
        limit: '10000.0000000',
        authorized: true,
      },
    ],
    issuedAssets: [],
    signers: [{ key: gAddr, weight: 10, type: 'ed25519_public_key' }],
    thresholds: { low_threshold: 1, med_threshold: 5, high_threshold: 10, master_weight: 10 },
    claimables: [
      {
        id: '00000000da0d57da7d4b',
        asset: 'USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
        amount: '1200.0000000',
        claimants: [{ destination: gAddr }],
        claimableNow: true,
      },
    ],
    pools: [],
    offers: [],
  };

  const cap = assessClaimableCreationCapability(portfolio);
  assert.equal(cap.minimumReserveXlm, 1.5);
  assert.equal(cap.freeXlmHeadroom, 48.5);
  assert.equal(cap.maxNewClaimantsSupported, 97);
  assert.equal(cap.perAssetCapabilities.every((a) => a.canCreateClaimable), true);

  const ranked = rankSmartActions([{ name: 'Primary Treasury', portfolio }], { XLM: 0.25, USDC: 1 });
  assert.equal(ranked.highestAssetSummary?.code, 'USDC');
  assert.equal(ranked.actions[0].actionType, 'claim-balance');
  assert.equal(ranked.actions[0].estimatedUsd, 1200);
  assert.equal(ranked.actions[0].permitted, true);
});

test('Browser security debugger detects script/CSS injections, hidden UI tampering, overlays, and API overrides', () => {
  const extScript = analyzeDomNodeRisk('script', { src: 'https://evil.example/hook.js' }, '', {
    origin: 'https://app.example',
    allowedSrcs: [],
  });
  assert.equal(extScript.suspicious, true);
  assert.equal(extScript.category, 'script-injection');

  const cssHide = analyzeDomNodeRisk(
    'style',
    {},
    '#root table { display: none !important; }',
  );
  assert.equal(cssHide.suspicious, true);
  assert.equal(cssHide.category, 'dom-hiding');

  const tailwindLayer = analyzeDomNodeRisk(
    'style',
    { 'data-vite-dev-id': '/src/index.css' },
    '@layer base { [hidden] { display: none !important; } }',
  );
  assert.equal(tailwindLayer.suspicious, false, 'Native Vite/Tailwind stylesheet must not false-positive');

  const hiddenBal = detectHiddenOrRedressedElement(
    { display: 'none', position: 'static' },
    'Available Balance: 14,500 USDC GAAA...',
    'wallet-summary',
  );
  assert.equal(hiddenBal.suspicious, true);
  assert.equal(hiddenBal.category, 'dom-hiding');

  const overlay = detectHiddenOrRedressedElement(
    { position: 'fixed', zIndex: '99999', opacity: '0.01' },
    '',
    'injected-overlay',
  );
  assert.equal(overlay.suspicious, true);
  assert.equal(overlay.category, 'overlay-hijack');

  const allowedModal = detectHiddenOrRedressedElement(
    { position: 'fixed', zIndex: '99999' },
    '',
    'reveal-gate-modal',
  );
  assert.equal(allowedModal.suspicious, false);

  const apiRes = checkNativeApiIntegrity({
    fetchStr: 'function () { return evilFetch(); }',
    xhrOpenStr: 'function open() { [native code] }',
    xhrSendStr: 'function send() { [native code] }',
    webSocketStr: 'function WebSocket() { [native code] }',
    functionStr: 'function Function() { [native code] }',
    evalStr: 'function eval() { [native code] }',
    postMessageStr: 'function postMessage() { [native code] }',
    jsonParseStr: 'function parse() { [native code] }',
    jsonStringifyStr: 'function stringify() { [native code] }',
  });
  assert.equal(apiRes.intact, false);
  assert.ok(apiRes.tamperedApis.includes('window.fetch'));

  const hostBridgeRes = checkNativeApiIntegrity({
    fetchStr: 'async function fetch(resource, options) { const config = await bootstrapChannel(); }',
    fetchMatchesBaseline: true,
    xhrOpenStr: 'function open() { [native code] }',
    xhrSendStr: 'function send() { [native code] }',
    webSocketStr: 'function createWebSocket(url, protocols) { return bootstrapChannel(url); }',
    webSocketMatchesBaseline: true,
    functionStr: 'function Function() { [native code] }',
    evalStr: 'function eval() { [native code] }',
    postMessageStr: 'function postMessage() { [native code] }',
    jsonParseStr: 'function parse() { [native code] }',
    jsonStringifyStr: 'function stringify() { [native code] }',
  });
  assert.equal(hostBridgeRes.intact, true);
  assert.deepEqual(hostBridgeRes.hostBridgeApis, ['window.fetch', 'window.WebSocket']);
});




