# Security Summary

Parallax was hardened across server persistence, API response surfaces, multi-chain derivation, client background ingestion, and live browser runtime defense:

1. **Mandatory AES-256-GCM Encryption at Rest & Git Exclusion (`/server.ts`, `/.gitignore`)**
   - Configured `.gitignore` to exclude `.parallax-data/` so local wallet databases and auto-generated keys cannot be committed.
   - Enforced AES-256-GCM authenticated encryption in `server.ts` (`readStore` / `writeStore` via `resolveStoreAesKey`) using either `APP_ENCRYPTION_KEY` or an auto-provisioned `0600` `.parallax-data/.store.key` keyfile when `APP_ENCRYPTION_KEY` is absent.

2. **Secret Redaction & Explicit Unlock Gate (`/server.ts`, `/src/components/RevealGateModal.tsx`, `/src/components/MasterDashboardTable.tsx`)**
   - `GET /api/wallets`, `POST /api/wallets`, and `POST /api/wallets/batch` now pass every record through `redactWalletForApi`, stripping plaintext `secret` and `phrase` fields while exposing `hasSecret: true`.
   - Added `POST /api/wallets/:id/secret`, requiring the explicit `X-Parallax-Confirm: reveal-secret` header before returning sensitive key material to `RevealGateModal` (which requires typing `REVEAL`) or in-tab signing in `WorkflowPage` and `WizardPage`.
   - Removed raw secret caching (`PENDING_QUEUE_STORAGE_KEY`) from `localStorage` in `/src/lib/uploadManager.ts`, storing only non-secret upload job metadata in IndexedDB (`parallax-jobs`).

3. **SSRF & Same-Origin CSRF Protections (`/server.ts`)**
   - Replaced synchronous URL checks with `validateExternalUrlStrict`, validating protocol, blocking loopback/link-local/RFC-1918/IPv4-mapped/numeric IPs, and resolving hostnames via `dns.lookup` before connecting to external endpoints (`fetchWithTimeout(..., { redirect: 'manual' })`).
   - Added a same-origin guard on all non-GET `/api/*` mutations verifying `Origin` matches `Host`.

4. **Mock Removal, Canonical SLIP-0044 Derivation & Mainnet-Only Enforcement (`/src/lib/networks.ts`, `/src/lib/crypto.ts`, `/src/pages/BatchPage.tsx`, `/src/pages/PortfolioPage.tsx`, `/src/pages/ConsolePage.tsx`)**
   - Cleared hardcoded test key defaults from `BatchPage.tsx` (moved behind an explicit `Load RFC Vectors` trigger).
   - Fixed derivation scoping (`buildScopedAddressesForPath`, `deriveCanonicalSeedAddresses`, `sweepDerivationRange`) to prevent cross-chain address contamination across BIP-39 paths, support `xprv` and Avalanche X/P Bech32, enforce distinct hardened negative indices, and prevent adjacent single-line mnemonics from merging.
   - Restricted `NETWORK_REGISTRY` strictly to mainnet networks matching the MetaMask state log verification (zero testnets).
   - Standardized simulated/dry-run multi-chain staging records to report `'staged'` rather than conflating dry runs with `'landed'` ledger executions, and wired `ConsolePage` network removal to `DELETE /api/custom-networks/:id`.

5. **Unrestricted Web Worker Upload, Claimables Authority, Smart Action Ranking & Continuous Browser Security Debugger**
   - Moved file chunk scanning into `/src/workers/scanWorker.ts` (`scanUploadedFiles`) with 2 MiB overlapping slices, no file-size or character caps, IndexedDB job persistence, and automatic transition actions into `/workflow?tab=claimables`.
   - Added `/src/lib/claimablesAndRanking.ts` (`assessClaimableCreationCapability`, `rankSmartActions`) and integrated `Claimable Balances` & `Ranked Moves` inside `/src/pages/WorkflowPage.tsx` with stated-balance table shortcuts.
   - Added `/src/lib/browserSecurityDebugger.ts` and `/src/components/BotDrawers.tsx` providing two separate AI assistants (`/api/ai/assist` and `/api/ai/security-debugger`) plus continuous DOM/CSS/overlay/API-override scanning with Quarantine & Native API Freeze controls.

## PoC Verification

- **Unit & Integration Tests (`npx tsx --test src/lib/*.test.ts`)**: Passed **28 / 28** tests (`0` failures), covering RFC 8032 Ed25519 vectors, StrKey/WIF encoding, canonical SLIP-0044 scoping (no EVM/BTC/SOL/XLM cross-contamination), hardened negative sweep uniqueness, Avalanche X/P Bech32, claimables reserve/authority calculations, smart action ranking, binary/unrestricted file scanning, and DOM/CSS/API integrity detectors.
- **Type Check & Build (`compile_applet` & `lint_applet`)**: Both `npm run build` and `tsc --noEmit` completed with exit code `0`.
- **Live Server API Verification (`PORT=3099 npx tsx server.ts`)**:
  - `GET /api/config/status` verified `encryptionAtRestEnabled: true` (`encryptionSource: "auto-keyfile"`).
  - `GET /api/wallets` confirmed `51` wallets returned with `hasSecret: true` and `secret: undefined`.
  - `POST /api/wallets/wallet-rfc-1/secret` without `X-Parallax-Confirm: reveal-secret` returned HTTP `403`.
  - `POST /api/custom-networks` targeting `http://169.254.169.254/latest/meta-data/` returned HTTP `400` (`Private, loopback, numeric-IP, or link-local endpoints are blocked`).
  - `POST /api/ai/security-debugger` verified live route availability and clean key-configuration reporting (`503 MISSING_GEMINI_API_KEY` when key is unset in test environment).
