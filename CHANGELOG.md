# Changelog

All notable changes to `wallet-guard` are documented in this file.

## [0.6.0] - 2026-12-26

### Added
- `evm-nft-approvals` CLI subcommand and `evm.nft_approvals()` scanner to detect active ERC-721 / ERC-1155 `ApprovalForAll` operators and flag EOA operators, with full JSON, Markdown, SARIF 2.1.0, and GitHub Action support.
- `--last-blocks <N>` rolling block window on `evm-approvals` and `evm-nft-approvals` (plus `last-blocks` input in `action.yml`) for scheduled CI monitoring without hardcoding block numbers.
- Homoglyph (Cyrillic/Greek look-alikes) and invisible Unicode character spoofing detection across both EVM and Solana token checks (`WG-UNICODE-SPOOFING` in SARIF).
- Automatic exponential-backoff retries in `wallet_guard/rpc.py` for transient HTTP 429/502/503/504 responses and network timeouts.

## [0.5.0] - 2026-12-26

### Added
- Reusable composite GitHub Action (`action.yml`) supporting `evm-approvals`, `evm-token`, `solana-scan`, and `solana-mint` with automatic `$GITHUB_STEP_SUMMARY` Markdown output and SARIF file export.
- `--format {json,markdown,sarif}` and `--output <path>` flags across all CLI scan subcommands, including SARIF 2.1.0 output (`wallet_guard/report.py`) compatible with GitHub Code Scanning.
- Dual-chain browser scanner in `docs/index.html` adding **EVM Token** and **EVM Approvals** tabs alongside **Solana Wallet** scanning with zero external dependencies.

### Fixed
- Browser scanner `scanSolana()` now marks missing mints as failed and sets the scan incomplete when `getMultipleAccounts` returns a truncated or non-array `value`.
- Browser JSON-RPC helper now validates HTTP status codes and rejects non-object JSON-RPC responses.

## [0.4.0] - 2026-12-26

### Added
- `--rpc-url` flag on `evm-approvals`, `evm-token`, `solana-scan`, and `solana-mint` so users can query private or custom RPC endpoints directly from the CLI.
- `--step` flag on `evm-approvals` to tune `eth_getLogs` chunk size against strict RPC limits.
- `--fail-on-risk` flag (exit code `2`) for automated CI and monitoring checks when risk flags or incomplete scans are detected.
- `--version` flag and complete PEP 621 `pyproject.toml` packaging metadata.
- GitHub Actions CI test matrix across Python 3.10–3.13, plus `SECURITY.md` and `CONTRIBUTING.md`.

### Fixed
- Solana `scan()` now records missing mint accounts and sets `incomplete: true` if `getMultipleAccounts` returns a truncated or non-list `value` array.
- EVM `approvals()` now validates non-negative block bounds and positive `step` values.
- JSON-RPC client validates object responses and reports the current package version in `User-Agent`.

## [0.3.0] - 2026-11-16
- Added static browser scanner on GitHub Pages (`docs/index.html`) for read-only client-side Solana inspection.
- Added canonical regulated stablecoin (`USDG`, `PYUSD`) handling as `expected` controls instead of false alarms.

## [0.2.0] - 2026-11-08
- Added Solana SPL and Token-2022 mint extension risk detection (`PermanentDelegate`, `TransferHook`, `MintCloseAuthority`, `TransferFeeConfig`, `DefaultAccountState`, `Pausable`, `NonTransferable`) and stablecoin impersonation checks.

## [0.1.0] - 2026-11-07
- Initial release with read-only EVM ERC-20 approval scanning, spoofed token detection, and optional x402 payment-gated HTTP endpoint.
