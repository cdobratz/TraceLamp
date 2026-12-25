# Changelog

## Unreleased

## 0.2.0 - 2026-12-25

### Breaking

- Rule ids now use the `tracelamp/` prefix (`tracelamp/shell-execution` and the rest). Rename any `recon:ignore` comments and any `recon/` ids in baselines or SARIF results.
- The `recon` command, `~/.config/recon/config.toml`, and `.reconignore` are removed. Use `tracelamp`, `~/.config/tracelamp/config.toml`, and `.tracelampignore`.
- Findings no longer mention or link to AzGuard. Cloud-spend remediation is to use least-privilege cloud roles.

### Added

- Added a composite GitHub Action in `action/` that downloads a release archive, verifies `SHA256SUMS`, scans with an optional baseline, and can upload SARIF. Example workflows are in `docs/github-action.md`.
- `tracelamp/agent-cloud-spend` also flags Stripe live secret keys (`STRIPE_SECRET_KEY`, `STRIPE_API_KEY`, `STRIPE_RESTRICTED_KEY`, `sk_live_` / `rk_live_` values, charge tools, and `stripe` charge commands). Test and publishable keys do not match.
- Warp can run TraceLamp over stdio inside `TRACELAMP_SCAN_ROOT`. `.warp/.mcp.json` is attributed to Warp. MCP header values are not copied into findings.
- Mono Bone logo, favicon set, and monochrome accent on the product site.

### Changed

- `tracelamp mcp serve --transport http` binds `127.0.0.1` by default. The previous default was `0.0.0.0`. The host allowlist is `localhost`, `127.0.0.1`, and `::1`.
- The site install section links to the v0.2.0 GitHub release.

## 0.1.0

- Added a static product site (`site/`) for Cloudflare Workers Static Assets, and a release workflow that builds `tracelamp` archives when a matching version tag is pushed. v0.1.0 archives were published on the GitHub release.
- Renamed the product from Recon to TraceLamp (https://tracelamp.dev).
- Relicensed under the Apache License, Version 2.0.
