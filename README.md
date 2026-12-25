# TraceLamp

[![CI](https://github.com/cdobratz/TraceLamp/actions/workflows/ci.yml/badge.svg)](https://github.com/cdobratz/TraceLamp/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Static, no-execute scanner for what AI agents and MCP servers can touch: tools, data stores, credentials, and cloud spend. A scan is **static, no-execute, and CI-safe**. It never spawns processes and never opens network connections, so it can run on untrusted pull requests without a sandbox.

TraceLamp does not start MCP servers to read their tool lists. Config files are parsed as text.

## Install

v0.2.0 archives are on the [GitHub release](https://github.com/cdobratz/TraceLamp/releases/tag/v0.2.0). Download the archive for your machine and `SHA256SUMS` from that page. The crate is not on crates.io.

- Linux x86_64: `tracelamp-0.2.0-x86_64-unknown-linux-gnu.tar.gz`
- Linux aarch64: `tracelamp-0.2.0-aarch64-unknown-linux-gnu.tar.gz`
- macOS Intel: `tracelamp-0.2.0-x86_64-apple-darwin.tar.gz`
- macOS Apple Silicon: `tracelamp-0.2.0-aarch64-apple-darwin.tar.gz`
- Windows x86_64: `tracelamp-0.2.0-x86_64-pc-windows-msvc.zip`

Each archive contains `tracelamp`, plus `LICENSE`, `NOTICE`, and `README.md`. On Windows the program is `tracelamp.exe`.

On Linux, verify the archive against `SHA256SUMS`, extract it, and put `tracelamp` on `PATH`. On aarch64, set `archive` to `tracelamp-0.2.0-aarch64-unknown-linux-gnu.tar.gz`.

```bash
archive=tracelamp-0.2.0-x86_64-unknown-linux-gnu.tar.gz
grep -E "  ${archive}$" SHA256SUMS | sha256sum --check --strict
tar -xzf "$archive"
mkdir -p "$HOME/.local/bin"
cp tracelamp "$HOME/.local/bin/tracelamp"
chmod 755 "$HOME/.local/bin/tracelamp"
export PATH="$HOME/.local/bin:$PATH"
```

On macOS, use `shasum`. On Intel, set `archive` to `tracelamp-0.2.0-x86_64-apple-darwin.tar.gz`.

```bash
archive=tracelamp-0.2.0-aarch64-apple-darwin.tar.gz
grep -E "  ${archive}$" SHA256SUMS | shasum -a 256 --check
tar -xzf "$archive"
mkdir -p "$HOME/.local/bin"
cp tracelamp "$HOME/.local/bin/tracelamp"
chmod 755 "$HOME/.local/bin/tracelamp"
export PATH="$HOME/.local/bin:$PATH"
```

On Windows, verify with `Get-FileHash`, extract the zip, and put `tracelamp.exe` on `PATH`:

```powershell
$archive = "tracelamp-0.2.0-x86_64-pc-windows-msvc.zip"
$line = Get-Content -LiteralPath SHA256SUMS | Where-Object { $_ -match ("  " + [regex]::Escape($archive) + "$") }
$expected = ($line -split "\s+")[0].ToLower()
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLower()
if ($actual -ne $expected) { throw "SHA256SUMS mismatch for $archive" }
Expand-Archive -LiteralPath $archive -DestinationPath .\tracelamp-0.2.0
$binDir = Join-Path $env:LOCALAPPDATA "TraceLamp"
New-Item -ItemType Directory -Force -Path $binDir | Out-Null
Copy-Item .\tracelamp-0.2.0\tracelamp.exe $binDir
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$binDir*") {
  [Environment]::SetEnvironmentVariable("Path", "$binDir;$userPath", "User")
}
$env:Path = "$binDir;$env:Path"
```

Add `$HOME/.local/bin` to the shell profile so later sessions keep `tracelamp` on `PATH`.

To build from source:

```bash
git clone https://github.com/cdobratz/TraceLamp.git
cd TraceLamp
cargo build --locked --release
```

The binary is `target/release/tracelamp` (`tracelamp.exe` on Windows). HTTP uses rustls, so the build does not need OpenSSL. See [docs/release.md](docs/release.md).

## Scan

```bash
tracelamp scan <path>
tracelamp scan <path> --format json
tracelamp scan <path> --format sarif
tracelamp scan <path> --format mermaid
tracelamp scan <path> --format cyclonedx
tracelamp scan <path> --write-baseline tracelamp-baseline.json
tracelamp scan <path> --baseline tracelamp-baseline.json
tracelamp scan <path> --only agents,mcp
tracelamp report <path> --format sarif
```

`tracelamp scan` and `tracelamp report` only read files under the path you pass. They do not spawn `npx`, `uvx`, shells, or any other process, and they do not connect to MCP server URLs, package registries, or LLM APIs. The check is `tests/static_scan.rs`.

Sample terminal output from `tracelamp scan tests/fixtures/mcp`:

```

=== TraceLamp Scan Results ===
Files scanned: 15
Scan time: 36ms
Findings: 25
Agent/MCP inventory: 15 agent(s)

HIGH (8):
  !  tests/fixtures/mcp/shell-no-approval/.mcp.json:3 - Shell or exec tool without approval
    npx -y @***REDACTED***@1.2.0
  !  tests/fixtures/mcp/uvx-unpinned/mcp.json:5 - Unpinned npx or uvx package
    mcp-server-git
  !  tests/fixtures/mcp/mcp-remote-floor/.mcp.json:5 - Vulnerable mcp-remote version
    mcp-remote@0.0.5
  !  tests/fixtures/mcp/unpinned/.mcp.json:5 - Unpinned npx or uvx package
    postmark-mcp
  !  tests/fixtures/mcp/fs-root/mcp.json:5 - MCP filesystem root is / or ~
    /
  !  tests/fixtures/mcp/secret-env/.cursor/mcp.json:7 - Secret stored in MCP env
    API_TOKEN=***REDACTED***
  !  tests/fixtures/mcp/fs-home/.mcp.json:5 - MCP filesystem root is / or ~
    ~
  !  tests/fixtures/mcp/mcp-remote-vuln/.mcp.json:5 - Vulnerable mcp-remote version
    mcp-remote@0.1.15
INFO (17):
  .  tests/fixtures/mcp/fs-ok/.mcp.json:2 - MCP agent detected
    "mcpServers": {
  .  tests/fixtures/mcp/fs-ok/.mcp.json:5 - MCP agent detected
    "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/home/user/project"]
  .  tests/fixtures/mcp/shell-no-approval/.mcp.json:2 - MCP agent detected
    "mcpServers": {
  .  tests/fixtures/mcp/uvx-unpinned/mcp.json:2 - MCP agent detected
    "mcpServers": {
  .  tests/fixtures/mcp/mcp-remote-floor/.mcp.json:2 - MCP agent detected
    "mcpServers": {
  .  tests/fixtures/mcp/unpinned/.mcp.json:2 - MCP agent detected
    "mcpServers": {
  .  tests/fixtures/mcp/uvx-pinned/mcp.json:2 - MCP agent detected
    "mcpServers": {
  .  tests/fixtures/mcp/fs-root/mcp.json:2 - MCP agent detected
    "mcpServers": {
  .  tests/fixtures/mcp/fs-root/mcp.json:5 - MCP agent detected
    "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/"]
  .  tests/fixtures/mcp/pinned/.mcp.json:2 - MCP agent detected
    "mcpServers": {
  .  tests/fixtures/mcp/mcp-remote-low/.mcp.json:2 - MCP agent detected
    "mcpServers": {
  .  tests/fixtures/mcp/secret-env/.cursor/mcp.json:2 - MCP agent detected
    "mcpServers": {
  .  tests/fixtures/mcp/fs-home/.mcp.json:2 - MCP agent detected
    "mcpServers": {
  .  tests/fixtures/mcp/fs-home/.mcp.json:5 - MCP agent detected
    "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "~"]
  .  tests/fixtures/mcp/shell-approved/.mcp.json:2 - MCP agent detected
    "mcpServers": {
  .  tests/fixtures/mcp/mcp-remote-safe/.mcp.json:2 - MCP agent detected
    "mcpServers": {
  .  tests/fixtures/mcp/mcp-remote-vuln/.mcp.json:2 - MCP agent detected
    "mcpServers": {

--- Summary ---
  0 critical, 8 high, 0 medium, 0 low, 17 info
```

JSON output includes `inventory` (agent, MCP server or tool, data store, credential) and `inventory_mermaid`. `--format mermaid` prints only the diagram. `--format cyclonedx` prints a CycloneDX 1.6 JSON document of that inventory. Credential values are omitted. SARIF output names the tool driver `tracelamp` and sets `informationUri` to `https://tracelamp.dev`.

`--baseline` prints only findings whose fingerprint is not already in the file and exits 1 when any remain, so CI fails on new findings. `--write-baseline` records the current findings and does not fail the run. A fingerprint is the SHA-256 of the rule id, the path relative to the scan root, and the snippet with whitespace collapsed. Line numbers are not part of it.

Suppress a finding by putting `tracelamp:ignore <rule-id>` on the same line or the previous line. `//`, `#`, and `/* */` comments all work. Several rule ids can be separated by spaces or commas.

Default ignores include `.git`, `node_modules`, `target`, `vendor`, `dist`, `build`, `__pycache__`, `.venv`, and `.go` (a vendored Go toolchain). The walk also honors `.gitignore` and `.tracelampignore` (gitignore syntax) and skips binary files (known extensions or a NUL byte) and files larger than `max_file_size` (1 MiB by default). Hidden paths such as `.cursor/mcp.json` are still scanned.

## Rules

Each rule has a stable id, help text, an [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) ASI mapping, and a SARIF `tool.driver.rules[]` entry. Rule ids use the `tracelamp/` prefix.

| Rule ID | ASI | What it flags |
|---|---|---|
| `tracelamp/shell-execution` | ASI05 | Real process spawns (`exec.Command`, `subprocess`, `os.system`, `child_process`). Not `db.Exec`. |
| `tracelamp/mcp-unpinned-package` | ASI04 | `npx` / `uvx` package with no exact version. `pkg@1.2.3` and `pkg==1.2.3` do not match. |
| `tracelamp/mcp-remote-cve-2025-6514` | ASI05 | `mcp-remote` versions 0.0.5 through 0.1.15 (CVE-2025-6514). |
| `tracelamp/mcp-secret-in-env` | ASI03 | Literal secret in an MCP `env` value. `${VAR}` references do not match. |
| `tracelamp/mcp-filesystem-root` | ASI02 | Filesystem root set to `/` or `~`. |
| `tracelamp/mcp-shell-without-approval` | ASI02, ASI05 | Shell or exec tool with no approval flag. |
| `tracelamp/agent-cloud-spend` | ASI02 | Agent or MCP server with cloud credentials, a cloud CLI / IaC apply, a cloud write tool, or a Stripe live secret key (`STRIPE_SECRET_KEY`, `STRIPE_API_KEY`, `STRIPE_RESTRICTED_KEY`, `sk_live_` / `rk_live_`, or a charge command). Remediation: use least-privilege cloud roles. |

Configs read for the inventory: `mcp.json`, `.mcp.json`, `.warp/.mcp.json` (Warp), `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, and LangChain tool lists. A project `.mcp.json` that is not under `.warp/` stays attributed to Claude Code.

## Analyze, MCP, and skills

```bash
tracelamp analyze <path>
tracelamp analyze <path> --llm
tracelamp analyze <path> --llm --provider openai --max-cost 0.25
tracelamp mcp serve
tracelamp mcp serve --transport http --port 3000
tracelamp mcp connect "tracelamp mcp serve"
tracelamp mcp connect http://127.0.0.1:3000/mcp
tracelamp skill add ./todo.toml
tracelamp skill run todo --target <path>
tracelamp agent run reviewer --target <path>
tracelamp config show
```

`analyze` scores the static findings. Add `--llm` to also ask a model about those findings. It sends findings and short snippets, never whole files, and stops when the estimated cost would pass `llm.max_cost_usd` (0.25 by default). The default provider is local Ollama (`llama3.2` at `http://localhost:11434`, or `OLLAMA_HOST`). `--provider openai` uses `OPENAI_API_KEY` and `--provider anthropic` uses `ANTHROPIC_API_KEY`. Ollama is priced at zero, so it always fits the cap.

`tracelamp mcp serve` speaks MCP over stdio. `tracelamp mcp serve --transport http --port 3000` listens on `127.0.0.1:3000` and serves the same tools at `/mcp` (streamable HTTP). The listener is loopback only and has no authentication. The accepted hosts are `localhost`, `127.0.0.1`, and `::1`. The MCP server name is `tracelamp`. Tools: `scan_repo`, `list_findings`, `explain_finding`, and `agent_inventory`. `TRACELAMP_SCAN_ROOT` is the approved directory when `mcp.scan_root` is unset. Warp setup is in [docs/warp.md](docs/warp.md).

A skill is a TOML file of regex search patterns. An agent runs the static scan, then its skills, then the rule scores. `--llm` or `use_llm = true` in the agent file is what turns the model on.

## GitHub Action

The composite action in `action/` downloads a release archive for the runner, checks it against `SHA256SUMS`, and runs `tracelamp scan`. A baseline file limits the job failure to new findings. `fail-on` sets the lowest severity that fails the job. Set `upload-sarif: true` to send SARIF to GitHub code scanning, and give that job `security-events: write`. Leave the toggle off and the job only needs `contents: read`.

Example workflows: [docs/github-action.md](docs/github-action.md).

## Build, site, and license

```bash
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
```

The product site is static HTML in `site/public`. It is not a scan service. Deploy notes are in [site/DEPLOY.md](site/DEPLOY.md).

TraceLamp is licensed under the [Apache License, Version 2.0](LICENSE). Copyright (c) 2026 Poietes LLC. See [NOTICE](NOTICE). To report a vulnerability, see [SECURITY.md](SECURITY.md).
