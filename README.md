# CyberPlug

Defense-in-depth cybersecurity guardrail plugin for **Google Antigravity (`agy`)**, combining:
- **Deterministic Static Gates & Canonicalization** (fail-safe floor against destructive commands, secret exfiltration, SSRF metadata endpoints, invisible Unicode smuggling, and base64-wrapped payloads)
- **TypeSafe Jev System-One Integration** (optional sub-second typed risk classification that can *escalate* ambiguous risks but never downgrade deterministic hard blocks)
- **AGY Lifecycle Hooks, Rules, Skills, and MCP Tools** (`SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop`, plus an authorized red-team regression harness)

## Structure

```text
cyberplug/
├── plugin.json                        # AGY plugin manifest
├── hooks.json                         # Lifecycle hooks (plugin root)
├── mcp_config.json                    # Stdio MCP server config
├── rules/AGENTS.md                    # Trust-boundary & secret-hygiene rules
├── skills/
│   ├── guardrail-audit/SKILL.md       # Blue-team audit & telemetry runbook
│   └── guardrail-redteam/SKILL.md     # Authorized adversarial regression testing
├── scripts/
│   ├── cyberplug_core.py              # Canonicalizer, static rules, Jev client, audit
│   ├── cyberplug_hook.py              # AGY hook CLI dispatcher
│   └── cyberplug_mcp.py               # Stdio MCP server
└── tests/
    ├── redteam_corpus.json            # Adversarial + benign test corpus
    └── test_cyberplug.py              # Unit & integration tests
```

## Validate & Install in `agy`

```powershell
agy plugin validate . --strict
agy plugin install .
```

## Optional: Enable TypeSafe Jev Scoring

By default, CyberPlug runs zero-dependency deterministic checks locally. To enable semantic risk escalation via TypeSafe Jev (or a local System-One server such as Laya):

```powershell
$env:TYPESAFE_API_KEY = "your_typesafe_key"
# Optional overrides:
# $env:CYBERPLUG_JEV_URL = "http://127.0.0.1:8000/v1/systemone"
# $env:CYBERPLUG_JEV_ALLOW_KEYLESS = "1"
# $env:CYBERPLUG_JEV_MODEL = "jev-latest"
```

## Run Tests

```powershell
python -m unittest discover -s tests -v
```
