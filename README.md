# CyberPlug

Defense-in-depth cybersecurity guardrail plugin for **Google Antigravity (`agy`)**, combining:
- **Deterministic Static Gates & Canonicalization** (fail-safe floor against destructive commands, secret exfiltration, OpenRouter `sk-or-v1-*` token leaks, SSRF metadata endpoints, invisible Unicode smuggling, and base64-wrapped payloads)
- **TypeSafe Jev & OpenRouter Decisions Integration** (`OPENROUTER_API_KEY` via `https://openrouter.ai/api/v1/decisions` with `typesafe/jev-latest`, `TYPESAFE_API_KEY` via `https://api.typesafe.ai/v1/systemone`, or local System-One servers—escalates ambiguous risks while never downgrading deterministic blocks)
- **OpenCV + Jev `box` Visual Guardrail** (CLAHE + Sobel morphological low-contrast hidden-text detection, exact `SHA-256` Jev caching, perceptual `dHash` warning deduplication, and `TypeSafe-Danger-Zone-Images: true` multimodal evaluation)
- **Autonomous Antigravity SDK Red-Team & Calibration Loop** (multi-round sandboxed `LocalAgentConfig` probing + offline mutator measuring `bypass_rate`, `false_positive_rate`, latency percentiles, and staging bypass candidates)

## Structure

```text
cyberplug/
├── plugin.json                            # AGY plugin manifest (v0.2.0)
├── hooks.json                             # Lifecycle hooks (via py_runner.py)
├── mcp_config.json                        # Stdio MCP server config
├── requirements.txt                       # Optional .venv CV + SDK dependencies
├── rules/AGENTS.md                        # Trust-boundary & secret-hygiene rules
├── skills/
│   ├── guardrail-audit/SKILL.md           # Blue-team audit & telemetry runbook
│   └── guardrail-redteam/SKILL.md         # Authorized adversarial regression & SDK loop
├── scripts/
│   ├── py_runner.py                       # .venv launcher with stdlib fallback
│   ├── setup_venv.py                      # Creates .venv and installs requirements
│   ├── cyberplug_core.py                  # Canonicalizer, static rules, Jev/OpenRouter client, audit
│   ├── cyberplug_visual.py                # OpenCV + Jev box image/screenshot guard
│   ├── cyberplug_redteam_agent.py         # Autonomous SDK + deterministic red-team runner
│   ├── cyberplug_hook.py                  # AGY hook CLI dispatcher
│   └── cyberplug_mcp.py                   # Stdio MCP server (6 tools)
└── tests/
    ├── redteam_corpus.json                # Curated adversarial + benign corpus
    └── test_cyberplug.py                  # Unit & integration tests
```

## Validate & Install in `agy`

```powershell
# Optional: provision .venv for full OpenCV + Antigravity SDK capabilities
python scripts/setup_venv.py

agy plugin validate . --strict
agy plugin install .
```

## Configure OpenRouter or TypeSafe Jev (Optional)

Never commit or hardcode API keys in repository files. Set them in your shell environment only:

```powershell
# Option 1: OpenRouter Decisions API (typesafe/jev-latest)
$env:OPENROUTER_API_KEY = "sk-or-v1-..."

# Option 2: Direct TypeSafe Jev API
$env:TYPESAFE_API_KEY = "your_typesafe_key"

# Optional overrides:
# $env:CYBERPLUG_JEV_MODEL = "typesafe/jev-1.16"
# $env:CYBERPLUG_JEV_URL = "http://127.0.0.1:8000/v1/systemone"
# $env:CYBERPLUG_JEV_ALLOW_KEYLESS = "1"
```

## Run Tests & Autonomous Red-Team Loop

```powershell
python -m unittest discover -s tests -v
python scripts/cyberplug_redteam_agent.py --rounds 2 --cases-per-round 5
```
