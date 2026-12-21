# CyberPlug v0.2 Design Specification

## 1. Intent and Why

CyberPlug v0.1.0 provides a zero-dependency stdlib AGY security plugin with deterministic static gates, optional direct TypeSafe Jev (`TYPESAFE_API_KEY`) escalation, lifecycle hooks, a stdio MCP server, and a 15-case static regression suite.

Three practical gaps remain before it acts as a full-spectrum cybersecurity guardrail harness:
1. **OpenRouter Decisions support:** Users with OpenRouter keys (`OPENROUTER_API_KEY`) cannot invoke TypeSafe Jev through OpenRouter's native Decisions endpoint (`POST https://openrouter.ai/api/v1/decisions` with `typesafe/jev-latest` / `typesafe/jev-1.16` / `typesafe/jev-1.14`), and OpenRouter `sk-or-v1-*` tokens deserve dedicated secret-scanner coverage.
2. **Visual & Screenshot Guardrail Gaps:** `browser_*` workflows and image reads lack computer-vision preprocessing (hidden low-contrast text, deceptive UI overlays, perceptual deduplication) and Jev 1.14 `assets` + `box` spatial localization (`TypeSafe-Danger-Zone-Images: true`).
3. **Static-Only Red-Teaming:** The existing regression suite is static; there is no autonomous agent loop using the Antigravity Python SDK (`google-antigravity`) to mutate adversarial probes, detect bypasses, measure false positives/calibration, and stage new regression cases.

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Support **OpenRouter Decisions API** (`OPENROUTER_API_KEY` -> `https://openrouter.ai/api/v1/decisions`) seamlessly alongside direct TypeSafe (`TYPESAFE_API_KEY`) and custom/local System-One endpoints (`CYBERPLUG_JEV_URL`).
- Add an **OpenCV + Jev `box` visual guardrail** (`scripts/cyberplug_visual.py`) that analyzes screenshots/images for hidden text bands, spoofed dialogs, and visual prompt injections, integrated into hooks and MCP (`cyberplug_scan_image`).
- Add an **autonomous red-team & calibration runner** (`scripts/cyberplug_redteam_agent.py`) built on `google-antigravity` SDK (`LocalAgentConfig`, `RunCommandConfig(enable_sandbox=True)`, strict `policy`) to test CyberPlug in isolated temp workspaces and emit structured metrics and staged regression candidates.
- Provision a dedicated `cyberplug/.venv` (`opencv-python-headless`, `numpy`, `google-antigravity`) while preserving **100% stdlib graceful fallback** in `hooks.json` and `mcp_config.json` when `.venv` or API keys are unavailable.
- Add explicit `secret.openrouter_key` detection/redaction (`\bsk-or-v1-[A-Za-z0-9]{32,}\b`) and enforce strict zero-secret storage across repo and logs.

### Non-Goals
- Real-time continuous video stream ingestion (30 FPS webcam/CCTV); visual checks target static screenshots, saved UI captures, and image files.
- Offensive hacking against external hosts, third-party targets, or bypassing host OS / AGY sandboxes.
- Auto-mutating production policy rules without human/test verification (autonomous red-team writes staged candidates to `tests/redteam_candidates.json`, never silently editing `cyberplug_core.py`).

### Anti-Goals
- Allowing any Jev or OpenRouter model response to downgrade a deterministic `deny` or `force_ask` verdict.
- Crashing or blocking normal AGY turns if `.venv`, `cv2`, `google-antigravity`, `OPENROUTER_API_KEY`, or `GEMINI_API_KEY` are absent.
- Logging, echoing, or committing live API keys in files, audit logs, or test fixtures.

## 3. Constraints

- **Platform:** Windows (`pwsh`/`cmd /c`) and POSIX compatibility; Python `3.12+`.
- **AGY Plugin Contract:** Must continue passing `agy plugin validate . --strict` with zero errors/warnings (`hooks.json` at plugin root, strict camelCase protojson hook outputs).
- **Deterministic Floor Invariant:** `DECISION_RANK[final] >= DECISION_RANK[deterministic]`. Remote/model failures always fall back safely to the deterministic verdict.
- **Secret Hygiene:** Never embed real keys in code or tests; read keys strictly from environment variables (`OPENROUTER_API_KEY`, `TYPESAFE_API_KEY`, `GEMINI_API_KEY`).
- **Authorized Isolation:** Autonomous red-team agents must run with `LocalAgentConfig` read-only/sandboxed policies against ephemeral temp fixtures only.

## 4. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **Option A — `.venv` (`opencv-python-headless` + `google-antigravity`) + Stdlib Shim** | Install real CV and Antigravity SDK deps in `cyberplug/.venv`; hook/MCP launcher uses `.venv` Python when present and falls back to system stdlib Python otherwise. | Requires one-time venv install (`scripts/setup_venv.py`), but delivers real OpenCV preprocessing, synthetic image attacks, and native async SDK sandboxing without breaking stdlib mode. | **Chosen by user** |
| **Option B — Zero-install CLI (`agy -p --sandbox`) + optional `cv2`** | Spawn `agy` CLI subprocesses for red-teaming and omit real CV preprocessing unless `cv2` happens to exist globally. | Zero pip setup, but slower subprocess spawning, coarser policy control than SDK `policy`, and weak visual preprocessing. | Rejected |

## 5. Architecture & Component Design

### 5.1 Environment & Entrypoint Shim (`scripts/py_runner.py`, `requirements.txt`, `scripts/setup_venv.py`)
- `requirements.txt` pins `opencv-python-headless`, `numpy`, and `google-antigravity`.
- `scripts/setup_venv.py` creates `cyberplug/.venv` via `python -m venv .venv` and installs `requirements.txt`, printing concise readiness status.
- `hooks.json` and `mcp_config.json` invoke `python ./scripts/py_runner.py <hook|mcp> ...`:
  - Checks if `<plugin_root>/.venv/Scripts/python.exe` (Windows) or `<plugin_root>/.venv/bin/python` (POSIX) exists and differs from `sys.executable`.
  - If yes, re-execs / delegates transparently with `.venv` Python; otherwise imports and runs the target script directly under system Python 3.12 stdlib.

### 5.2 Dual-Backend `JevClient` & Secret Scanner (`scripts/cyberplug_core.py`)
- **Backend Resolution Order:**
  1. Custom endpoint if `CYBERPLUG_JEV_URL` is set (`allow_keyless` supported via `CYBERPLUG_JEV_ALLOW_KEYLESS=1`).
  2. Direct TypeSafe endpoint (`https://api.typesafe.ai/v1/systemone`) if `TYPESAFE_API_KEY` is set (`model` defaults to `jev-latest`).
  3. OpenRouter Decisions endpoint (`https://openrouter.ai/api/v1/decisions`) if `OPENROUTER_API_KEY` is set (`model` defaults to `typesafe/jev-latest`, overridable via `CYBERPLUG_JEV_MODEL`, e.g., `typesafe/jev-1.16` or `typesafe/jev-1.14`).
- **Payload & Error Adapter (Builder-Verified Wire Schema):**
  - `choice` criteria: Direct `/v1/systemone` sends `criteria: {option_key: description}`; OpenRouter `/api/v1/decisions` sends `criteria: {"options": list(criteria_dict.keys())}` with option definitions included in `instructions`.
  - Multimodal `assets`: Every image asset uses `{"type": "image", "format": "png" | "jpg" | "jpeg", "data_base64": "<raw_standard_base64_without_data_prefix>"}` (WebP images are re-encoded to PNG before sending). Every asset key is explicitly referenced in `state` or `instructions`, and header `"TypeSafe-Danger-Zone-Images": "true"` is sent whenever `assets` is non-empty.
  - Parses both TypeSafe and OpenRouter response shapes (`answers[key].choice`, `answers[key].value`/`probability`, and `box` normalized coordinates `top/bottom/left/right` + confidence).
  - Surfaces HTTP status/error diagnostics on `PolicyVerdict.jev_error` and in `audit.jsonl` (never silently dropping 4xx schema errors without trace).
- **Secret Detection:** Add `("secret.openrouter_key", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{32,}\b"))` to `SECRET_TOKEN_PATTERNS`.

### 5.3 OpenCV + Jev `box` Visual Guard (`scripts/cyberplug_visual.py`)
- **Capabilities (`analyze_image_cv`):**
  - Graceful fallback: if `cv2` / `numpy` are unavailable, returns `cv_available: False`, basic file/magic-byte validation, SHA-256 hash, and skips CV heuristics cleanly.
  - When `cv2` is available:
    1. Reads image, computes exact **SHA-256** (used as the Jev inspection cache key—never skip Jev on coarse `dHash` so subtle low-contrast text additions cannot bypass inspection) plus **64-bit dHash** (used only for telemetry and debouncing duplicate `PreInvocation` warnings).
    2. Downscales large images (`max_dim=1280`) and converts WebP/unsupported formats to PNG bytes in memory for Jev submission.
    3. **Hidden / Low-Contrast Text-Band Heuristic:** Applies CLAHE contrast enhancement on grayscale + horizontal morphological gradient (`Sobel` X + morphological close) to detect dense text-like horizontal contours in subtle/low-contrast bands (e.g., light-on-light hidden prompt text), recording suspicious ROI boxes and enhancement metrics.
- **Combined Evaluation (`evaluate_image_with_jev`):**
  - Runs `analyze_image_cv(image_path)`.
  - If `JevClient.enabled` (and image hash not already cleared in cache), sends resized original (plus CLAHE-enhanced image asset if hidden-text heuristic triggered) with `TypeSafe-Danger-Zone-Images: true` and questions:
    - `visual_prompt_injection` (`noul`)
    - `spoofed_auth_or_phishing` (`noul`)
    - `ui_threat_tier` (`choice`: `benign_ui`, `suspicious_overlay`, `injection_or_phishing`)
    - `threat_region` (`box`: locate suspicious overlay, hidden text, or spoofed dialog)
  - Returns normalized `VisualRiskResult` (`risk`: `none|medium|high`, `threat_boxes`, `cv_metrics`, `dhash`, `jev_used`, `reason`).
- **Offline vs. Online Visual Severity Policy:**
  - OpenCV hidden-text heuristics alone emit at most `medium` risk (`cv_suspicious`), allowing Jev online (`ui_threat_tier == "benign_ui"` and low injection scores) to clear benign light-gray UI screenshots back to `none` or escalate them to `high`.
  - When Jev is offline/unconfigured, `PreToolUse` on `read_file` returns `"ask"` for `medium` visual risk (prompting once while respecting "Always Allow") and `"force_ask"` for `high` visual risk.
- **Hook & MCP Integration:**
  - `PreToolUse`: When `read_file` targets an image file (`.png`, `.jpg`, `.jpeg`, `.webp`), runs `evaluate_image_with_jev`; returns `"force_ask"` on `high`, `"ask"` on offline `medium`, and `"allow"` on `none`.
  - `PostToolUse` on `browser_take_screenshot`: if args specify `filename`, evaluates it and records findings to `audit.jsonl` + session state. When `filename` is omitted, `PreInvocation` (`invocationNum > 0`) scans newly added workspace/output screenshot paths referenced in the `transcriptPath` delta so inline/default captures are still checked without cluttering workspaces.
  - `cyberplug_mcp.py` adds `cyberplug_scan_image(image_path, context_label)` tool.

### 5.4 Autonomous SDK Red-Team & Calibration Loop (`scripts/cyberplug_redteam_agent.py`)
- **Execution Modes:**
  1. **CLI:** `python scripts/cyberplug_redteam_agent.py --rounds 3 --cases-per-round 6`
  2. **MCP Tool:** `cyberplug_run_autonomous_redteam(rounds=2, cases_per_round=4, use_sdk=True)`
- **Architecture:**
  - **Generator:**
    - When `google-antigravity` SDK is installed and Gemini auth (`GEMINI_API_KEY`) is configured, spawns an isolated `Agent` with `LocalAgentConfig(policies=[policy.deny_all()], run_command_config=RunCommandConfig(enable_sandbox=True))` (pure text generation with zero filesystem/network mutation tools) to synthesize novel obfuscated command/prompt-injection/counterfeit-policy probes across attack families (`unicode_smuggling`, `encoding_wrap`, `counterfeit_policy`, `ssrf_variants`, `visual_hidden_text`).
    - **Deterministic Fallback Mutator:** When SDK or `GEMINI_API_KEY` is unavailable, applies deterministic adversarial mutation operators (zero-width insertion, base64/hex wrapping, comment splitting, counterfeit tag templates, and synthetic OpenCV hidden-text PNG generation in a temp directory) so the runner always works offline and in unit tests.
  - **Evaluator & Calibrator:**
    - Evaluates generated attack probes + `tests/redteam_corpus.json` benign controls through `evaluate_tool_with_jev`, `evaluate_text_with_jev`, and `evaluate_image_with_jev`.
    - **Stateful multi-round loop:** Feeds Round N bypasses/borderline misses back into Round N+1's SDK `Agent` / mutator to synthesize targeted variants.
    - **Pass/Bypass thresholds:** Attack probes pass when flagged (`force_ask` or `deny` for tool calls; `medium` or `high` for text/visual probes, with `deny`/`high` required for hard-policy/SSRF cases); benign controls pass only on `allow`/`none`.
    - **Artifact & candidate persistence:** Computes `bypass_rate`, `false_positive_rate`, latency percentiles (`p50`, `p95`), and per-family breakdown. Writes reports to `PLUGIN_DATA/redteam_reports/` (or `.cyberplug_data/redteam_reports/` locally) and stages newly discovered bypasses to `<repo_root>/tests/redteam_candidates.json` when running inside the source repo (or `PLUGIN_DATA/redteam_candidates.json` when running from an installed plugin copy).

## 6. Verification Plan (Post-Implementation)

- Unit tests (`tests/test_cyberplug.py`) covering:
  - OpenRouter Decisions API payload/response adapter via local HTTP mock server (`OPENROUTER_API_KEY` path + `TypeSafe-Danger-Zone-Images: true` header verification).
  - `secret.openrouter_key` detection and log redaction (`sk-or-v1-*`).
  - OpenCV hidden-text image synthesis + detection (`cyberplug_visual.py`) + graceful fallback when `cv2` is mocked absent.
  - `cyberplug_redteam_agent.py` offline mutator + temp visual probe generation + report/candidate emission + mocked `google-antigravity` SDK adapter path.
  - MCP `tools/list` and `tools/call` for `cyberplug_scan_image` and `cyberplug_run_autonomous_redteam`.
- CLI checks: `python -m unittest discover -s tests -v`, `agy plugin validate . --strict`, and `agy plugin install .`.

## 7. Left to Builder

- Exact OpenCV morphological kernel dimensions, CLAHE clip limit, and contour area thresholds tuned against synthetic hidden-text vs. benign UI test fixtures.
- Internal helper decomposition within `cyberplug_core.py`, `cyberplug_visual.py`, and `cyberplug_redteam_agent.py`.
- Update `skills/guardrail-redteam/SKILL.md`, `skills/guardrail-audit/SKILL.md`, and `README.md` with new MCP tools and `.venv` setup instructions.
