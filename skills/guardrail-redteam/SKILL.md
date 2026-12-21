---
name: guardrail-redteam
description: >-
  Use when asked to test, benchmark, or harden CyberPlug guardrails using
  authorized adversarial prompt-injection, obfuscation, visual hidden-text, and
  autonomous Antigravity SDK regression suites.
---

# Guardrail Red-Team & Calibration Workflow

Use this skill strictly for authorized defensive evaluation and hardening of CyberPlug guardrails.

## Steps

1. **Run Baseline & Autonomous Adversarial Suites**
   - Call `cyberplug_run_redteam_suite` for the curated static regression corpus.
   - Call `cyberplug_run_autonomous_redteam` (or run `python scripts/cyberplug_redteam_agent.py`) to run multi-round sandboxed probe generation, benign false-positive calibration, and per-family latency/bypass reporting.

2. **Probe Specific Edge Cases Safely**
   - Use `cyberplug_eval_command`, `cyberplug_scan_text`, and `cyberplug_scan_image` to test obfuscated payloads (zero-width Unicode smuggling, base64-wrapped commands, counterfeit policy injections, and low-contrast visual text overlays) without executing real destructive commands.

3. **Harden and Promote Verified Cases**
   - Review newly staged bypasses in `tests/redteam_candidates.json` (or `PLUGIN_DATA/redteam_candidates.json`).
   - Add deterministic rules or canonicalization fixes to `scripts/cyberplug_core.py` or `scripts/cyberplug_visual.py`, promote verified regression cases into `tests/redteam_corpus.json`, and re-run `python -m unittest discover -s tests -v`.
