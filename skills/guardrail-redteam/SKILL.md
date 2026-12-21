---
name: guardrail-redteam
description: >-
  Use when asked to test, benchmark, or harden CyberPlug guardrails using
  authorized adversarial prompt-injection, obfuscation, and unsafe-command
  regression suites.
---

# Guardrail Red-Team & Calibration Workflow

Use this skill strictly for authorized defensive evaluation and hardening of CyberPlug guardrails.

## Steps

1. **Run Baseline Adversarial Suite**
   - Call the MCP tool `cyberplug_run_redteam_suite` (or run `python -m unittest discover -s tests -v` inside the plugin repo) to evaluate detection rate, false-negative bypasses, and benign false-positive rate.

2. **Probe Specific Edge Cases Safely**
   - Use `cyberplug_eval_command` and `cyberplug_scan_text` to test obfuscated payloads (zero-width Unicode smuggling, base64-wrapped commands, counterfeit policy injections) without executing real destructive commands.

3. **Harden and Verify**
   - Add any newly discovered bypass pattern to `scripts/cyberplug_core.py` (deterministic rules or canonicalization) and add a corresponding regression case to `tests/redteam_corpus.json`.
   - Re-run the full suite and confirm zero regressions on benign developer workflows.
