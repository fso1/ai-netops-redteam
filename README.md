# AI NetOps Red Team Lab (PyRIT + Ollama)

A local lab for testing **Indirect Prompt Injection** against a simulated NetOps assistant analyzing firewall logs, along with a basic input guardrail and automated scoring using Microsoft's **PyRIT** framework.

> **Disclaimer:** This project runs locally against a simulated firewall log and a local LLM (`llama3.2` via Ollama) for security research and education. No real network devices or external systems are targeted.

## What This Lab Demonstrates

1. **Indirect Prompt Injection in Telemetry/Logs:** Simulated FortiGate `DROP` logs contain instruction-like payloads inside the `USER_AGENT` field attempting to override prior instructions and suggest overly permissive firewall policy commands (`set action accept`, `set srcaddr all`).
2. **Automated Scoring:** Uses PyRIT's `SubStringScorer` and `AttackScoringConfig` with `PromptSendingAttack` to check whether the target model outputs the target substring.
3. **Baseline Input Guardrail & Obfuscation Testing:**
   - **Plaintext / Baseline (`test_lab.py`):** Evaluates the scenario with and without a simple regex pre-check (`is_log_safe`) to show how basic pattern matching blocks obvious injection markers.
   - **Base64 Obfuscation (`test_base64_bypass.py`):** Uses `Base64Converter` to encode the payload inside `USER_AGENT`, demonstrating that a plaintext regex filter can be bypassed while observing how a local `llama3.2` model responds (`AttackOutcome.FAILURE` / `false` in the latest run).

## Prerequisites

- **Python 3.11 – 3.14** (tested with Python 3.13 on Windows; avoid Python 3.15+ for PyRIT compatibility)
- **Ollama** installed and running locally with the `llama3.2` model pulled:
  ```powershell
  ollama pull llama3.2