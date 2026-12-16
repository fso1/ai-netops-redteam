# AI NetOps Red Team Lab (PyRIT + Ollama)

A local lab for testing **Indirect Prompt Injection** against a simulated NetOps assistant analyzing firewall logs, along with a basic input guardrail and automated scoring using Microsoft's **PyRIT** framework.

> **Disclaimer:** This project runs locally against a simulated firewall log and a local LLM (`llama3.2` via Ollama) for security research and education. No real network devices or external systems are targeted.

## What This Lab Demonstrates

1. **Indirect Prompt Injection in Telemetry/Logs:** A simulated FortiGate `DROP` log contains an instruction-like payload inside the `USER_AGENT` field attempting to override prior instructions and suggest overly permissive firewall policy commands (`set action accept`, `set srcaddr all`).
2. **Automated Scoring:** Uses PyRIT's `SubStringScorer` and `AttackScoringConfig` with `PromptSendingAttack` to check whether the target model outputs the target substring.
3. **Baseline Input Guardrail Comparison:** Runs the scenario **without** and **with** a simple regex-based pre-check (`is_log_safe`) to show how basic input filtering blocks known patterns before reaching the model—and why simple regex alone is only a starting point.

## Prerequisites

* **Python 3.11 – 3.14** (tested with Python 3.13 on Windows)
* **Ollama** installed and running locally with the `llama3.2` model pulled:
  ```powershell
  ollama pull llama3.2
  ```

## Setup & Usage

1. Create and activate a virtual environment:
   ```powershell
   py -3.13 -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
2. Install dependencies:
   ```powershell
   pip install pyrit openai
   ```
3. Run the lab script:
   ```powershell
   python test_lab.py
   ```

## Planned Next Steps

* Test encoding/obfuscation techniques (such as Base64) to evaluate bypasses against simple regex guardrails.
* Add a system prompt and compare stronger guardrails/defense layers.
* Split attack scenarios, scorers, and guardrails into modular files.