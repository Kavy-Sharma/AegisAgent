# Contributing to AegisAgent

Thank you for your interest in improving AegisAgent.

## Running Tests

Run the full automated test suite from the repository root:

```bash
pytest -q
```

Run a specific test file (for example, detection or approval tests):

```bash
pytest tests/test_detection.py -v
```

## Running Benchmarks

Evaluate the full defense pipeline (uses a mocked model that always obeys the attacker):

```bash
python -m benchmark.pipeline_run
python -m benchmark.office_run
```

To regenerate the bypass summary after benchmark changes:

```bash
python scripts/summarize_bypasses.py
```

## Code Style & Security Rules

- Keep functions small, clear, and well-scoped.
- Follow existing Content Security Policy (CSP) rules for web UI changes: no `innerHTML`, no inline `<script>` or `style=""` attributes, and no external CDN URLs.
- Do not commit secrets, `.env`, `data/users.json`, `esp32/aegis_device/secrets.h`, `mosquitto/passwd*`, or runtime `logs/`.

## Adding New Detection Rules

Any pull request that adds or modifies detection rules in `security/rules/injection_rules.yaml` or normalizer logic in `security/detection/` **must** include:

1. Unit tests in `tests/` covering both true positives (attack blocked) and true negatives (benign inputs with trigger words not blocked).
2. Honest before/after numbers from `python -m benchmark.pipeline_run` and `python -m benchmark.office_run` showing detection rate changes and any false-positive impact.
