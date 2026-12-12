# Contributing to envscope

Thank you for considering contributing to `envscope`!

## Development Setup

`envscope` has zero runtime dependencies and runs on Python 3.9+.

```bash
git clone https://github.com/ytbjpnu-spec/envscope.git
cd envscope
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Design Principles

1. **Zero runtime dependencies**: Keep `src/envscope/` strictly Python 3.9+ standard library.
2. **Deterministic & offline**: No network calls, no telemetry, no non-deterministic behavior.
3. **Never leak secrets**: Diagnostic messages, JSON, and SARIF outputs must never include raw secret values.
4. **Tests for every rule**: Every new language extractor, contract validator, or security rule must include automated unit tests.

## Pull Request Process

1. Fork the repository and create a feature branch.
2. Write clear, focused changes with tests covering both happy paths and edge cases.
3. Ensure all tests pass locally before opening a pull request.
4. Update `CHANGELOG.md` under `[Unreleased]` for user-visible changes.
