# Changelog

All notable changes to `envscope` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-13

### Added
- Multi-language environment variable scanner supporting Python (AST), JavaScript/TypeScript, Go, Rust, Shell, Dockerfile, Docker Compose, and GitHub Actions workflows.
- Strict `.env` parser with line tracking and hygiene rules (`ENV001`–`ENV006`).
- Cross-source drift detection (`DRF001`–`DRF003`) for undeclared code variables, stale template variables, and missing `.env` entries.
- Declarative `envscope.toml` contract loader and validator (`CTR001`–`CTR006`) supporting `str`, `int`, `float`, `bool`, `port`, `url`, `email`, `enum`, regex `pattern`, and numeric `min`/`max` bounds.
- Tracked template secret-leak detector (`SEC001`–`SEC002`) with strict value redaction.
- Output formatters for human-readable text, JSON, and SARIF 2.1.0.
- Starter contract/template generator (`envscope init`) and typed config stub generators for Python (`@dataclass`) and TypeScript (`env.d.ts`).
- Reusable GitHub Action (`action.yml`), `.pre-commit-hooks.yaml`, and CI test matrix workflow.
