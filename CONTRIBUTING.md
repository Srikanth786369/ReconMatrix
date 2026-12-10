# Contributing to ReconMatrix

Thanks for your interest in improving ReconMatrix! Contributions of all kinds are
welcome: bug reports, documentation, new recon plugins, and performance work.

## Development setup

ReconMatrix targets **Python 3.12+**.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,pdf]"
```

## Before you open a pull request

All three checks must pass locally, and they are exactly what CI enforces:

```bash
ruff check src tests     # lint
mypy src                 # strict type-checking
pytest -q                # full test suite
```

Please also:

- **Add or update tests** for any behavior you change.
- **Keep CI green**: a red pipeline will block the merge.
- **Write a clear commit message and PR description** explaining the *why*, not just the *what*.

## Scope: recon only

ReconMatrix is a **recon-only** framework. The recon pipeline must never run exploitation,
scanning, or fuzzing tools (nuclei, sqlmap, dalfox, nikto, and the like). Anything that
actively tests or exploits a target belongs in the separate, opt-in second stage
(`reconmatrix-02`), not in the recon core. PRs that blur this line will be asked to move
the functionality to the appropriate stage.

## Architecture conventions

- Domain models never depend on infrastructure.
- Plugins never call other plugins; the orchestrator owns execution order.
- Every subdomain, IP, and URL is normalized, canonicalized, and deduplicated.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design.

## Reporting security issues

If you find a security issue in ReconMatrix itself, please report it privately rather than
opening a public issue. Reach the maintainer via
[LinkedIn](https://www.linkedin.com/in/srikanth786369/).

## Code of conduct

Be respectful and constructive. Use ReconMatrix only against targets you are authorized to
test.
