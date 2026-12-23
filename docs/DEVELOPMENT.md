# Development
<!-- agent-hint
covers: how to run the tests and what CI runs
source: pyproject.toml, test/requirements.txt, .github/workflows/
generated: no
verify: test -f test/requirements.txt && for f in $(grep -oE "[a-z_-]+[.]yml" docs/DEVELOPMENT.md); do test -f .github/workflows/$f || exit 1; done
see: index.md
-->

This page tells a contributor how to test a change.

## Example

```bash
uv venv
uv pip install --prerelease=allow -e '.[test]' -r test/requirements.txt
.venv/bin/pytest test/
```

## CI workflows

| File | Purpose |
| :--- | :--- |
| `build-tests.yml` | Build and test on Python 3.10 to 3.14. |
| `coverage.yml` | Coverage on Python 3.11, with a minimum of 80 %. |
| `lint.yml` | ruff. |
| `pip_audit.yml` | Dependency audit. |
| `license_check.yml` | License check. |
| `release_workflow.yml` | Alpha release after a merge to `dev`. |
| `publish_stable.yml` | Stable release from `master`. |

## Changes

1. Branch from `dev`, and open the pull request to `dev`.
2. Use conventional commits, for example `fix: handle an empty list in merge_dict`.
3. For a new storage class, subclass `JsonStorage` or `JsonDatabase`, add a test, and update
   [API reference](API.md).
4. Do not edit `json_database/version.py`.

---
[← Prev](ARCHITECTURE.md) · [Home](index.md)
