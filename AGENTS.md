# json_database

A dict saved to JSON, and a searchable list of records, with optional encryption.

## Map

- `json_database/__init__.py`: storage and database classes.
- `json_database/search.py`: `Query`.
- `json_database/crypto.py`: AES-GCM.
- `json_database/utils.py`: merge, search helpers, comment loader.
- `test/`: pytest suite.
- `examples/`: small scripts.
- `docs/`: user documentation, index in `docs/index.md`.

## Commands

```bash
uv venv
uv pip install --prerelease=allow -e '.[test]' -r test/requirements.txt
.venv/bin/pytest test/
```

## Rules

- The one required dependency is `combo_lock`.
- CI needs 80 % coverage.
- Item IDs are stable. A removed item leaves a marker.
- Do not edit `json_database/version.py`.
- Branch from `dev` and open the pull request to `dev`.
