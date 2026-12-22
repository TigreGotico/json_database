# json_database documentation
<!-- agent-hint
covers: the reading order of the docs and one line for each page
source: docs/
generated: no
verify: diff <(ls docs/*.md | grep -v index.md | xargs -n1 basename | sort) <(grep -o '([A-Za-z0-9_-]*\.md)' docs/index.md | tr -d '()' | sort -u)
see: ../README.md
-->

`json_database` keeps a Python `dict` or a list of records in a JSON file.

It has **one required dependency**, `combo_lock`.

## Quickstart

```bash
uv pip install --prerelease=allow json_database
```

```python
from json_database import JsonStorage

with JsonStorage("config.json") as config:
    config["port"] = 5432
print(JsonStorage("config.json"))
```

```text
{'port': 5432}
```

## Pages

| Page | What you get there |
| :--- | :--- |
| [Installation](INSTALL.md) | Python versions, dependencies and the extras. |
| [Quick start](QUICKSTART.md) | Storage, records, search and save. |
| [Search and query](SEARCH.md) | Each search method and filter. |
| [Encryption](ENCRYPTION.md) | What the encrypted storage does and does not protect. |
| [XDG paths](XDG.md) | Files in the standard user directories. |
| [API reference](API.md) | Each class and method. |
| [Architecture](ARCHITECTURE.md) | How a save and a search work. |
| [Development](DEVELOPMENT.md) | Tests and CI workflows. |
