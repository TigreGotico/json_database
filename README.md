# json_database
<!-- agent-hint
covers: what the library does, how to install it, and one example
source: json_database/__init__.py, pyproject.toml
generated: no
verify: python3 -c 'import re,sys,subprocess;t=open("README.md").read();p=re.findall("```python\n(.*?)```\n\n```text\n(.*?)```",t,re.S);sys.exit(not p or any(subprocess.run([sys.executable,"-c",c],capture_output=True,text=True,cwd=__import__("tempfile").mkdtemp()).stdout!=o for c,o in p))'
see: docs/index.md
-->

`json_database` is a Python `dict` that you save to a JSON file, and a list of records that you can search.
Use it for a small program that does not need a database server.

## Install

```bash
uv pip install --prerelease=allow json_database
uv pip install --prerelease=allow 'json_database[crypto]'   # with encryption
```

## Quickstart

```python
from json_database import JsonStorage, JsonDatabase
from json_database.search import Query

with JsonStorage("config.json") as config:
    config["port"] = 5432
print(JsonStorage("config.json"))

with JsonDatabase("users", "users.jsondb") as db:
    db.add_item({"name": "Alice", "role": "admin"})
    db.add_item({"name": "Bob", "role": "user"})

print(db.search_by_value("role", "admin"))
print(Query(db).equal("role", "user").build())
```

```text
{'port': 5432}
[{'name': 'Alice', 'role': 'admin'}]
[{'name': 'Bob', 'role': 'user'}]
```

The `with` block saves the file when it ends, also when it ends with an error.

## Limits

- The lock covers one load or one save. Two processes that change one file can lose a change.
- When a file does not parse, the library logs an error and starts empty. A later save replaces the file.
- An encryption key has 16 characters.

## Documentation

| Page | What you get there |
| :--- | :--- |
| [Index](docs/index.md) | The reading order. |
| [Installation](docs/INSTALL.md) | Python versions, dependencies and the extras. |
| [Quick start](docs/QUICKSTART.md) | Storage, records, search and save. |
| [Search and query](docs/SEARCH.md) | Each search method and filter. |
| [Encryption](docs/ENCRYPTION.md) | What the encrypted storage does and does not protect. |
| [XDG paths](docs/XDG.md) | Files in the standard user directories. |
| [API reference](docs/API.md) | Each class and method. |
| [Architecture](docs/ARCHITECTURE.md) | How a save and a search work. |
| [Development](docs/DEVELOPMENT.md) | Tests and CI workflows. |

## License

[MIT](LICENSE).
