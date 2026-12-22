# Architecture
<!-- agent-hint
covers: how the classes relate and how a save, a lock and a search work
source: json_database/__init__.py, json_database/utils.py
generated: no
verify: python3 -c 'import re,sys;t=open("docs/ARCHITECTURE.md").read();b=re.findall("```python\n(.*?)```",t,re.S);[compile(c,"docs/ARCHITECTURE.md","exec") for c in b];[exec(l) for c in b for l in re.findall("^(?:from [a-z_.]+ import [^(\n]+|import [a-z_., ]+)$",c,re.M)];sys.exit(not b)'
see: DEVELOPMENT.md
-->

This page is for a contributor who changes the library.

## Example

```python
from json_database import JsonStorage, JsonDatabase, EncryptedJsonStorage
from json_database.search import Query
from json_database.utils import DummyLock, jsonify_recursively, merge_dict
```

## Classes

```text
dict
├── JsonStorage
│   ├── EncryptedJsonStorage
│   │   └── EncryptedJsonStorageXDG
│   └── JsonStorageXDG
│       └── JsonConfigXDG
└── JsonDatabase            holds a JsonStorage in self.db
    └── JsonDatabaseXDG
```

## Load and save

```mermaid
flowchart LR
    F[file] --> R[remove comment lines] --> P[parse JSON] --> M[replace the dict]
    D[dict] --> T[write temporary file] --> S[fsync] --> O[os.replace]
```

A save follows a symbolic link, keeps the file mode, and refuses a file that is not writable.

## Lock

`ComboLock` holds a lock file in the system temporary directory, named after the file name only.
Two files with the same name in different directories share one lock. `disable_lock=True` selects `DummyLock`,
which does nothing.

## Records

`JsonDatabase` keeps its list at `self.db[name]`. `add_item`, `append`, `merge_item`, `replace_item` and
`update_item` pass input through `jsonify_recursively`, which copies each dict and list.
`remove_item` writes a marker dict into the position. Iteration, `len` and search skip the marker and `None`.

## Limits

- `JsonStorage.reload()` and `remove()` do not expand `~` in the path.
- `match_item`, `merge_item` and `replace_item` accept `match_strategy` and `merge_strategy`, and ignore them.
  A match is an exact equality.

---
[← Prev](API.md) · [Home](index.md) · [Next →](DEVELOPMENT.md)
