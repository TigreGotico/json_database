# Architecture
<!-- agent-hint
covers: how the classes relate and how a save, a lock and a search work
source: json_database/__init__.py, json_database/utils.py
generated: no
verify: python3 -c 'import re,sys;t=open("docs/ARCHITECTURE.md").read();exec(re.findall("```python\n(.*?)```",t,re.S)[0]);import json_database as J;T=re.findall("```text\n(.*?)```",t,re.S)[0];L=[(re.match(r"[^\w]*",l).end()//4,re.findall(r"\w+",l)[0]) for l in T.splitlines()[1:]];sys.exit(len(L)<7 or any(getattr(J,n).__base__.__name__!=(next((m for e,m in L[:i][::-1] if e==d-1),"dict")) for i,(d,n) in enumerate(L)))'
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
which does nothing. `DummyLock` gives no protection against concurrent access, so this mode is for one thread
only. A store in one thread during a reload in another thread can raise `RuntimeError` or write an incomplete
file without an error. Use the default `ComboLock` when more than one thread or process touches the object.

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
