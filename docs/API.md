# API Reference
<!-- agent-hint
covers: each class, method, exception and helper function
source: json_database/__init__.py, json_database/utils.py, json_database/exceptions.py
generated: no
verify: python3 -c 'import re,sys,ast,inspect,json_database as J,json_database.utils as U;t=open("docs/API.md").read();E=lambda x:(ast.unparse(x) if x is not None else None);V=dict(vars(J));P=lambda s:(lambda f:(f.name,[(a.arg,eval(E(d),V) if d is not None else inspect._empty) for a,d in zip(f.args.args,[None]*(len(f.args.args)-len(f.args.defaults))+f.args.defaults)]))(ast.parse("def "+s+": pass").body[0]);G=lambda o:[(k,p.default) for k,p in inspect.signature(o).parameters.items() if k!="self"];F=lambda n:getattr(J,n,None) or getattr(U,n);D=[(F(P(s)[0]),P(s)[1]) for s in re.findall(r"```python\n(\w+\([^`]*?\)(?: -> [^\n]+)?)\n```",t)]+[(getattr(getattr(J,c),P(s)[0]),P(s)[1]) for c,b in re.findall(r"^## (\w+)\n(.*?)(?=^## )",t,re.M|re.S) if hasattr(J,c) for s in re.findall(r"^#### `(\w+\(.*)`$",b,re.M)];S=[(n,b) for n,b in re.findall(r"^\| `(\w+)` \| `(\w+Error)` \|",t,re.M)];import json_database.exceptions as X,subprocess,tempfile;R=re.findall(r"```python\n(from [^`]*?)```\n\n```text\n(.*?)```",t,re.S);sys.exit(not R or any(subprocess.run([sys.executable,"-c",c],capture_output=True,text=True,cwd=tempfile.mkdtemp()).stdout!=o for c,o in R) or len(D)<25 or len(S)<6 or any(G(o)!=s for o,s in D) or any(getattr(X,n).__base__.__name__!=b for n,b in S))'
see: ARCHITECTURE.md
-->

All public symbols are importable from `json_database` unless noted otherwise.

---

## JsonStorage

`json_database/__init__.py`

A `dict` subclass that persists its contents to a JSON file on disk.

### Constructor

```python
JsonStorage(path: str, disable_lock: bool = False)
```

| Parameter | Type | Default | Description |
|---|---|---|---|
| `path` | `str` | required | Absolute or relative path to the JSON file. `~` is expanded. |
| `disable_lock` | `bool` | `False` | When `True` a no-op `DummyLock` is used instead of `ComboLock`. Disable only when you are certain there is no concurrent access. |

On construction the file is loaded immediately if it exists. If it does not
exist the instance is an empty dict and no error is raised.

A `.lock` file is placed in the system temp directory, named after the basename
of `path` (e.g. `/tmp/mydb.json.lock`). `combo_lock` makes the lock safe across
threads and OS processes.

### Methods

#### `load_local(path: str) -> None`

`json_database/__init__.py`

Replaces the content of the dict with the content of the file at `path`.
Supports commented JSON (lines starting with `//` or `#` are ignored). When the
file does not exist, nothing changes. When the file cannot be read or parsed,
the error is logged and nothing is raised. The dict keeps the content that it
had. For a new instance, that is an empty dict.

The file must hold a JSON object. Other JSON, such as a list, `null` or a
number, is a failed load: the dict loses its content, and most such files raise
`TypeError` or `IndexError`. `[]`, `""` and some lists of numbers raise nothing.

#### `reload() -> None`

`json_database/__init__.py`

Reloads from `self.path`. Raises `DatabaseNotCommitted` if the file does not
exist.

#### `store(path: str = None) -> None`

`json_database/__init__.py`

Serialises the dict to JSON and writes it to `path` (defaults to `self.path`).
Creates parent directories if they are missing. Writes with `indent=4` and
`ensure_ascii=False`.

When the last load of the file at `path` by this instance failed, `store()`
keeps the old file beside the new one. The old file gets the name
`<path>.<timestamp>.corrupt`, for example
`settings.json.1797958504123456789.corrupt`. When `path` is a symbolic link, the
old file is beside the target of the link. It keeps its owner, its mode and its
modification time. The timestamp in the name is the time of the `store()`, in
nanoseconds. A warning in the log gives the name.

To get the old data back:

1. Stop the program that uses the file.
2. Correct the `.corrupt` file. The entry after `Error loading json` in the log
   gives the error. For a JSON mistake, it has a line and a column. Comment lines
   are not counted, so add the number of comment lines above the mistake. The
   mistake can also be at the end of the line before that position.
3. Give the file its original name again. This replaces the file that was written
   after the failed load.
4. Start the program.

The library never reads or deletes a `.corrupt` file. It can hold passwords or
tokens in plain text. Delete it when you no longer need it.

#### `remove() -> None`

`json_database/__init__.py`

Deletes the file at `self.path`. No-op if the file does not exist.

#### `merge(conf: dict, merge_lists=True, skip_empty=True, no_dupes=True, new_only=False) -> JsonStorage`

`json_database/__init__.py`

Recursively merges `conf` into this dict. Returns `self`. See
[`merge_dict`](#merge_dict) for parameter semantics.

#### Context manager

`__enter__` returns `self`. `__exit__` calls `store()` and raises `SessionError`
if `store()` fails.

---

## EncryptedJsonStorage

`json_database/__init__.py`

Extends `JsonStorage`. Data is encrypted with AES-GCM before being written to
disk. With 16 ASCII characters the key has 16 bytes, so the cipher is AES-128.
Data is read back and decrypted on load. In memory the dict is plaintext.

> **Warning:** The constructor raises `AssertionError` for a key that does not
> have 16 characters. The functions `encrypt_as_json` and `decrypt_from_json` in
> `json_database/crypto.py` do not: they cut a longer key to 16 characters with
> no message.

### Constructor

```python
EncryptedJsonStorage(encrypt_key: str, path: str, disable_lock: bool = False)
```

| Parameter | Type | Default | Description |
|---|---|---|---|
| `encrypt_key` | `str` | required | Encryption key. Must have exactly 16 characters (raises `AssertionError` otherwise). |
| `path` | `str` | required | Path to the encrypted JSON file. |
| `disable_lock` | `bool` | `False` | Passed to `JsonStorage`. |

### Inherited Methods

#### `store(path: str = None) -> None`

`json_database/__init__.py`

Writes the encrypted form of the dict to `path` (defaults to `self.path`), as
[`JsonStorage.store`](#storepath-str--none---none) does. When `path` differs
from `self.path`, the call leaves the file at `self.path` untouched. The dict in
memory stays plaintext, also when the write fails. The file that this call
writes contains ciphertext.

### Overridden Methods

#### `load_local(path: str) -> None`

`json_database/__init__.py`

Replaces the content of the dict with the decrypted content of the file at
`path`. When the file does not exist, nothing changes. When the file exists but
cannot be loaded, the method raises `EncryptedFileError`. This includes a cut
file, an empty file, a file that is not encrypted (for example a plain `{}`),
a wrong key and decrypted content that is not a JSON object. A valid encrypted
file that holds an empty dict loads without an error. The file and the content of the
dict stay as they were. The constructor and `reload()` raise the same error.

If `reload()` raises and you then call `store()` for the same path, the damaged
file is kept as a `.corrupt` file. A store to another path leaves the damaged
file untouched. See [`JsonStorage.store`](#storepath-str--none---none) for the
recovery steps.

---

## JsonDatabase

`json_database/__init__.py`

A searchable list-of-records database backed by a `JsonStorage`. Records are
stored as a JSON array under a named key inside the file.

> **Note:** Item IDs are stable list indices. `remove_item` tombstones the
> slot (it writes the dict `{"__json_database_tombstone__": true}`) rather than
> shifting subsequent IDs, so an ID obtained from
> `add_item` or `get_item_id` remains valid for the lifetime of the database
> file. Tombstoned slots are invisible to iteration, search, `__contains__`,
> and `__len__`; accessing one raises `InvalidItemID`.

### Constructor

```python
JsonDatabase(name: str, path: str = None, disable_lock: bool = False, extension: str = "json")
```

| Parameter | Type | Default | Description |
|---|---|---|---|
| `name` | `str` | required | Database name. Used as the key inside the JSON file and as the default filename stem. |
| `path` | `str` | `None` | File path. Defaults to `{name}.{extension}`. |
| `disable_lock` | `bool` | `False` | Passed to the underlying `JsonStorage`. |
| `extension` | `str` | `"json"` | File extension when `path` is not given. |

### Dunder Behaviour

| Operation | Behaviour |
|---|---|
| `len(db)` | Count of live (non-tombstoned) records — `json_database/__init__.py` |
| `db[item_id]` | Fetch live record by stable integer index; also accepts a string that can be cast to `int`, or a record that is in the database; raises `InvalidItemID` for tombstoned slots — `json_database/__init__.py` |
| `db[item_id] = value` | Replace record at index (calls `update_item`); raises `InvalidItemID` if index is out of range — `json_database/__init__.py` |
| `item in db` | Exact equality check across all slots, tombstone slots included |
| `iter(db)` | Yields only live records in index order. It skips tombstones and `None` — `json_database/__init__.py` |
| `repr(db)` | String of the dict that holds the record list, tombstone slots included |

### CRUD Methods

#### `add_item(value, allow_duplicates: bool = False) -> int`

`json_database/__init__.py`

Adds `value` to the database. Objects are serialised via `jsonify_recursively`
before storage. Returns the item ID of the record, which is its index.

If `allow_duplicates=False` (default) and an exact match already exists, returns
the existing item's ID instead of adding a duplicate.

#### `update_item(item_id: int, new_item) -> None`

`json_database/__init__.py`

Replaces the record at `item_id` with `new_item`. It does not check for a
tombstone: `db[item_id] = new_item` does, and raises `InvalidItemID`.

#### `remove_item(item_id: int)`

`json_database/__init__.py`

Tombstones the slot at `item_id` by writing a marker dict. The slot is retained
so that all higher item IDs remain stable. Raises `InvalidItemID` if `item_id`
is out of range. The removed entry becomes invisible to `__iter__`, `__len__`,
`search_by_key` and `search_by_value`; accessing it via
`db[item_id]` raises `InvalidItemID`.

#### `get_item_id(item) -> int`

`json_database/__init__.py`

Returns the index of `item` using exact equality, or `-1` if not found.

#### `match_item(value, match_strategy=None) -> list`

`json_database/__init__.py`

Returns a list of `(item, index)` tuples for all exact matches. `match_strategy`
is accepted but unused; only exact equality is implemented.

#### `merge_item(value, item_id=None, match_strategy=None, merge_strategy=None) -> None`

`json_database/__init__.py`

Finds the matching item and merges `value` into it using `merge_dict`. Raises
`MatchError` if no match is found and `item_id` is not provided. `merge_strategy`
is accepted but unused.

#### `replace_item(value, item_id=None, match_strategy=None) -> None`

`json_database/__init__.py`

Finds the matching item and replaces it entirely with `value`. Raises `MatchError`
if no match and no `item_id`.

#### `append(value) -> int`

`json_database/__init__.py`

Unconditionally appends `value` (serialised). Returns the item ID. Prefer
`add_item` for duplicate control.

### Persistence

#### `commit() -> None`

`json_database/__init__.py`

Writes the database to disk via `JsonStorage.store()`. Must be called explicitly
when not using the context manager.

#### `reset() -> None`

`json_database/__init__.py`

Discards in-memory changes by reloading from disk. Raises `DatabaseNotCommitted`
if the file does not exist.

#### `print() -> None`

`json_database/__init__.py`

Pretty-prints the dict that holds the record list to stdout, tombstone slots
included.

#### Context manager

`__enter__` returns `self`. `__exit__` calls `commit()` and raises `SessionError`
on failure.

### Search Methods

#### `search_by_key(key: str, fuzzy: bool = False, thresh: float = 0.7, include_empty: bool = False) -> list`

`json_database/__init__.py`

Iterates only live (non-tombstoned) records and returns those containing `key`,
at any depth. The result is the dict that holds the key, which can be inside a record.

- Exact mode: returns a list of dicts (the records that contain the key).
- Fuzzy mode: returns a list of `(record, score)` tuples in record order. Only the
  matches inside one record are sorted by score.

#### `search_by_value(key: str, value, fuzzy: bool = False, thresh: float = 0.7) -> list`

`json_database/__init__.py`

Iterates only live (non-tombstoned) records and returns those where `key == value`.

- Exact mode: returns a list of matching records.
- Fuzzy mode: returns a list of `(record, score)` tuples in record order. Only the
  matches inside one record are sorted by score.

---

## XDG Variants

All XDG classes read the environment variables when Python imports
`json_database`. A later change of a variable has no effect. See [XDG Paths](XDG.md) for full details.

### JsonStorageXDG

`json_database/__init__.py`

```python
JsonStorageXDG(name: str, xdg_folder=xdg_cache_home(), disable_lock=False,
               subfolder="json_database", extension="json")
```

Stored at `{xdg_folder}/{subfolder}/{name}.{extension}`.
Default path: `~/.cache/json_database/{name}.json`.

### EncryptedJsonStorageXDG

`json_database/__init__.py`

```python
EncryptedJsonStorageXDG(encrypt_key: str, name: str, xdg_folder=xdg_data_home(),
                        disable_lock=False, subfolder="json_database", extension="ejson")
```

Default path: `~/.local/share/json_database/{name}.ejson`.

### JsonDatabaseXDG

`json_database/__init__.py`

```python
JsonDatabaseXDG(name: str, xdg_folder=xdg_data_home(), disable_lock=False,
                subfolder="json_database", extension="jsondb")
```

Default path: `~/.local/share/json_database/{name}.jsondb`.

### JsonConfigXDG

`json_database/__init__.py`

```python
JsonConfigXDG(name: str, xdg_folder=xdg_config_home(), disable_lock=False,
              subfolder="json_database", extension="json")
```

Default path: `~/.config/json_database/{name}.json`.

---

## Query

`json_database/search.py`

Fluent filter builder. Initialised from a `JsonDatabase` (or a single dict) and
narrowed by chaining filter methods. Each method mutates `self.result` and
returns `self`.

```python
from json_database import JsonDatabase
from json_database.search import Query

db = JsonDatabase("tasks", path="tasks.json")
db.add_item({"status": "active", "score": 80})
db.add_item({"status": "active", "score": 20})
db.add_item({"status": "done", "score": 90})
print(Query(db).equal("status", "active").above("score", 50).build())
```

```text
[{'status': 'active', 'score': 80}]
```

See [Search and Query](SEARCH.md) for all filter methods and their semantics.

---

## Exceptions

`json_database/exceptions.py`

| Exception | Base | Raised when |
|---|---|---|
| `InvalidItemID` | `ValueError` | `item_id` is out of range or invalid |
| `DatabaseNotCommitted` | `FileNotFoundError` | `reload()` called before the file exists |
| `SessionError` | `RuntimeError` | Context manager cannot commit/store |
| `MatchError` | `ValueError` | `merge_item` or `replace_item` finds no match |
| `DecryptionKeyError` | `KeyError` | Decryption fails (payload not raised by current code path) |
| `EncryptionKeyError` | `KeyError` | Encryption fails (payload not raised by current code path) |
| `EncryptedFileError` | `ValueError` | An encrypted file is damaged or not encrypted, or the key is wrong |

---

## Utility Functions

`json_database/utils.py`

These are used internally by the storage and search layers. They are importable
but considered internal API.

### `merge_dict`

`json_database/utils.py`

```python
merge_dict(base: dict, delta: dict, merge_lists=True, skip_empty=True,
           no_dupes=True, new_only=False) -> dict
```

Recursively merges `delta` into `base`. Returns `base`.

| Parameter | Effect when `True` |
|---|---|
| `merge_lists` | Appends list items rather than replacing the list |
| `skip_empty` | Does not overwrite a non-empty `base` value with an empty `delta` value (except `False`) |
| `no_dupes` | Deduplicates when merging lists |
| `new_only` | Skips keys that already exist in `base` |

### `fuzzy_match`

`json_database/utils.py`

```python
fuzzy_match(x: str, against: str) -> float
```

Returns a similarity ratio in `[0.0, 1.0]` using `difflib.SequenceMatcher`.

### `match_one`

`json_database/utils.py`

```python
match_one(query: str, choices: list | dict) -> tuple[str, float]
```

Returns `(best_match, score)` from `choices` using `fuzzy_match`.

### `load_commented_json`

`json_database/utils.py`

```python
load_commented_json(filename: str) -> object
```

Loads a JSON file, stripping lines that start with `//` or `#`.

### `jsonify_recursively`

`json_database/utils.py`

```python
jsonify_recursively(thing) -> dict | list | scalar
```

Converts arbitrary Python objects to JSON-serialisable structures by calling
`__dict__` on objects that are not already dicts, lists, or scalars.

### `get_key_recursively` / `get_key_recursively_fuzzy`

`json_database/utils.py`, `json_database/utils.py`

Traverse nested dicts and lists to find all dicts that contain a given key.
The fuzzy variant returns `(dict, score)` tuples sorted by descending score.

### `get_value_recursively` / `get_value_recursively_fuzzy`

`json_database/utils.py`, `json_database/utils.py`

Same traversal as above, but also checks that `key == target_value`. Fuzzy
variant matches on string similarity.

---

## DummyLock

`json_database/utils.py`

A lock that does nothing. Used when `disable_lock=True` is passed to any
storage constructor. Implements the same interface as `combo_lock.ComboLock`
(`acquire`, `release`, `__enter__`, `__exit__`).

---
[← Prev](XDG.md) · [Home](index.md) · [Next →](ARCHITECTURE.md)
