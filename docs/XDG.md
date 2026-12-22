# XDG paths
<!-- agent-hint
covers: where the XDG classes put their files and when they read the environment
source: json_database/__init__.py, json_database/xdg_utils.py
generated: no
verify: python3 -c 'import re,sys,ast,subprocess,tempfile;f="docs/XDG.md";t=open(f).read();b=re.findall("```python\n(.*?)```(?:\n\n```text\n(.*?)```)?",t,re.S);I=lambda c:exec(compile(ast.Module([n for n in ast.parse(c).body if isinstance(n,(ast.Import,ast.ImportFrom))],[]),f,"exec"));[I(c) for c,o in b];sys.exit(not any(o for c,o in b) or any(subprocess.run([sys.executable,"-c",c],capture_output=True,text=True,cwd=tempfile.mkdtemp()).stdout!=o for c,o in b if o))'
see: API.md
-->

The XDG classes put a file in a standard user directory, from a name only.

## Example

Set the variables **before** you import `json_database`.

```python
import os, tempfile

base = tempfile.mkdtemp()
for name in ("CACHE", "CONFIG", "DATA"):
    os.environ[f"XDG_{name}_HOME"] = os.path.join(base, name.lower())

from json_database import JsonStorageXDG, JsonConfigXDG, JsonDatabaseXDG

for store in (JsonStorageXDG("session"), JsonConfigXDG("myapp"), JsonDatabaseXDG("users")):
    path = store.db.path if isinstance(store, JsonDatabaseXDG) else store.path
    print(os.path.relpath(path, base))
```

```text
cache/json_database/session.json
config/json_database/myapp.json
data/json_database/users.jsondb
```

## Classes

| Class | Variable | Default directory | Extension |
| :--- | :--- | :--- | :--- |
| `JsonStorageXDG(name)` | `XDG_CACHE_HOME` | `~/.cache` | `json` |
| `JsonConfigXDG(name)` | `XDG_CONFIG_HOME` | `~/.config` | `json` |
| `JsonDatabaseXDG(name)` | `XDG_DATA_HOME` | `~/.local/share` | `jsondb` |
| `EncryptedJsonStorageXDG(key, name)` | `XDG_DATA_HOME` | `~/.local/share` | `ejson` |

`JsonStorageXDG` is for cache data. A user or a cleanup program can delete the cache directory at any time. For data that
you must keep, use `JsonDatabaseXDG`, `EncryptedJsonStorageXDG` or `JsonConfigXDG`.

The path is `<directory>/<subfolder>/<name>.<extension>`, with `subfolder="json_database"`.
Each class takes `xdg_folder`, `subfolder` and `extension` to change these parts.

The default of `xdg_folder` is set when Python imports `json_database`. A later change of a variable has no effect.
A variable that is empty or holds a relative path is ignored.

`json_database.xdg_utils` has the functions that read the variables at each call, for example `xdg_data_home()`.

---
[← Prev](ENCRYPTION.md) · [Home](index.md) · [Next →](API.md)
