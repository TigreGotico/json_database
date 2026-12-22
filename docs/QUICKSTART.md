# Quick start
<!-- agent-hint
covers: how to save a dict, keep records and search them
source: json_database/__init__.py
generated: no
verify: python3 -c 'import re,sys,ast,subprocess,tempfile;f="docs/QUICKSTART.md";t=open(f).read();b=re.findall("```python\n(.*?)```(?:\n\n```text\n(.*?)```)?",t,re.S);I=lambda c:exec(compile(ast.Module([n for n in ast.parse(c).body if isinstance(n,(ast.Import,ast.ImportFrom))],[]),f,"exec"));[I(c) for c,o in b];sys.exit(not any(o for c,o in b) or any(subprocess.run([sys.executable,"-c",c],capture_output=True,text=True,cwd=tempfile.mkdtemp()).stdout!=o for c,o in b if o))'
see: SEARCH.md
-->

This page shows the two main classes: `JsonStorage` for a dict and `JsonDatabase` for records.

## Persistent dictionary

```python
from json_database import JsonStorage

config = JsonStorage("my_config.json")   # loads the file if it is there
config["port"] = 5432
config.store()

config["port"] = 9999
config.reload()                          # read the file again
print(config)
```

```text
{'port': 5432}
```

`store()` makes the missing directories. It writes a temporary file and then replaces the old file,
so a reader sees the old content or the new content.
A line that starts with `//` or `#` is a comment in a file that you write by hand. A save removes the comments.

## Records

```python
from json_database import JsonDatabase

with JsonDatabase("users", "users.jsondb") as db:
    print(db.add_item({"name": "Alice", "age": 30}))
    print(db.add_item({"name": "Bob", "age": 25}))
    print(db.add_item({"name": "Alice", "age": 30}))   # same record

db = JsonDatabase("users", "users.jsondb")
db.remove_item(0)
print(len(db), list(db))
print(db.get_item_id({"name": "Bob", "age": 25}))
for record, score in db.search_by_value("name", "Bo", fuzzy=True):
    print(record["name"], round(score, 2))
db.commit()
```

```text
0
1
0
1 [{'name': 'Bob', 'age': 25}]
1
Bob 0.8
```

`add_item` returns the item ID. The ID is the position in the list, and it stays the same:
`remove_item` leaves a marker in that position. Access to a removed ID raises `InvalidItemID`.

The database keeps a copy of each record. An object becomes a dict of its attributes.
`JsonStorage` keeps a reference to the value that you give it, and does not convert objects.

Without the `with` block, call `commit()` to save.

---
[← Prev](INSTALL.md) · [Home](index.md) · [Next →](SEARCH.md)
