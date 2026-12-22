# Search and query
<!-- agent-hint
covers: what each search method and Query filter returns
source: json_database/search.py, json_database/utils.py
generated: no
verify: python3 -c 'import re,sys,subprocess;t=open("docs/SEARCH.md").read();p=re.findall("```python\n(.*?)```\n\n```text\n(.*?)```",t,re.S);sys.exit(not p or any(subprocess.run([sys.executable,"-c",c],capture_output=True,text=True,cwd=__import__("tempfile").mkdtemp()).stdout!=o for c,o in p))'
see: ENCRYPTION.md
-->

Search all nested dicts of a database, or filter its records with `Query`.

## Example

```python
from json_database import JsonDatabase
from json_database.search import Query

db = JsonDatabase("products", "products.json")
db.add_item({"name": "Laptop", "price": 999, "tags": ["work"]})
db.add_item({"name": "Mouse", "price": 29, "tags": ["sale"], "maker": {"city": "Porto"}})

print([r["name"] for r in Query(db).below("price", 100).contains_value("tags", "sale").build()])
print(db.search_by_key("city"))
```

```text
['Mouse']
[{'city': 'Porto'}]
```

## Database search

| Method | Returns |
| :--- | :--- |
| `search_by_key(key, fuzzy=False, thresh=0.7, include_empty=False)` | Each dict that has `key`. |
| `search_by_value(key, value, fuzzy=False, thresh=0.7)` | Each dict where `key` equals `value`. |

Both methods return the dict that holds the key. That dict can be inside a record, as in the example.
`search_by_key` skips a `None` value, unless `include_empty=True`.
With `fuzzy=True`, each result is a `(dict, score)` pair, and the best score is first.
The score is the `difflib.SequenceMatcher` ratio from 0 to 1.

## Query filters

`Query(db)` starts with all records. Each filter removes records and returns the same `Query`.
`build()` returns the list. The list holds the stored records, not copies.

| Filter | Keeps a record when |
| :--- | :--- |
| `contains_key(key, fuzzy, thresh=0.7)` | The record has the key. |
| `contains_value(key, value, fuzzy, thresh=0.75)` | The string, list or dict keys of the field hold `value`. |
| `value_contains(key, value)` | `value` is in the field. The field must be a string, list or dict. |
| `value_contains_token(key, value, fuzzy, thresh=0.75)` | `value` is a word of the string, or an item of the list. |
| `equal(key, value)` | The field equals `value`. |
| `below`, `above`, `below_or_equal`, `above_or_equal` | The comparison with `value` is true. |
| `in_range(key, min_value, max_value)` | The field is between the two bounds, and not equal to them. |
| `all()` | Always. |

Each filter except `all()` accepts `ignore_case=True`.
With it, `equal` with a string `value` needs a string field in each record that has the key.

---
[← Prev](QUICKSTART.md) · [Home](index.md) · [Next →](ENCRYPTION.md)
