# Encryption
<!-- agent-hint
covers: what EncryptedJsonStorage writes, what key it takes and what it does not protect
source: json_database/crypto.py, json_database/__init__.py:EncryptedJsonStorage
generated: no
verify: python3 -c 'import re,sys,subprocess;t=open("docs/ENCRYPTION.md").read();p=re.findall("```python\n(.*?)```\n\n```text\n(.*?)```",t,re.S);sys.exit(not p or any(subprocess.run([sys.executable,"-c",c],capture_output=True,text=True,cwd=__import__("tempfile").mkdtemp()).stdout!=o for c,o in p))'
see: XDG.md
-->

`EncryptedJsonStorage` keeps the dict in plain form in memory and writes it encrypted with AES-GCM.
It needs the [`crypto` extra](INSTALL.md).

## Example

```python
import json
from json_database import EncryptedJsonStorage

key = "1234567890123456"   # 16 characters
store = EncryptedJsonStorage(key, "secrets.ejson")
store["api_key"] = "abc123"
store.store()

with open("secrets.ejson") as f:
    print(sorted(json.load(f)))
print(EncryptedJsonStorage(key, "secrets.ejson")["api_key"])

try:
    EncryptedJsonStorage("x" * 16, "secrets.ejson")
except ValueError as error:
    print(error)
```

```text
['ciphertext', 'nonce', 'tag']
abc123
MAC check failed
```

## What is on disk

The JSON data is compressed with zlib, then encrypted. The file holds three hex strings.
Each save uses a random nonce. A wrong key or a changed file stops the load with `ValueError`.

A payload with no `tag` field is also accepted: its last 16 bytes of `ciphertext` are the tag.

## The key

- The class needs a `str` of 16 characters, else it raises `AssertionError`.
- With 16 ASCII characters, the key has 16 bytes and the cipher is **AES-128**.
- The library does not derive or stretch the key. The bytes of the string are the AES key. Use random characters.
- The functions in `json_database.crypto` cut a longer key to 16 characters with no message.

## What it does not protect

- A person with the key can read and change the file.
- The file name, size and modification time are visible. The size depends on the content.
- The data in memory is plain.

## Limits

- `store(path)` ignores `path`. It writes to the path of the object.
- If a save fails, the dict in memory keeps the encrypted form. Make the object again.

`EncryptedJsonStorageXDG(key, name)` writes to `<XDG data home>/json_database/<name>.ejson`.

---
[← Prev](SEARCH.md) · [Home](index.md) · [Next →](XDG.md)
