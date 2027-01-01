# Encryption
<!-- agent-hint
covers: what EncryptedJsonStorage writes, what key it takes and what it does not protect
source: json_database/crypto.py, json_database/__init__.py:EncryptedJsonStorage
generated: no
verify: python3 -c 'import re,sys,ast,subprocess,tempfile;f="docs/ENCRYPTION.md";t=open(f).read();b=re.findall("```python\n(.*?)```(?:\n\n```text\n(.*?)```)?",t,re.S);I=lambda c:exec(compile(ast.Module([n for n in ast.parse(c).body if isinstance(n,(ast.Import,ast.ImportFrom))],[]),f,"exec"));[I(c) for c,o in b];sys.exit(not any(o for c,o in b) or any(subprocess.run([sys.executable,"-c",c],capture_output=True,text=True,cwd=tempfile.mkdtemp()).stdout!=o for c,o in b if o))'
see: XDG.md
-->

`EncryptedJsonStorage` keeps the dict in plain form in memory and writes it encrypted with AES-GCM.
It needs the [`crypto` extra](INSTALL.md). `EncryptedJsonStorageXDG(key, name)` writes to
`<XDG data home>/json_database/<name>.ejson`.

`store(path)` writes to `path`, or to the constructor path when `path` is omitted.
A relative path is resolved against the current working directory.

## Example

```python
import json, os
from json_database import EncryptedJsonStorage

os.environ["APP_KEY"] = "1234567890123456"   # only for this example: set it outside the program
key = os.environ["APP_KEY"]                  # 16 characters
store = EncryptedJsonStorage(key, "secrets.ejson")
store["api_key"] = "abc123"
store.store()

with open("secrets.ejson") as f:
    print(sorted(json.load(f)))
print(EncryptedJsonStorage(key, "secrets.ejson")["api_key"])

try:
    EncryptedJsonStorage("x" * 16, "secrets.ejson")
except ValueError as error:
    print(type(error).__name__)
```

```text
['ciphertext', 'nonce', 'tag']
abc123
EncryptedFileError
```

## What is on disk

The JSON data is compressed with zlib, then encrypted. The file holds three hex strings.
Each save uses a random nonce.

A payload with no `tag` field is also accepted: its last 16 bytes of `ciphertext` are the tag. The Web Crypto API of a
browser writes the tag in that place, so the library can read what a browser encrypted, if the text was compressed with
zlib first.

## A changed file

**A load that works does not prove that the file is recent.** A damaged file, or a changed `ciphertext`, `tag` or
`nonce`, raises an error, but a deleted file or an older copy does not.

| File | Result of the load |
| :--- | :--- |
| Wrong key, or a changed value in the payload | `EncryptedFileError` |
| `ciphertext` or `nonce` missing (a plain `{}` file is not encrypted) | `EncryptedFileError` |
| Cut off, empty, or not JSON | `EncryptedFileError` |
| No file, for a new object | **An empty dict**, with no message. |
| A valid encrypted file that holds an empty dict | **An empty dict**, with no message. |
| An older copy of the file | **The old data**, with no message. |

`EncryptedFileError` is a `ValueError`. After the error, the file and the dict stay as they were. If you then call
`store()` for the same path, the new store completes and the library keeps the damaged file under [another name](API.md#storepath-str--none---none).
A store to another path leaves the damaged file untouched. The linked section gives the recovery steps.

A person who can write the file can thus delete your data or put old data back, without the key. If an empty dict is
not a valid state for your program, check for it after the load, before you save.

## The key

- Keep the key out of the source code. Read it from an environment variable or a secrets manager, as in the example.
- The class needs a `str` of 16 characters, else it raises `AssertionError`.
- With 16 ASCII characters, the key has 16 bytes and the cipher is **AES-128**.
- The library does not derive or stretch the key. The bytes of the string are the AES key. Use random characters.
- The functions in `json_database.crypto` cut a longer key to 16 characters with no message.

## What it does not protect

- A person with the key can read and change the file.
- A person who can write the file can delete it or replace it with an older copy. See [a changed file](#a-changed-file).
- The file name, size and modification time are visible. The size depends on the content.
- The data in memory is plain.

---
[← Prev](SEARCH.md) · [Home](index.md) · [Next →](XDG.md)
