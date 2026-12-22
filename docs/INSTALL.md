# Installation
<!-- agent-hint
covers: which Python versions and packages the library needs
source: pyproject.toml, .github/workflows/build-tests.yml
generated: no
verify: python3 -c 'import re,sys;t=open("docs/INSTALL.md").read();[exec(c) for c in re.findall("```python\n(.*?)```",t,re.S)];p=open("pyproject.toml").read();sys.exit(any(x not in p for x in re.findall("`(combo_lock[^`]*)`",t)) or any(not re.search("^"+x+" *=",p,re.M) for x in re.findall(r"json_database\[(\w+)\]",t)) or not re.search("requires-python = .>="+re.findall(r"Python (3\.\d+) or later",t)[0],p))'
see: QUICKSTART.md
-->

This page tells you how to install the library and its extras.

## Example

```python
from json_database import JsonStorage
from json_database.version import __version__
```

## Steps

1. Install the package.

```bash
uv pip install --prerelease=allow json_database
```

2. For encryption, install the `crypto` extra. It adds `pycryptodomex`. The library also accepts `pycryptodome`.

```bash
uv pip install --prerelease=allow 'json_database[crypto]'
```

Without one of these packages, a load or a save of encrypted data raises `ImportError`.

## Requirements

`pyproject.toml` needs Python 3.8 or later. CI tests Python 3.10 to 3.14.
The one required dependency is `combo_lock>=0.2.1,<1.0.0`, which locks a file between threads and processes.

## HiveMind plugin

The HiveMind database plugin is the separate package
[`hivemind-json-db-plugin`](https://github.com/JarbasHiveMind/hivemind-json-db-plugin).

```bash
uv pip install --prerelease=allow hivemind-json-db-plugin
```

In the 1.x releases, the `hpm` extra (`json_database[hpm]`) installs that plugin too.
The `pyproject.toml` file states that release 2.0.0 removes the extra.

---
[Home](index.md) · [Next →](QUICKSTART.md)
