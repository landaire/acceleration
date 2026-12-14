# xex2 (Python)

- Parse, inspect, convert and patch Xbox 360 XEX2 executables from Python.
- Read the Xbox 360 formats the [acceleration](https://github.com/landaire/acceleration) crates read, each in a submodule.
- Wheels for CPython 3.10 to 3.14 on Linux x86_64, macOS (universal2) and Windows x86_64, with the Rust code linked in.

## Install

```sh
pip install xex2
# or
uv add xex2
```

## Use

```python
import xex2

xex = xex2.Xex2.parse(open("default.xex", "rb").read())
print(f"{xex.load_address:#010x}")

info = xex.execution_info  # None when the executable has no ExecutionInfo header
if info is not None:
    print(f"title {info.title_id:08X}, version {info.version.major}.{info.version.minor}")

for library in xex.imports:
    print(library.name, library.record_count)

pe = bytes(xex.extract_basefile())
patched = bytes(xex.modify(xex2.RemoveLimits.all()))
```

Byte results are `xex2.Bytes` objects. `bytes()` copies them into a Python `bytes`.

A failed call raises `Exception` with an `xex2.Error` as its argument. `str()` of the exception gives the message.

## Building from source

The extension is generated. [Diplomat](https://rust-diplomat.github.io/diplomat/) reads the bridge in [`crates/ffi`](../../crates/ffi/) and writes the [nanobind](https://github.com/wjakob/nanobind) sources, which link against the bridge as a static library.

You need Rust, CMake, [uv](https://docs.astral.sh/uv/) and this revision of `diplomat-tool`:

```sh
cargo install diplomat-tool --git https://github.com/rust-diplomat/diplomat --rev 13e37944b8 --locked
```

From the workspace root:

```sh
cargo build -p acceleration_ffi --release
python3 bindings/python/generate.py
cd bindings/python
uv sync --reinstall-package xex2
uv run pytest
```

Run all four steps again after you change the bridge.
