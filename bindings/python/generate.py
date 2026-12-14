#!/usr/bin/env python3
"""Generates the nanobind extension sources from the bridge in crates/ffi.

Writes crates/ffi/bindings/nanobind, which CMakeLists.txt compiles. Needs the
`diplomat-tool` that README.md names on the PATH.
"""

import pathlib
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
FFI = ROOT / "crates" / "ffi"
OUTPUT = FFI / "bindings" / "nanobind"


def main():
    # Removed first so sources of deleted types do not stay behind for the CMake glob.
    shutil.rmtree(OUTPUT, ignore_errors=True)
    OUTPUT.mkdir(parents=True)
    subprocess.run(
        [
            "diplomat-tool",
            "nanobind",
            str(OUTPUT),
            "--entry",
            str(FFI / "src" / "lib.rs"),
            "--config-file",
            str(FFI / "diplomat.toml"),
            "--silent",
        ],
        cwd=ROOT,
        check=True,
    )


if __name__ == "__main__":
    main()
