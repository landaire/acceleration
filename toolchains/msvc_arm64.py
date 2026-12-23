#!/usr/bin/env python3
"""Finds the ARM64 MSVC build tools and writes JSON descriptors for run_msvc_tool.

Mirrors prelude/toolchains/msvc/vswhere.py for ARM64 hosts, querying vswhere for
Microsoft.VisualStudio.Component.VC.Tools.ARM64 and preferring native Hostarm64/arm64
binaries (falling back to Hostx64/arm64) with ARM64 VC, UCRT and Windows SDK libraries.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import winreg
from pathlib import Path
from typing import IO, NamedTuple

REQUIRED_VC_EXES = ["cl.exe", "cvtres.exe", "lib.exe", "link.exe"]


class OutputJsonFiles(NamedTuple):
    cl: IO[str]
    cvtres: IO[str]
    lib: IO[str]
    armasm64: IO[str]
    link: IO[str]
    rc: IO[str]


class Tool(NamedTuple):
    exe: Path | None
    LIB: list[Path] = []
    PATH: list[Path] = []
    INCLUDE: list[Path] = []


def find_in_path(executable, is_optional=False):
    which = shutil.which(executable)
    if which is None:
        if is_optional:
            return Tool(None)
        print(f"{executable} not found in PATH", file=sys.stderr)
        sys.exit(1)
    return Tool(Path(which))


def newest(versions):
    """The highest of dotted version strings, or None."""
    return max(versions, key=lambda version: [int(part) for part in version.split(".") if part.isdigit()], default=None)


def get_ucrt_dir():
    registry = winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE)
    key_name = "SOFTWARE\\Microsoft\\Windows Kits\\Installed Roots"
    registry_key = winreg.OpenKey(registry, key_name)
    kits_root = Path(winreg.QueryValueEx(registry_key, "KitsRoot10")[0])

    available_versions = [
        entry.name
        for entry in kits_root.joinpath("lib").iterdir()
        if entry.name.startswith("10.") and entry.joinpath("ucrt", "arm64").is_dir()
    ]

    return kits_root, newest(available_versions)


def get_sdk10_dir():
    windows_sdk_dir = os.environ.get("WindowsSdkDir")
    windows_sdk_version = os.environ.get("WindowsSDKVersion")
    if windows_sdk_dir is not None and windows_sdk_version is not None:
        return Path(windows_sdk_dir), windows_sdk_version.removesuffix("\\")

    registry = winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE)
    key_name = "SOFTWARE\\Microsoft\\Microsoft SDKs\\Windows\\v10.0"
    registry_key = winreg.OpenKey(
        registry, key_name, access=winreg.KEY_READ | winreg.KEY_WOW64_32KEY
    )
    installation_folder = Path(
        winreg.QueryValueEx(registry_key, "InstallationFolder")[0]
    )

    available_versions = [
        entry.name
        for entry in installation_folder.joinpath("lib").iterdir()
        if entry.joinpath("um", "arm64", "kernel32.lib").is_file()
    ]

    return installation_folder, newest(available_versions)


def find_with_vswhere_exe():
    program_files = os.environ.get("ProgramFiles(x86)") or os.environ.get("ProgramFiles")
    if program_files is None:
        print(
            "expected a ProgramFiles(x86) or ProgramFiles environment variable",
            file=sys.stderr,
        )
        sys.exit(1)

    vswhere_exe = (
        Path(program_files) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    )
    vswhere_json = subprocess.check_output(
        [
            vswhere_exe,
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.ARM64",
            "-format",
            "json",
            "-utf8",
            "-nologo",
        ],
        encoding="utf-8",
    )

    instances = json.loads(vswhere_json)
    instances.sort(
        key=lambda vs: [int(n) for n in vs["installationVersion"].split(".")],
        reverse=True,
    )

    for vs_instance in instances:
        installation_path = Path(vs_instance["installationPath"])
        version_file = (
            installation_path
            / "VC"
            / "Auxiliary"
            / "Build"
            / "Microsoft.VCToolsVersion.default.txt"
        )
        if not version_file.is_file():
            continue
        vc_tools_version = version_file.read_text(encoding="utf-8").strip()
        tools_path = installation_path / "VC" / "Tools" / "MSVC" / vc_tools_version
        lib_path = tools_path / "lib" / "arm64"
        include_path = tools_path / "include"
        if not lib_path.is_dir():
            continue

        bin_path = None
        for host_dir in ("Hostarm64", "Hostx64"):
            candidate = tools_path / "bin" / host_dir / "arm64"
            if all((candidate / exe).is_file() for exe in REQUIRED_VC_EXES):
                bin_path = candidate
                break
        if bin_path is None:
            continue

        path_dirs = [bin_path]
        lib_dirs = [lib_path]
        include_dirs = [include_path]

        rc_exe = None
        ucrt, ucrt_version = get_ucrt_dir()
        if ucrt and ucrt_version:
            lib_dirs.append(ucrt / "lib" / ucrt_version / "ucrt" / "arm64")
            include_dirs.append(ucrt / "include" / ucrt_version / "ucrt")
            for bin_arch in ("arm64", "x64"):
                ucrt_bin = ucrt / "bin" / ucrt_version / bin_arch
                if ucrt_bin.is_dir():
                    path_dirs.append(ucrt_bin)
                    candidate_rc = ucrt_bin / "rc.exe"
                    if rc_exe is None and candidate_rc.is_file():
                        rc_exe = candidate_rc
                    break

        sdk, sdk_version = get_sdk10_dir()
        if sdk and sdk_version:
            for bin_candidate in (
                sdk / "bin" / sdk_version / "arm64",
                sdk / "bin" / "arm64",
                sdk / "bin" / sdk_version / "x64",
                sdk / "bin" / "x64",
            ):
                if bin_candidate.is_dir():
                    path_dirs.append(bin_candidate)
                    if rc_exe is None and (bin_candidate / "rc.exe").is_file():
                        rc_exe = bin_candidate / "rc.exe"
                    break
            lib_dirs.append(sdk / "lib" / sdk_version / "um" / "arm64")
            include_dirs.append(sdk / "include" / sdk_version / "um")
            include_dirs.append(sdk / "include" / sdk_version / "cppwinrt")
            include_dirs.append(sdk / "include" / sdk_version / "winrt")
            include_dirs.append(sdk / "include" / sdk_version / "shared")

        armasm64_exe = bin_path / "armasm64.exe"
        if not armasm64_exe.is_file():
            armasm64_exe = None

        return [
            Tool(exe=bin_path / "cl.exe", LIB=lib_dirs, PATH=path_dirs, INCLUDE=include_dirs),
            Tool(exe=bin_path / "cvtres.exe", LIB=lib_dirs, PATH=path_dirs, INCLUDE=include_dirs),
            Tool(exe=bin_path / "lib.exe", LIB=lib_dirs, PATH=path_dirs, INCLUDE=include_dirs),
            Tool(exe=armasm64_exe, LIB=lib_dirs, PATH=path_dirs, INCLUDE=include_dirs),
            Tool(exe=bin_path / "link.exe", LIB=lib_dirs, PATH=path_dirs, INCLUDE=include_dirs),
            Tool(exe=rc_exe, LIB=lib_dirs, PATH=path_dirs, INCLUDE=include_dirs),
        ]

    print(
        "vswhere.exe did not find an ARM64 MSVC toolchain containing "
        + ", ".join(REQUIRED_VC_EXES),
        file=sys.stderr,
    )
    sys.exit(1)


def write_tool_json(out, tool):
    out.write(json.dumps(tool._asdict(), indent=4, default=lambda p: str(p)))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cl", type=argparse.FileType("w"), required=True)
    parser.add_argument("--cvtres", type=argparse.FileType("w"), required=True)
    parser.add_argument("--lib", type=argparse.FileType("w"), required=True)
    parser.add_argument("--armasm64", type=argparse.FileType("w"), required=True)
    parser.add_argument("--link", type=argparse.FileType("w"), required=True)
    parser.add_argument("--rc", type=argparse.FileType("w"), required=True)
    output = OutputJsonFiles(**vars(parser.parse_args()))

    if "VCINSTALLDIR" in os.environ:
        cl_exe, cvtres_exe, lib_exe, link_exe = (
            find_in_path(exe) for exe in REQUIRED_VC_EXES
        )
        armasm64_exe = find_in_path("armasm64.exe", is_optional=True)
        rc_exe = find_in_path("rc.exe", is_optional=True)
    else:
        cl_exe, cvtres_exe, lib_exe, armasm64_exe, link_exe, rc_exe = (
            find_with_vswhere_exe()
        )

    write_tool_json(output.cl, cl_exe)
    write_tool_json(output.cvtres, cvtres_exe)
    write_tool_json(output.lib, lib_exe)
    write_tool_json(output.armasm64, armasm64_exe)
    write_tool_json(output.link, link_exe)
    write_tool_json(output.rc, rc_exe)


if __name__ == "__main__":
    main()
