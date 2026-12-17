#!/usr/bin/env python3
"""Builds the Acceleration desktop app with the release profile and packages it.

Usage: build_defs/package_app.py --version VERSION --target TRIPLE
                                 [--revision REV] [--build-date YYYY-MM-DD]
                                 [--buck2 PATH] [--out-dir DIR]

Runs from the repository root on the platform it packages for:
- x86_64-unknown-linux-gnu: `Acceleration-VERSION-x86_64.flatpak`, a single-file Flatpak bundle.
- aarch64-unknown-linux-gnu: `Acceleration-VERSION-aarch64.flatpak`, a single-file Flatpak bundle.
  Both Linux bundles need `flatpak` with the org.freedesktop.Platform runtime and
  org.freedesktop.Sdk of FLATPAK_BRANCH installed.
- aarch64-apple-darwin: `Acceleration-VERSION-macos-arm64.dmg` holding `Acceleration.app`.
- x86_64-apple-darwin: `Acceleration-VERSION-macos-x86_64.dmg` holding `Acceleration.app`.
- x86_64-pc-windows-msvc: `Acceleration-VERSION-windows-x86_64-portable.zip` holding an
  `Acceleration` directory with `Acceleration.exe`.
- aarch64-pc-windows-msvc: `Acceleration-VERSION-windows-arm64-portable.zip` holding an
  `Acceleration` directory with `Acceleration.exe`.

The window title shows the build date and revision, passed to the build as Buck2 config.
Prints the package path.
"""

import argparse
import datetime
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUCK2 = ROOT / "bin" / ("buck2.cmd" if sys.platform == "win32" else "buck2")
TARGET = "root//crates/ui:acceleration_ui-bin"
PACKAGING = ROOT / "crates" / "ui" / "packaging"

APP_NAME = "Acceleration"
APP_ID = "net.landaire.Acceleration"
# The command the Flatpak and its desktop entry run.
LINUX_COMMAND = "acceleration-ui"
# The executable links against the toolchain's glibc (2.44 from nixpkgs), so the runtime must
# carry that version or a newer one.
FLATPAK_BRANCH = "26.08"
DOCUMENTS = ["README.md", "LICENSE-MIT", "LICENSE-APACHE"]


def run(*args, **kwargs):
    return subprocess.run(args, cwd=ROOT, check=True, **kwargs)


def build(buck2_path, revision, build_date):
    """Builds the app and returns the executable's path."""
    with tempfile.TemporaryDirectory() as scratch:
        report_path = Path(scratch) / "report.json"
        run(
            buck2_path,
            "build",
            "-c",
            "rust.profile=release",
            "-c",
            f"acceleration.revision={revision}",
            "-c",
            f"acceleration.build_date={build_date}",
            f"--build-report={report_path}",
            TARGET,
        )
        report = json.loads(report_path.read_text(encoding="utf-8"))
    outputs = report["results"][TARGET]["outputs"]["DEFAULT"]
    if len(outputs) != 1:
        sys.exit(f"error: {TARGET} has {len(outputs)} default outputs, not 1")
    return ROOT / outputs[0]


def workspace_version():
    with open(ROOT / "Cargo.toml", "rb") as manifest:
        return tomllib.load(manifest)["workspace"]["package"]["version"]


def default_revision():
    """The short hash of the checked-out commit, or an empty string outside a Git checkout."""
    result = subprocess.run(
        ["git", "rev-parse", "--short=12", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def check_linux_binary(binary, loader):
    """A Flatpak runtime has the standard loader and no Nix store, so the executable must name
    the standard loader and carry no runpath (a Nix dev shell adds one)."""
    headers = run("readelf", "-l", "-d", str(binary), capture_output=True, text=True).stdout
    if loader not in headers:
        sys.exit(f"error: {binary} does not use the standard loader {loader}")
    if "(RUNPATH)" in headers or "(RPATH)" in headers:
        if shutil.which("patchelf") is None:
            sys.exit(f"error: {binary} has a runpath and patchelf is not installed to remove it")
        run("patchelf", "--remove-rpath", str(binary))


def package_flatpak(binary, version, out_dir, arch):
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        build_dir = scratch / "build"
        repo = scratch / "repo"
        run(
            "flatpak",
            "build-init",
            f"--arch={arch}",
            str(build_dir),
            APP_ID,
            "org.freedesktop.Sdk",
            "org.freedesktop.Platform",
            FLATPAK_BRANCH,
        )
        files = build_dir / "files"
        install(binary, files / "bin" / LINUX_COMMAND, executable=True)
        install(PACKAGING / f"{APP_ID}.desktop", files / "share" / "applications" / f"{APP_ID}.desktop")
        install(PACKAGING / f"{APP_ID}.metainfo.xml", files / "share" / "metainfo" / f"{APP_ID}.metainfo.xml")
        icon = ROOT / "crates" / "ui" / "assets" / "icon-256.png"
        install(icon, files / "share" / "icons" / "hicolor" / "256x256" / "apps" / f"{APP_ID}.png")
        for document in DOCUMENTS:
            install(ROOT / document, files / "share" / "licenses" / APP_ID / document)

        # The host file system is shared read-write so files open and save in place, the
        # network for development consoles over XBDM.
        run(
            "flatpak",
            "build-finish",
            str(build_dir),
            "--share=ipc",
            "--share=network",
            "--socket=x11",
            "--socket=wayland",
            "--socket=fallback-x11",
            "--device=dri",
            "--filesystem=host",
            f"--command={LINUX_COMMAND}",
        )
        run("flatpak", "build-export", f"--arch={arch}", str(repo), str(build_dir))
        bundle = out_dir / f"{APP_NAME}-{version}-{arch}.flatpak"
        run("flatpak", "build-bundle", f"--arch={arch}", str(repo), str(bundle), APP_ID)
    return bundle


def check_macos_binary(binary):
    """A Mac has only the libraries under /usr/lib and /System/Library."""
    listing = run("otool", "-L", str(binary), capture_output=True, text=True).stdout
    libraries = [line.split()[0] for line in listing.splitlines()[1:] if line.strip()]
    foreign = [path for path in libraries if not path.startswith(("/usr/lib/", "/System/Library/"))]
    if foreign:
        sys.exit(f"error: {binary} loads libraries macOS does not provide: {', '.join(foreign)}")


def package_macos(binary, version, out_dir, arch):
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        app = scratch / f"{APP_NAME}.app"
        contents = app / "Contents"
        install(binary, contents / "MacOS" / APP_NAME, executable=True)
        for document in DOCUMENTS:
            install(ROOT / document, contents / "Resources" / document)

        iconset = scratch / f"{APP_NAME}.iconset"
        iconset.mkdir()
        source = PACKAGING / "icon-1024.png"
        for size in (16, 32, 128, 256, 512):
            for scale in (1, 2):
                suffix = "" if scale == 1 else "@2x"
                pixels = size * scale
                run(
                    "sips",
                    "-z",
                    str(pixels),
                    str(pixels),
                    str(source),
                    "--out",
                    str(iconset / f"icon_{size}x{size}{suffix}.png"),
                    capture_output=True,
                )
        run("iconutil", "-c", "icns", str(iconset), "-o", str(contents / "Resources" / f"{APP_NAME}.icns"))

        bundle_version = workspace_version()
        info = {
            "CFBundleName": APP_NAME,
            "CFBundleDisplayName": APP_NAME,
            "CFBundleIdentifier": APP_ID,
            "CFBundleVersion": bundle_version,
            "CFBundleShortVersionString": bundle_version,
            "CFBundleExecutable": APP_NAME,
            "CFBundleIconFile": APP_NAME,
            "CFBundlePackageType": "APPL",
            "NSHighResolutionCapable": True,
            "LSMinimumSystemVersion": "11.0",
        }
        with open(contents / "Info.plist", "wb") as plist:
            plistlib.dump(info, plist)

        image = out_dir / f"{APP_NAME}-{version}-macos-{arch}.dmg"
        # hdiutil's estimate from -srcfolder can leave the image too small, so size it from the
        # bundle with headroom.
        megabytes = sum(path.stat().st_size for path in app.rglob("*") if path.is_file()) // (1 << 20)
        run(
            "hdiutil",
            "create",
            "-volname",
            APP_NAME,
            "-srcfolder",
            str(app),
            "-size",
            f"{megabytes * 12 // 10 + 32}m",
            "-ov",
            "-format",
            "UDZO",
            str(image),
        )
    return image


def package_windows(binary, version, out_dir, arch):
    archive = out_dir / f"{APP_NAME}-{version}-windows-{arch}-portable.zip"
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as out:
        out.write(binary, f"{APP_NAME}/{APP_NAME}.exe")
        for document in DOCUMENTS:
            out.write(ROOT / document, f"{APP_NAME}/{document}")
    return archive


def install(source, destination, executable=False):
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    if executable:
        os.chmod(destination, 0o755)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True, help="the release version in the package name")
    parser.add_argument("--target", required=True, help="the target triple to package for")
    parser.add_argument("--revision", default=None, help="the revision in the window title (default: Git HEAD)")
    parser.add_argument(
        "--build-date", default=None, help="the date in the window title, YYYY-MM-DD (default: today, UTC)"
    )
    parser.add_argument("--buck2", default=str(BUCK2), help="the buck2 executable (default: bin/buck2)")
    parser.add_argument("--out-dir", type=Path, default=ROOT, help="the directory to write the package to")
    args = parser.parse_args()

    packagers = {
        "x86_64-unknown-linux-gnu": (
            lambda binary: check_linux_binary(binary, "/lib64/ld-linux-x86-64.so.2"),
            lambda binary, version, out_dir: package_flatpak(binary, version, out_dir, "x86_64"),
        ),
        "aarch64-unknown-linux-gnu": (
            lambda binary: check_linux_binary(binary, "/lib/ld-linux-aarch64.so.1"),
            lambda binary, version, out_dir: package_flatpak(binary, version, out_dir, "aarch64"),
        ),
        "aarch64-apple-darwin": (
            check_macos_binary,
            lambda binary, version, out_dir: package_macos(binary, version, out_dir, "arm64"),
        ),
        "x86_64-apple-darwin": (
            check_macos_binary,
            lambda binary, version, out_dir: package_macos(binary, version, out_dir, "x86_64"),
        ),
        "x86_64-pc-windows-msvc": (
            None,
            lambda binary, version, out_dir: package_windows(binary, version, out_dir, "x86_64"),
        ),
        "aarch64-pc-windows-msvc": (
            None,
            lambda binary, version, out_dir: package_windows(binary, version, out_dir, "arm64"),
        ),
    }
    if args.target not in packagers:
        sys.exit(f"error: no desktop package for {args.target}")
    check, package = packagers[args.target]

    revision = args.revision if args.revision is not None else default_revision()
    build_date = args.build_date or datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    built = build(args.buck2, revision, build_date)
    with tempfile.TemporaryDirectory() as scratch:
        # The build output is read-only; checks may rewrite the executable.
        binary = Path(scratch) / built.name
        shutil.copyfile(built, binary)
        os.chmod(binary, 0o755)
        if check is not None:
            check(binary)
        print(package(binary, args.version, out_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
