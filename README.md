# acceleration

Libraries and tools for Xbox 360 file formats.

## tl;dr

- Parse, rebuild, convert and sign XEX2 executables with the `xex2` crate or the `xex2ool` CLI.
- Compress with LZX (`lzxc`)
- Reimplement the kernel's AES, RSA and RotSumSha primitives (`xecrypt`).
- Read, edit and create XContent packages (CON/LIVE/PIRS over STFS or SVOD): browse and change their files through one read/write filesystem, edit their metadata, and commit the changes in place, rehashed and signed (`xcontent`, `stfs`, `svod`).
- List and extract the files of Xbox and Xbox 360 game disc images (`gdf`, `acceleration`).
- Unpack Xbox Live Marketplace downloads (XCP), decrypting cabinets with their package key, and open the package inside (`xenon_xcp`, `acceleration`).
- Build title updates from two versions of a game's executable, in the app or with a library (`acceleration_ui`, `title_update`).
- Inspect devkit flash captures and their internal memory unit, and compile shadowboot images (`xflash`, `shadowboot`).
- List, extract and recover files of FATX volumes, including deleted ones, and format and change volumes in image files (`xenon_fatx`, `fatxtool`).
- Identify hard disk, memory unit and USB storage images, list their partitions, and write devkit partition tables (`xenon_disk`, `fatxtool`).
- Prebuilt executables for Linux, macOS and Windows on every release, a Nix flake, and `cargo install` for the published tools.

## Crates

| Crate | What it does |
| --- | --- |
| [`xex2`](crates/xex2/) | XEX2 executable parser, rebuilder, signer, and delta patch (XEXP) application |
| [`xex2ool`](crates/xex2ool/) | CLI for inspecting and modifying XEX files |
| [`lzxc`](crates/lzxc/) | LZX compression encoder (round-trips with `lzxd`) |
| [`xenon_lzx`](crates/xenon_lzx/) | LZX decoder that behaves like the console kernel's, including delta patch reference data |
| [`xecrypt`](crates/xecrypt/) | AES, RSA, and RotSumSha primitives from the Xbox 360 kernel |
| [`sfcx`](crates/sfcx/) | Sans-io reader for devkit flash images, logical or raw NAND with spare areas, with a VFS |
| [`xflash`](crates/xflash/) | Command-line inspector for devkit flash images and their memory unit |
| [`xenon_fatx`](crates/fatx/) | Sans-io reader, writer and forensic scanner for FATX volumes |
| [`fatxtool`](crates/fatxtool/) | Command-line inspector, recovery tool and editor for FATX volumes |
| [`shadowboot`](crates/shadowboot/) | Layer compiler for deanxbox shadowboot images |
| [`xexpansion`](crates/xexpansion/) | Builder, devkit signer and verifier for hypervisor expansion packages (HXPC) |
| [`xcontent`](crates/xcontent/) | XContent package (CON/LIVE/PIRS) reader, editor, builder and signer |
| [`title_update`](crates/title_update/) | Builds title update packages from the original and updated executables of a title |
| [`xenon_xcp`](crates/xcp/) | Sans-io reader for Xbox Live Marketplace downloads (XCP): encrypted or plain cabinets and compressed SVOD packages |
| [`stfs`](crates/stfs/) | STFS read/write filesystem and VFS |
| [`gdf`](crates/gdf/) | Reader for Xbox and Xbox 360 game disc images (GDF, also called XDVDFS), with a VFS |
| [`system_update`](crates/system_update/) | Installs a system update package over a set of system flash files |
| [`xdk_recovery`](crates/xdk_recovery/) | Reads XDK remote recovery packages (`XDKRecoveryXenon*.exe`) and plans the files they install on a devkit |
| [`xenon_types`](crates/xenon_types/) | Shared newtypes (`TitleId`, `Sha1Hash`, `AesKey`, etc.) |
| [`xenon_io`](crates/xenon_io/) | Sans-io machine, read driver and integrity-check types shared by the storage readers |
| [`xenon_disk`](crates/xenon_disk/) | Partition layouts, devkit partition tables and device detection for hard disks, memory units and USB storage |
| [`acceleration_ui`](crates/ui/) | Desktop and web app for packages, executables, FATX volumes, flash images, keyvaults, shadowboot images, game discs and devkits |

## Executables

Each [GitHub release](https://github.com/landaire/acceleration/releases) has the desktop app, Acceleration, as a macOS disk image, a Linux Flatpak bundle and a Windows portable zip. It also has an archive for each platform with `acceleration`, `acceleration_ui`, `xex2ool`, `xexpansion`, `xflash`, `fatxtool` and `shadowboot`. The published tools also install from crates.io, for example `cargo install xex2ool`.

| File | Contents |
|---|---|
| `Acceleration-<version>-macos-{arm64,x86_64}.dmg` | The desktop app for macOS |
| `Acceleration-<version>-{x86_64,aarch64}.flatpak` | The desktop app for Linux, as a Flatpak bundle |
| `Acceleration-<version>-windows-{x86_64,arm64}-portable.zip` | The desktop app for Windows |
| `acceleration-<version>-{x86_64,aarch64}-unknown-linux-gnu.tar.gz` | Executables for Linux |
| `acceleration-<version>-{aarch64,x86_64}-apple-darwin.tar.gz` | Executables for macOS |
| `acceleration-<version>-{x86_64,aarch64}-pc-windows-msvc.zip` | Executables for Windows |
| `acceleration`, `acceleration_ui`, `fatxtool`, `shadowboot`, `xex2ool`, `xexpansion`, `xflash` | DotSlash files for every platform |

Once a day, if `main` has moved since the last nightly, its head is published as a nightly pre-release tagged `nightly-YYYY-MM-DD-COMMIT`. Nightlies are kept, so you can pin one the same way as a versioned release.

### DotSlash

The files without an extension are [DotSlash](https://dotslash-cli.com/) files, not executables. Each one is a small text file that names the archive for each platform with its size and hash. With DotSlash installed, a DotSlash file runs like the tool itself. DotSlash downloads the archive for your platform, checks it, and caches it. Checking the file into your repository pins the tool to that release.

```text
chmod +x xflash
./xflash /path/to/nand.bin info
```

On Windows, run `dotslash xflash /path/to/nand.bin info`.

### Nix

The flake builds `acceleration`, `xex2ool`, `xflash`, `fatxtool` and `shadowboot` from source on x86_64 and aarch64 Linux and on macOS arm64. The package of each tool has its name; `default` has all five.

Run one tool:

```text
nix run github:landaire/acceleration#xex2ool -- info game.xex
```

Start a shell with every tool, or with the tools named:

```text
nix shell github:landaire/acceleration
nix shell github:landaire/acceleration#xex2ool github:landaire/acceleration#xflash
```

Add the tools to the development shell of another flake:

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    acceleration.url = "github:landaire/acceleration";
  };

  outputs =
    { nixpkgs, acceleration, ... }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
    in
    {
      devShells.${system}.default = pkgs.mkShell {
        packages = [ acceleration.packages.${system}.default ];
      };
    };
}
```

## xex2ool

Basic usage:

```
xex2ool info game.xex                 # show module metadata
xex2ool basefile game.xex -o game.pe  # extract decrypted+decompressed PE
xex2ool basefile xam.xex --patch xam.xexp -o xam.pe  # PE of the module a delta patch produces
xex2ool patch game.xex --decompress --output game-uncompressed.xex
xex2ool patch game.xex --compress   --output game-compressed.xex
xex2ool patch game.xex --encrypt    --output game-encrypted.xex
xex2ool patch game.xex --devkit     --output game-devkit.xex
```

Per-field edits are exposed as flags; see `xex2ool patch --help` for the full list (region, media, bounding-path removal, date range, etc.).

## Game disc images

The `acceleration` tool reads game disc images the same way it reads packages. It finds the game partition in a whole-disc dump on its own.

```text
acceleration game.iso info
acceleration game.iso list --tree
acceleration game.iso extract default.xex out/
```

## System updates

Install a system update package over a directory of system flash files:

```text
acceleration su20076000_00000000 apply-update --base flash-1888 --output flash-6717
```

The package's full files replace or join the base files. Each delta patch is applied to its base module. The result is written as `<name>.headers` and `<name>.basefile`, because the console builds patched modules in memory and never writes them as XEX files.

## Flash and shadowboot tools

Inspect a read-only flash capture:

```text
xflash /path/to/nand.bin info
xflash /path/to/nand.bin list
```

List the files of the memory unit in a raw NAND image, deleted ones included, and copy one out:

```text
xflash /path/to/nand.bin fatx mu-data list --deleted
xflash /path/to/nand.bin fatx mu-data extract /DataRec360.xex /tmp/DataRec360.xex
```

`fatxtool` runs the same commands on a FATX image file, such as a partition or a flash `.fdf` file:

```text
fatxtool /path/to/xlaunch.fdf list
```

On a whole disk or memory unit image, it finds the partitions and opens a volume by name:

```text
fatxtool /path/to/hdd.bin partitions
fatxtool /path/to/hdd.bin --partition Partition1 list
```

It also changes volumes in image files, never in devices:

```text
fatxtool /tmp/xlaunch-copy.fdf put notes.txt /data/notes.txt
fatxtool /tmp/xlaunch-copy.fdf rm /data/notes.txt
```

Compile a shadowboot boot-region image from a flash capture and a boot layer:

```text
shadowboot \
  --base /path/to/nand.bin \
  --layer /path/to/layer \
  --output /path/to/shadowboot.bin
```

See [`crates/shadowboot/README.md`](crates/shadowboot/README.md) for the layer contract and [`doc/re-notes`](doc/re-notes/) for the verified deanxbox format record.

## Releases

A `vX.Y.Z` tag that names the workspace version publishes a GitHub release with the archives. The nightly pre-releases are described under [Executables](#executables). Their tag takes the place of the version in the file names.

## Building

[Buck2](https://buck2.build/) builds, tests and lints the workspace on Linux, macOS and Windows, each on x86_64 and arm64.

If you do not have a package manager that makes buck2 easily available, run `bin/buck2` (`bin\buck2.cmd` on Windows) wherever this file says `buck2`, or add `bin` to your `PATH`. The first run downloads [DotSlash](https://dotslash-cli.com) and the Buck2 release that `toolchains/buck2` pins into `.tools`. Buck2 then downloads the Rust release that `rust-toolchain.toml` names, a pinned nightly rustfmt, a Python interpreter, and every crate it needs.

You do need a few host tools:

- The C and C++ compiler drivers, which also link: `cc`, `c++` and `ar` on Linux, Xcode's `clang` and `clang++` on macOS, or Visual Studio Build Tools with the C++ workload on Windows.
- `curl`.
- Python 3.11 or later for the `build_defs` scripts.
- rustup, only to build with Cargo.
- [reindeer](https://github.com/facebookincubator/reindeer), only to regenerate the build files after you change a `Cargo.toml`.

`./bootstrap.sh` (`bootstrap.ps1` on Windows) does the first-run setup by hand and lists any host tools it can't find.

With [devenv](https://devenv.sh), `devenv shell` provides Buck2, reindeer, Python, and the same Rust release for Cargo and rust-analyzer; the C compiler stays the host's.

| Command | Purpose |
| --- | --- |
| `buck2 build //crates/...` | Build the workspace crates and the third-party crates they use on this host. |
| `buck2 test //crates/...` | Run the unit, integration and documentation tests. |
| `buck2 run //crates/xex2ool:xex2ool-bin -- ARGS` | Run a tool; each binary is `//crates/<crate>:<binary>-bin`. |
| `buck2 build -c rust.profile=release //crates/...` | Build with the optimizations of Cargo's release profile. |
| `build_defs/lint.py` | Check formatting and clippy diagnostics. |
| `build_defs/lint.py --format` | Format the workspace crates. |
| `build_defs/package_release.py --version V --target T` | Archive the release executables. |
| `build_defs/update_buck_files.py` | Regenerate the build files after a change to a `Cargo.toml` or `Cargo.lock`. |
| `toolchains/update_rust_release.py` | Regenerate `toolchains/rust_release.bzl` after a change to the channel in `rust-toolchain.toml` or to `RUSTFMT_NIGHTLY` in the script. |

Each workspace crate has a generated `crates/<name>/BUCK`, and the crates.io dependencies are in the generated `third-party/rust/BUCK`. `Cargo.toml` stays the description of every crate. A crate with optional features also has `-all-features` variants of its library and binaries, so builds and lints cover the optional code.

Buck2 builds no benchmarks; `cargo bench -p lzxc` runs them. The Python bindings build with Cargo; see [`bindings/python`](bindings/python/).

To move to another Buck2 release, replace `toolchains/buck2` with the `buck2` DotSlash file of that release, `https://github.com/facebook/buck2/releases/download/<tag>/buck2`. To move to another DotSlash release, change the version and SHA-256 values in both bootstrap scripts and run them again.

## License

Licensed under either of Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT license ([LICENSE-MIT](LICENSE-MIT)) at your option.
