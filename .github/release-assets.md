## Downloads

The desktop app, Acceleration:

| File | Contents |
|---|---|
| `Acceleration-<version>-macos-arm64.dmg` | Acceleration.app for macOS arm64 |
| `Acceleration-<version>-macos-x86_64.dmg` | Acceleration.app for macOS x86_64 |
| `Acceleration-<version>-x86_64.flatpak` | Flatpak bundle for Linux x86_64. Install it with `flatpak install --user Acceleration-<version>-x86_64.flatpak`. |
| `Acceleration-<version>-aarch64.flatpak` | Flatpak bundle for Linux arm64. Install it with `flatpak install --user Acceleration-<version>-aarch64.flatpak`. |
| `Acceleration-<version>-windows-x86_64-portable.zip` | Acceleration.exe for Windows x86_64. It runs from any folder. |
| `Acceleration-<version>-windows-arm64-portable.zip` | Acceleration.exe for Windows arm64. It runs from any folder. |

The command-line tools:

| File | Contents |
|---|---|
| `acceleration-<version>-x86_64-unknown-linux-gnu.tar.gz` | Executables for Linux x86_64 |
| `acceleration-<version>-aarch64-unknown-linux-gnu.tar.gz` | Executables for Linux arm64 |
| `acceleration-<version>-aarch64-apple-darwin.tar.gz` | Executables for macOS arm64 |
| `acceleration-<version>-x86_64-apple-darwin.tar.gz` | Executables for macOS x86_64 |
| `acceleration-<version>-x86_64-pc-windows-msvc.zip` | Executables for Windows x86_64 |
| `acceleration-<version>-aarch64-pc-windows-msvc.zip` | Executables for Windows arm64 |
| `acceleration`, `acceleration_ui`, `fatxtool`, `shadowboot`, `xex2ool`, `xexpansion`, `xflash` | [DotSlash](https://dotslash-cli.com/) files for every platform |

Each archive holds all seven tools in an `acceleration` directory.

The files without an extension are not executables. Each one is a small text file that names the archive for each platform with its size and hash. With DotSlash installed, a DotSlash file runs like the tool itself. DotSlash downloads the archive for your platform, checks it, and caches it.

```text
chmod +x xflash
./xflash /path/to/nand.bin info
```

On Windows, run `dotslash xflash /path/to/nand.bin info`.
