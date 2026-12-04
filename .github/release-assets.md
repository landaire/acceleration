## Downloads

The desktop app, Acceleration:

| File | Contents |
|---|---|
| `Acceleration-<tag>-macos-arm64.dmg` | Acceleration.app for macOS arm64 |
| `Acceleration-<tag>-x86_64.flatpak` | Flatpak bundle for Linux x86_64. Install it with `flatpak install --user Acceleration-<tag>-x86_64.flatpak`. |
| `Acceleration-<tag>-windows-x86_64-portable.zip` | Acceleration.exe for Windows x86_64. It runs from any folder. |

The command-line tools:

| File | Contents |
|---|---|
| `acceleration-<tag>-x86_64-unknown-linux-gnu.tar.gz` | Executables for Linux x86_64 |
| `acceleration-<tag>-aarch64-apple-darwin.tar.gz` | Executables for macOS arm64 |
| `acceleration-<tag>-x86_64-pc-windows-msvc.zip` | Executables for Windows x86_64 |
| `acceleration`, `acceleration_ui`, `fatxtool`, `shadowboot`, `xex2ool`, `xflash` | [DotSlash](https://dotslash-cli.com/) files for every platform |

Each archive holds all six tools in an `acceleration` directory.

The files without an extension are not executables. Each one is a small text file that names the archive for each platform with its size and hash. With DotSlash installed, a DotSlash file runs like the tool itself. DotSlash downloads the archive for your platform, checks it, and caches it.

```text
chmod +x xflash
./xflash /path/to/nand.bin info
```

On Windows, run `dotslash xflash /path/to/nand.bin info`.
