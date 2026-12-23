# xex2ool

Command-line tool for inspecting and modifying Xbox 360 XEX2 executables.
Built on top of the [`xex2`](../xex2) parser/rebuilder crate.

## Install

Each [GitHub release](https://github.com/landaire/acceleration/releases)
has executables for Linux, macOS and Windows. To build from crates.io
instead:

```
cargo install xex2ool
```

## Subcommands

| Command                     | What it does                                                                                          |
| --------------------------- | ----------------------------------------------------------------------------------------------------- |
| `info [-e] <file>`          | Header fields, execution info, resources, import libraries. `-e` adds optional headers and security info. |
| `basefile <file> [-o OUT]`  | Extract the decrypted, decompressed PE payload.                                                       |
| `resources <file> [-o DIR]` | Write every XEX resource to `DIR` (defaults to `.`).                                                  |
| `imports <file>`            | List import libraries with their versions and raw IAT / thunk address pairs.                          |
| `idc <file> [-o OUT]`       | Generate an IDA Pro IDC script to import symbols into a disassembly.                                  |
| `xml <file>`                | Dump XEX metadata as XML (matches the legacy `xextool` layout).                                       |
| `patch <file> [flags]`      | Modify the XEX: image patches, resources, compression, encryption, target machine and restrictions. See below. |
| `generate-patch <base> <patched> -o OUT` | Generate an XEXP or Suture JSON patch from two XEX files. |
| `flash <base> [-u UPDATE]... [--filter FIELD=VALUE]... [OPERATION]` | Inspect system flash modules after system updates, in memory, and run `info`, `imports`, `xml`, `idc`, `basefile`, `xex` or `resources` on the ones you select. See below. |

`info`, `imports` and `flash` accept `-f json` (global flag) to emit JSON
instead of formatted tables, for scripting, and `-f markdown` to emit
Markdown tables. So do the `info` and `imports` operations of `flash`.
The other subcommands and operations ignore `-f json` since their output
is already structured (files, XML, IDC), and reject `-f markdown`.

## Examples

```
# Inspect a game's metadata
xex2ool info game.xex

# Pull the PE out for disassembly
xex2ool basefile game.xex -o game.pe

# Decompress a compressed XEX (useful for diffing / patching)
xex2ool patch game.xex --decompress -o game-uncompressed.xex

# Re-compress with LZX
xex2ool patch game.xex --compress -o game-compressed.xex

# Flip between retail and devkit target
xex2ool patch game.xex --devkit -o game-devkit.xex
xex2ool patch game.xex --retail -o game-retail.xex

# Encrypt or decrypt in place (omit -o to overwrite the input)
xex2ool patch game.xex --encrypt
xex2ool patch game.xex --decrypt

# Apply verified image writes and describe bytes appended by the patch as a resource
xex2ool patch game.xex \
  --image-patch game.xepatch \
  --add-resource 'assets=0x92800000:0x20000' \
  --devkit --decrypt -o game-patched.xex

# Generate an Xbox title-update patch
xex2ool generate-patch game.xex game-patched.xex -o game.xexp

# Generate a source-verified Suture patch instead
xex2ool generate-patch game.xex game-patched.xex --patch-format suture -o game.suture.json

# Generate an IDA Pro script next to the file
xex2ool idc game.xex
```

Omitting `-o` replaces the input only after the rebuilt XEX is complete. Existing output permissions are retained.

## Restriction removal

`xex2ool patch` can strip the console-side execution restrictions baked
into a signed XEX. Each can be toggled individually; `--all` strips
everything at once.

| Flag                     | Removes                                |
| ------------------------ | -------------------------------------- |
| `-m`, `--media`          | Media type restriction (DVD, HDD, ...) |
| `-r`, `--region`         | Region restriction                     |
| `-b`, `--bounding-path`  | Bounding-path requirement              |
| `-d`, `--device-id`      | Device-ID restriction                  |
| `-i`, `--console-id`     | Console-ID restriction                 |
| `-y`, `--dates`          | Date-range restriction                 |
| `-v`, `--kv-privileges`  | Console feature requirement            |
| `-k`, `--signed-kv-only` | Title ownership requirement            |
| `-l`, `--lib-versions`   | Minimum library-version requirements   |
| `-z`, `--zero-media-id`  | Zero the media ID field                |
| `--revocation-check`     | Revocation check (`REVOCATION_SALT`)   |
| `-a`, `--all`            | All of the above                       |

`xex2` recomputes the affected hashes and re-signs the security info
with the devkit key. The output loads on devkits and on consoles that
accept devkit-signed XEXs; retail consoles reject the signature.

## Compression modes

`xex2ool patch` can switch a XEX between uncompressed and Normal (LZX)
compression. These flags are mutually exclusive:

| Flag               | Meaning                                                                   |
| ------------------ | ------------------------------------------------------------------------- |
| `--compress`       | Normal (LZX) compression, via the `lzxc` encoder.                         |
| `--decompress`     | No compression; emit the PE image verbatim.                                |
| `--basic-compress` | Basic compression (zero-padded raw blocks). Not implemented; fails.       |

## System flash modules

`xex2ool flash` applies system updates to a base set of flash files in memory. It then lists the resulting XEX modules, or runs a read-only command on the modules you select. Applying updates writes no intermediate files. Archives are not extracted, and delta patched (XEXP) modules are rebuilt and verified in memory.

A command names the source, then optional filters, then an optional operation:

```
xex2ool flash <base> [-u UPDATE]... [--filter FIELD=VALUE]... [OPERATION]
```

```
# The base flash files alone, as Markdown
xex2ool -f markdown flash fs_1888.zip

# After updates. -u repeats, and updates apply in the order given.
xex2ool -f markdown flash fs_1888.zip -u SystemUpdate_17559_CD.zip
xex2ool -f json flash fs_1888.zip -u su20076000_00000000 -u later_su20076000_00000000

# An extracted base and an extracted update directory
xex2ool flash fs_1888/ -u 2.0.6717.0/

# Only the modules whose signed ImageFlags contain IMAGE_SLOT_8
xex2ool flash fs_1888.zip -u update.zip --filter image-flags=IMAGE_SLOT_8

# Extended info for those modules
xex2ool flash fs_1888.zip -u update.zip --filter image-flags=IMAGE_SLOT_8 info --extended

# Imports of every retail-signed virtual XEXP result, as JSON
xex2ool -f json flash fs_1888.zip -u update.zip --filter kind=virtual_xexp --filter signed-by=retail imports

# The patched dashboard image and its rebuilt headers
xex2ool flash fs_1888.zip -u update.zip --filter name=dash.xex basefile -o dash.pe --headers-output dash.headers
```

- The base is a ZIP archive or a directory of flash files.
- An update is a system update package, a ZIP archive, or an extracted update directory. A directory is searched recursively in path order, and symbolic links in it are not followed. Archive members and directory files are recognized by their magic, not their names, and are read one at a time. System update packages are applied, and other XContent packages are listed as skipped. XEX files stored directly in an archive or directory are inspected as input files and labeled with their paths. XEX files a package does not install on flash, such as `$install_extender.xex`, are inspected too.
- Without an operation, each row names the module, its source, its version, whether it is a full XEX or a virtual XEXP result, the key that signed it (retail or devkit), ModuleFlags, ImageFlags, AllowedMediaTypes and GameRegions (raw and named), the bounding path, the device ID, and how it passed the filters.

### Filters

Each `--filter FIELD=VALUE` keeps the modules that meet it. Repeat it to add conditions. A module must meet all of them.

| Field | Value |
| ----- | ----- |
| `name` | The module name. ASCII case is ignored. |
| `kind` | `base_xex`, `update_xex`, `virtual_xexp`, `unapplied_xexp`, `package_xex` or `input_xex`, as JSON output names them. |
| `signed-by` | `retail` or `devkit`. |
| `module-flags`, `image-flags`, `allowed-media`, `game-regions` | Flag names as xex2ool prints them, or numeric masks such as `0x10000`, separated by commas. Every listed flag must be set. |
| `bounding-path` | `none`, `present`, or a path. `present` also matches a malformed header, which no path matches. ASCII case is ignored. |
| `device-id` | `absent`, `present`, or the 40 hex digits xex2ool prints. |

- Flag names ignore case. A module that allows every region prints `ALL`, and it matches `game-regions=ALL` and each named region.
- An ImageFlags name that covers several bits, such as `PAGE_TYPE_MASK`, is printed when any of its bits is set, and matches the same way.
- Some modules cannot be judged by their signed fields. A delta patch whose base module is absent carries the patch file's fields, not the fields of the module it would produce. A module whose headers fail to verify has no trusted fields. When a filter reads a field such a module lacks, the module is kept and reported as unknown rather than dropped. `name` and `kind` are always known.

### Operations

| Operation | Output |
| --------- | ------ |
| none | The module list. |
| `info [-e]` | `info` output for each selected module. |
| `imports` | `imports` output for each selected module. |
| `xml` | `xml` output of the selected module. |
| `idc [-o OUT]` | An IDC script, written to `<module>.idc` by default. |
| `basefile [-o OUT] [--headers-output PATH]` | The PE image, written to `<module>.pe` by default. `--headers-output` also writes the rebuilt headers of a virtual XEXP result. |
| `xex [-o OUT]` | The module's XEX file as its input stores it (a full XEX of the base files or an update), verified, written to `<module>` by default. A virtual XEXP result has no XEX file and fails. |
| `resources [-o DIR]` | Every resource, written to `DIR` (the current directory by default). |

- Operations produce the output of the top-level command of the same name. Their options match too.
- In JSON, `info` and `imports` give `{"modules": [...], "unknown": [...], "failures": [...]}`. Each module entry names the module and holds the command's output under `info` or `imports`. Text and Markdown start with a table of the selected modules and title each section with a module name.
- An operation runs on the modules that match every filter. Modules kept as unknown and modules that fail to verify are listed after its output.
- `xml`, `idc`, `basefile`, `xex` and `resources` each produce one artifact, so they need exactly one module. They fail when the filters select none or several, or keep unknown or unverified modules that could also match. Add `--filter name=...` to select one.
- `info`, `imports`, `xml` and `idc` read only headers, so only the headers of selected modules are kept. `basefile` and `resources` need the image of the one selected module. A virtual XEXP result is rebuilt from its base file and its patch, which is read again from the update that installed it. A XEX file from an update archive, directory or package is read again from that input.
- Only `idc`, `basefile`, `xex` and `resources` write files. Each writes only its own output, at the path you give or the default in the table above. The listing, `info`, `imports` and `xml` write nothing.

## Image patches and resources

`--image-patch <file>` applies an `XEX2PAT` version 1 patch to the extracted image before the XEX is rebuilt. The big-endian format contains:

- `XEX2PAT\0`
- version 1, source image base and source image size as 32-bit words
- the source image SHA-1
- a 32-bit record count
- records containing a 32-bit virtual address, 32-bit byte count and replacement bytes

The source base, size and SHA-1 must match. Records must not overlap. A record beyond the source image appends zero-filled bytes up to its address. The final image size must remain aligned to the source XEX page size. Every record must remain in the source image's 256 MiB virtual-address region.

`--add-resource NAME=ADDRESS:SIZE` adds XEX resource metadata. Repeat the flag to add several resources. It does not supply the resource bytes: `ADDRESS..ADDRESS+SIZE` must already be part of the loaded image, commonly because an image-patch record added them. Names must fit the eight-byte XEX resource name field.

## Generated patches

`generate-patch` verifies both XEX files before comparing them. Its default XEXP output is a development-signed delta patch. The patch copies the common base image and carries LZX records for changed regions. Applying it reconstructs the patched XEX headers and loaded image. `generate-patch` applies the patch once to check it before it writes the file.

The patch works on the kind of console that the patched XEX is encrypted for. Use `--retail` or `--devkit` to choose one yourself. The patch always has a development signature, so a retail console needs signature checks turned off.

The two files can be encrypted, compressed and signed differently. To get a complete title update package instead of a lone XEXP, use the Title update tool in [the app](https://landaire.net/acceleration/).

`--patch-format suture` writes the Suture patch data model as JSON. It records the base length and CRC-32, then stores the changed middle range as one splice.

## Output formats

- Default: human-readable tables (`tabled`) for `info`, `imports`.
- `--format json` (or `-f json`): structured JSON, suitable for piping
  into `jq` or other tools. `imports` emits the `serde` form of
  `xex2::imports::ImportTable`. `info` emits an object of selected fields
  whose nested values (execution info, TLS, resources, security info) use
  the `serde` form of the `xex2` types.
- `xml`: emits the legacy `xextool` XML layout, for drop-in compatibility
  with existing RE workflows.

## License

Licensed under either of Apache License, Version 2.0 or MIT license at
your option.
