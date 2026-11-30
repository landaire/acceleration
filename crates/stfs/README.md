# stfs

tl;dr

- Read the STFS file system inside Xbox 360 CON, LIVE and PIRS packages.
- Write files of any size, create directories, and move, rename and remove entries.
- Commit the changes in place, touching only the blocks, directory records and hash tables that change.
- Convert a volume between the read-only and read-write formats, or compact a read-only volume, in place.
- Browse and edit the volume through one [vfs](https://crates.io/crates/vfs) filesystem.
- Inspect a damaged volume. A scan reports every block whose hash doesn't match, and you can read each hash table and file table record as stored.

## Usage

The crate does no I/O of its own. Every read is a [`xenon_io::Machine`](../xenon_io) and a commit is a [`xenon_io::WriteMachine`](../xenon_io), each naming the byte ranges it needs. Methods such as `StfsFileSystem::open` run them against a `xenon_io::ReadAt` source, and `xenon_io::FileSource` drives both against a file. `StfsFileSystem::open_volume` opens a volume from its descriptor, for one that isn't in an XContent package.

```rust
use stfs::StfsFileSystem;
use xenon_io::FileSource;
use xenon_io::SharedBytes;

let file = std::fs::OpenOptions::new().read(true).write(true).open("savegame.bin")?;
let source = FileSource::new(file);

// Opens read-only; changes need the writable typestate.
let mut volume = StfsFileSystem::open(&source)?.into_writable();
volume.create_dir("backup")?;
volume.rename("savegame.dat", "backup/savegame.dat")?;
volume.write_file("savegame.dat", SharedBytes::from(std::fs::read("new.dat")?))?;

let committed = volume.commit(&source)?;
```

The commit returns the new volume descriptor, which belongs in the package header. Use the [xcontent](../xcontent) crate to write the header and sign the package in the same step.

`volume.relayout(&source, StfsFormat::ReadOnly)` rewrites the volume in the read-only format that LIVE and PIRS packages use, without its free blocks. Afterwards, `volume.descriptor()` holds the descriptor for the package header. A relayout moves most of the file, so run it on a copy if you need the original to survive a failure.

## Feature flags

- `vfs`: `stfs_vfs::StfsVfs`, a read/write `vfs::FileSystem`.
- `async-vfs`: the async form of `StfsVfs`.
- `base64-serde`: base64 encoding for byte array fields when serialized.

The on-disk format and how a commit lays out changes are described in [doc/STFS.md](../../doc/STFS.md).

## License

Licensed under either of Apache License, Version 2.0 or MIT License at your option; see [LICENSE](../LICENSE).
