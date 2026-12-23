# xcontent

tl;dr

- Read Xbox 360 XContent packages (CON, LIVE, PIRS): the header, the metadata, and the STFS or SVOD file system.
- Edit an existing package in place. Every field and file you do not change is kept.
- Create new STFS packages from a few required fields.
- Rehash and sign on commit, as a CON package with a console's key vault, or as a LIVE or PIRS package with the devkit key, the retail key, or your own key.

## Usage

```rust
use xcontent::Package;
use xcontent::PackageSigner;
use xcontent::xecrypt::ConsoleKind;
use xcontent::xecrypt::StrongSigningKey;
use xenon_io::FileSource;
use xenon_io::SharedBytes;

let file = std::fs::OpenOptions::new().read(true).write(true).open("content.live")?;
let source = FileSource::new(file);

let mut package = Package::open_stfs(&source)?.into_writable();
package.header_mut().set_title_name("Patched")?;
package.filesystem_mut().write_file("default.xex", SharedBytes::from(std::fs::read("new.xex")?))?;

let signer = PackageSigner::Pirs(StrongSigningKey::builtin(ConsoleKind::Devkit));
let committed = package.commit(&source, &signer)?;
```

A commit writes in place and only writes what changed. To keep the original, copy the file first and commit to the copy. `Package::vfs` gives a `vfs::FileSystem` over the same staged state, so files written through the VFS are committed the same way.

A new package starts from the fields every package needs:

```rust
use xcontent::ContentType;
use xcontent::RequiredMetadata;
use xenon_types::TitleId;

let required = RequiredMetadata {
    content_type: ContentType::SavedGame,
    title_id: TitleId(0x4D5307E6),
    display_name: "My save".to_owned(),
};
let mut package = Package::new(&required)?;
```

The volume format follows the signer. A CON package gets a read-write volume that the console can change. LIVE and PIRS packages get a read-only volume, which takes fewer blocks. `Package::set_format` picks a format yourself. Committing an existing package with a signer of the other kind lays its volume out again in the new format, which rewrites the whole file. `Package::set_compact` drops the free blocks a read-only package collects as files are removed or shrunk.

`Package::new_title_update` starts a title update package, which has installer metadata in its header. The [`title_update`](../title_update/) crate makes complete ones.

For SVOD packages, `Package::open_svod` takes the header file and the data file, and the commit writes both.

The command line tool does the same:

```sh
acceleration content.live edit --put default.xex=new.xex --sign pirs --output patched.pirs
acceleration patched.pirs edit --remove media/old.bin --compact --sign pirs
acceleration save.con create --title-id 4D5307E6 --content-type 1 --name "My save" --put save.dat=save.dat --sign con --keyvault kv.bin
```

`edit` checks the STFS volume against its hash tree before it signs, so a package a console would reject is never signed.

## License

Licensed under either of Apache License, Version 2.0 or MIT License at your option; see [LICENSE](../LICENSE).
