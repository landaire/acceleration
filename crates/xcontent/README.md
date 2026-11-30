# xcontent

Parser for Xbox 360 XContent packages. Handles the outer container format and the STFS filesystem inside it. An SVOD package's filesystem lives in its separate data files, so `XContentPackage::parse` returns its volume description and the [svod](../svod) crate reads the files.

## Features

- Parse XContent headers (CON, LIVE, PIRS signature types)
- RSA signature verification of LIVE and PIRS packages via [xecrypt](https://crates.io/crates/xecrypt) (CON verification is not implemented)
- STFS filesystem access via [stfs](https://crates.io/crates/stfs)
- SVOD filesystem access via [svod](../svod)
- Content metadata: title ID, media ID, content type, version, display names, publisher/title names, thumbnails
- Rebuild a CON, LIVE or PIRS package, optionally with files replaced by contents of the same size, as a PIRS package signed with the devkit key (`DevkitPirsRebuild`, or `acceleration <package> rebuild-devkit-pirs [--replace default.xex=new.xex] --output out.pirs`). The source package's hash tree and allocated data must verify, and replacement contents are streamed. The output must be a new file.

## Usage

```rust
use xcontent::XContentPackage;

let data = std::fs::read("package.stfs")?;
let package = XContentPackage::parse(&data)?;

println!("Title ID: {:08X}", package.header.metadata.title_id);
println!("Signature: {}", package.header.signature_type);
```

## License

Licensed under either of Apache License, Version 2.0 or MIT License at your option; see [LICENSE](../LICENSE).
