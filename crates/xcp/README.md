# xcp

Reader for XCP files, the Xbox Live Marketplace download format of Xbox 360 content.

- Tells the two kinds of XCP apart: a Microsoft cabinet, RC4 encrypted or plain, and an SVOD package compressed as a run of zlib streams (Games on Demand titles, trials and apps).
- Decrypts an encrypted cabinet with its package key. The key comes with the content's license, not with the download; a missing or wrong key is a typed error.
- Decodes stored, MSZIP and LZX folders, and checks each data block's checksum. Other compression types are listed but refused on extraction.
- Lists a compressed package as the files a console keeps: `TITLEID/CONTENTTYPE/CONTENTID` and its `CONTENTID.data/DataNNNN` data files.
- Extracts by streaming. It holds one read and one decoded block at a time, so a multi-gigabyte download never sits in memory.
- Works with any data source through sans-io machines, with synchronous and asynchronous APIs.

## Usage

```rust
use xcp::EntryIndex;
use xcp::PackageKey;
use xcp::Xcp;
use xenon_io::FileSource;

let file = std::fs::File::open("00009f3fc80df9b31db10be8bd153f60004e86ed.xcp")?;
let len = file.metadata()?.len();
let source = FileSource::new(file);

let key = PackageKey::from_hex("00112233445566778899aabbccddeeff")?;
let xcp = Xcp::open(&source, len, Some(&key))?;
for entry in xcp.entries() {
    println!("{} {}", entry.path(), entry.len());
}

xcp.read_entries(&source, [EntryIndex(0)], |chunk| {
    // `chunk.data` is the next run of bytes of `chunk.entry`, at `chunk.offset`.
})?;
```

`Xcp::layout` says how the files form the package: a cabinet's files, concatenated, are one STFS package (`xcp::restore_magic` gives it the `LIVE` magic the reference unpacker writes), and a compressed package's files are its header file and data files. Open the result with the [xcontent](../xcontent) crate.

To drive the reads yourself, step an `OpenXcp` machine, or the `Extraction` from `Xcp::extract`, and feed each the bytes it asks for. Each `ExtractStep::Data` borrows the extraction's buffer until the next step.

## License

Licensed under either of Apache License, Version 2.0 or MIT License at your option; see [LICENSE](../LICENSE).
