# STFS Hash Table Structure

STFS (Secure Transacted File System) is the filesystem used by Xbox 360 content packages (CON, LIVE, PIRS). Every data block is covered by a SHA-1 hash stored in a hash table. Hash tables are organized in a tree with up to three levels.

## Constants

- Block size: 0x1000 (4096 bytes)
- Hashes per hash table: 0xAA (170)
- Hash entry size: 0x18 (24 bytes) = 0x14 SHA-1 hash + 1 status byte + 3-byte next block pointer

## Hash Table Levels

The hash tree has up to three levels, determined by the total number of allocated blocks:

| Level | Name in code | Covers | Condition |
|-------|-------------|--------|-----------|
| 0 | `HashTableLevel::First` | Up to 0xAA (170) data blocks | `allocated <= 0xAA` |
| 1 | `HashTableLevel::Second` | Up to 0xAA^2 (28,900) data blocks | `allocated <= 0x70E4` |
| 2 | `HashTableLevel::Third` | Up to 0xAA^3 (4,913,000) data blocks | `allocated <= 0x4AF768` |

Each level-0 hash table contains 0xAA entries, one per data block it covers. Each level-1 table contains entries covering level-0 tables (each entry's hash is the SHA-1 of a level-0 hash table block). Level-2 covers level-1 tables the same way.

For a small package (<=170 blocks), there is a single level-0 hash table. For a medium package (<=28,900 blocks), there is one level-1 table pointing to multiple level-0 tables. The top-level table is always the one whose hash is stored in the volume descriptor's `top_hash_table_hash` field.

## Block Layout and the Volume Format

Bit 0 of the volume descriptor's `block_separation` byte selects the volume format (`stfs::StfsFormat`). The kernel calls it `ReadOnlyFormat`:

```
read-only:  block_separation & 1 == 1
read-write: block_separation & 1 == 0
```

The format determines how hash table blocks are interleaved with data blocks. A read-only volume allocates 1 block per hash table. A read-write volume allocates 2 blocks per hash table, and the console alternates between them as it writes.

| Format | Block step [0] | Block step [1] | Usage |
|-----|---------------|---------------|-------|
| Read-only | 0xAB | 0x718F | LIVE and PIRS packages. Hash tables occupy 1 block each. |
| Read-write | 0xAC | 0x723A | CON packages (save games). Hash tables occupy 2 blocks each (active + backup). |

The block step values encode the spacing between hash tables at each level. Step [0] is the distance between consecutive level-0 hash tables. Step [1] is the distance between level-1 hash tables.

In a read-only volume, level-0 tables appear every 0xAB blocks (0xAA data + 1 hash). In a read-write volume, they appear every 0xAC blocks (0xAA data + 2 hash).

The format is a convention that follows the signature. The console only changes CON packages, since it can only sign with its own key. XAM refuses to write the header of any other package. So LIVE and PIRS packages are never written, and the read-only format stores them in fewer blocks: one table copy per 0xAA data blocks instead of two, and no free blocks kept for later allocation.

## Active Index

Read-write volumes have two copies of each hash table block. The "active index" selects which copy is current. This enables atomic updates: write new hashes to the inactive copy, then flip the active index.

The active index is stored in different places depending on the level:

- **Top-level table**: `(volume_descriptor.block_separation & 2) >> 1` (bit 1 of block_separation)
- **Tables below the top**: Bit 6 (0x40) of the parent hash entry's status byte, shifted right by 6. The stfs crate reads the parent bit only one level below the top table; deeper tables use index 0.

The active index shifts the hash table's address by `active_index << 12` (one block width) from its base position.

For read-only volumes, the active index is always effectively 0 since there's only one copy.

## Computing a Hash Table Block Address

To find the hash entry for data block N:

1. Compute the backing hash block number for level-0:
   - For `N < 0xAA`: block 0
   - For `N >= 0xAA`: `(N / 0xAA) * block_step[0] + (((N / 0xAA^2) + 1) << sex)`, plus an additional `1 << sex` if `N >= 0xAA^2`

2. Convert to a file address:
   ```
   base = hash_block_number * BLOCK_SIZE + first_table_address
   ```

3. Add the active index offset (from the parent level's status byte or from the volume descriptor for the top table):
   ```
   address = base + (active_index << 12)
   ```

4. Index into the hash table to find the specific entry:
   ```
   entry_address = address + (N % 0xAA) * 0x18
   ```

## Data Block Address Computation

Logical data block numbers don't map 1:1 to file offsets because hash tables are interleaved. `compute_data_block_num` converts a logical block number to a "true" block number that counts the hash table blocks before it, each `1 << sex` blocks long:

```
level0 = ((N + 0xAA) / 0xAA) << sex
level1 = ((N + 0x70E4) / 0x70E4) << sex

N < 0xAA:    true_block = N + level0
N < 0x70E4:  true_block = N + level0 + level1
otherwise:   true_block = N + level0 + level1 + (1 << sex)   (the level-2 table)
```

The first level-1 table follows the first 0xAA data blocks; each later level-1 table precedes the level-0 table of its first data block, and the level-2 table precedes the second level-1 table. The file offset is then:

```
offset = true_block * BLOCK_SIZE + first_table_address
```

Where `first_table_address = (header_size + 0xFFF) & 0xFFFFF000` (the first 4K-aligned offset after the XContent header).

## Hash Entry Format

Each 0x18-byte hash entry:

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 0x14 | SHA-1 hash of the block this entry covers |
| 0x14 | 0x01 | Status byte (bit 6 = active index for child table) |
| 0x15 | 0x03 | Next block number (24-bit big-endian, used for block chain traversal in file tables) |

## Reading

`stfs::StfsFileSystem` reads through sans-io `xenon_io::Machine`s in `stfs::read`. Opening a volume follows the file table's chain from the top table down and reads its records. Reading a file follows its chain and reads each run of physically consecutive blocks at once. Both check every table they read against the hash above it and stop at the first mismatch.

`ScanVolume` checks the whole volume without stopping: each level-0 table after the tables above it, then its data blocks in one read. Each mismatch is returned as a warning. A mismatched table is still used, through its stored entries, as the console would read it. `StfsFileSystem::verify` is a scan that fails on the first mismatch. `ReadTable` and `ReadRecords` read a hash table copy and the file table records as stored, unchecked.

## Writing

`stfs::StfsFileSystem` opens a volume read-only. With `ReadWrite` access it stages changes in memory: files of any length are written, created, moved, renamed and removed, and directories created and removed. A commit is a sans-io `xenon_io::WriteMachine` that writes them in place and returns the new volume descriptor, which the caller stores in the package header.

- A move or rename rewrites the entry's 0x40-byte directory record only. Entries keep their index, so the parent indexes of their children stay valid.
- A replaced file keeps the blocks of its chain that its new contents fill. A file that shrinks frees the rest of its chain. A file that grows, and a new file, takes blocks in this order: blocks freed by the same commit, free and free-pending blocks of the volume (found by scanning level-0 tables only while the descriptor counts free blocks), then blocks appended to the volume. The file table grows the same way. A new block number never moves an existing block or table, so a volume grows by appending.
- Data blocks are written whole; the bytes after the end of a file in its last block are zero. Physically consecutive blocks are written in one write.
- Level-0 entries of allocated blocks get state ALLOCATED (0x80 in the status byte) and the next block of the chain or 0xFFFFFF; freed blocks get state FREE and keep their hash. Entries above level 0 record the free and free-pending counts below them (bits 0..15 and 15..30 of the information word) and the active copy (bit 30); tables above level 0 record at 0xFF0 how many data blocks below them are in use. The descriptor's free count includes free-pending blocks, as `StfsBuildVolumeDescriptor` writes it.
- Changed tables are rewritten in their active copy, from level 0 up to the top. A table whose bytes come out unchanged is not written. A new table goes in its first copy; in a read-write volume its second copy is written as zeros, so that the file covers it.
- Every table the commit reads is checked against the hash above it before it is used, and every file table block it patches against its level-0 entry. `StfsFileSystem::verify` checks the whole committed volume.

In a read-write volume, the active copy of a level-0 table is chosen by bit 6 of the status of its entry in the level-1 table, entry `(N / 0xAA) % 0xAA` for data block N; that of a level-1 table by its entry in the level-2 table; and that of the top table by bit 1 of the volume descriptor's block separation. Read-only volumes store one copy of each table.

### Relayout

Every block position depends on the format, so changing the format moves every block. `StfsFileSystem::relayouter` is a write machine that lays the committed volume out again in place, and keeps staged changes for the commit that follows:

- Before its first write, it reads and checks every hash table and every file table block, and keeps them in memory. Data blocks keep their contents and their hashes.
- A volume laid out read-only is compacted. Allocated blocks are renumbered in their existing order and free blocks are dropped. A volume laid out read-write keeps its block numbers and its free blocks.
- Blocks move toward the start of the volume when it becomes read-only or is compacted, so they are moved in ascending order. Blocks move toward the end when the volume becomes read-write, so they are moved in descending order. Either way, no block is overwritten before it has moved.
- The file table blocks get the new first block of each renumbered file. Chains get the new block numbers. New tables are written after the blocks, with their first copy active. Then the file is truncated or extended to the new end of the volume.

A relayout cannot be undone part way, so relay out a copy when the original must survive a failure.

`xcontent::Package` chooses the format at commit: read-write for a CON signer, read-only for LIVE and PIRS, unless `Package::set_format` sets one. A change of format runs a relayout after the staged changes are committed, and before the header is written. Before the commit writes anything, `StfsFileSystem::relayout_checker` does the relayout's reads and checks, so the relayout cannot fail a check after the commit has written. `Package::set_compact` compacts a read-only volume that has free blocks after the commit.

`xcontent::Package` commits the volume first, then the header: it stores the descriptor at 0x379 and the volume length as the content size at 0x34C, writes the content ID (the SHA-1 of the header from 0x344 to the first hash table) and signs 0x22C..0x344, then writes only the header bytes that changed. A LIVE or PIRS signature is followed by zeroed reserved bytes up to 0x22C; a CON signature is the console certificate and its 0x80-byte signature.

## Hash Verification

To verify a data block's integrity, check two things:

1. **Data block hash**: SHA-1 the data block contents and compare against the block_hash in the level-0 hash entry.

2. **Hash chain**: Walk from the top table down. At each level, SHA-1 the entire hash table block and compare against the expected hash from the parent level (or the `top_hash_table_hash` from the volume descriptor for the top level).

Both checks must pass for the block to be considered valid.
