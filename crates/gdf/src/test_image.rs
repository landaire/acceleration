use crate::directory::compare_names;
use crate::volume::Extent;
use crate::volume::SECTOR_SIZE;
use crate::volume::Sector;

const SECTOR: usize = SECTOR_SIZE as usize;

/// What a test entry names.
#[derive(Clone, Copy)]
pub enum Item {
	/// A file of this many bytes, each byte the low byte of its sector number.
	File(u32),
	Directory(Extent),
}

/// Builds GDF images: sectors 0 to 32 are reserved for the volume descriptor, and each table
/// and file is appended after them.
pub struct TestImage {
	bytes: Vec<u8>,
}

impl Default for TestImage {
	fn default() -> Self {
		Self::new()
	}
}

impl TestImage {
	pub fn new() -> Self {
		Self { bytes: vec![0; 33 * SECTOR] }
	}

	/// Appends a directory table holding `entries`, a balanced search tree written in preorder.
	pub fn directory<N>(&mut self, entries: &[(N, Item)]) -> Extent
	where
		N: AsRef<[u8]>,
	{
		let mut entries: Vec<(Vec<u8>, Item)> =
			entries.iter().map(|(name, item)| (name.as_ref().to_vec(), *item)).collect();
		entries.sort_by(|a, b| compare_names(&a.0, &b.0));
		let extents: Vec<(u8, Extent)> = entries
			.iter()
			.map(|(_, item)| match *item {
				Item::File(size) => (0, self.file(size)),
				Item::Directory(extent) => (0x10, extent),
			})
			.collect();

		let order = preorder(entries.len());
		let mut positions = vec![0usize; entries.len()];
		let mut offset = 0;
		for &(index, _, _) in &order {
			let len = (0xE + entries[index].0.len()).next_multiple_of(4);
			if offset % SECTOR + len > SECTOR {
				offset = offset.next_multiple_of(SECTOR);
			}

			positions[index] = offset;
			offset += len;
		}

		let size = offset.next_multiple_of(SECTOR).max(SECTOR);
		let mut table = vec![0xFF; size];
		let link = |child: Option<usize>| child.map_or(0, |child| (positions[child] / 4) as u16);
		for &(index, left, right) in &order {
			let at = positions[index];
			let (name, _) = &entries[index];
			let (attributes, extent) = extents[index];
			table[at..at + 2].copy_from_slice(&link(left).to_le_bytes());
			table[at + 2..at + 4].copy_from_slice(&link(right).to_le_bytes());
			table[at + 4..at + 8].copy_from_slice(&extent.sector.0.to_le_bytes());
			table[at + 8..at + 12].copy_from_slice(&extent.size.to_le_bytes());
			table[at + 12] = attributes;
			table[at + 13] = name.len() as u8;
			table[at + 14..at + 14 + name.len()].copy_from_slice(name);
		}

		self.append(&table, size as u32)
	}

	/// Appends the root directory and writes the volume descriptor naming it.
	pub fn root<N>(&mut self, entries: &[(N, Item)]) -> Extent
	where
		N: AsRef<[u8]>,
	{
		let root = self.directory(entries);

		self.descriptor(root)
	}

	/// Appends `table` as the root directory, its size the table length, and writes the volume
	/// descriptor naming it.
	pub fn raw_root(&mut self, table: &[u8]) -> Extent {
		let root = self.append(table, table.len() as u32);

		self.descriptor(root)
	}

	fn descriptor(&mut self, root: Extent) -> Extent {
		let descriptor = &mut self.bytes[32 * SECTOR..33 * SECTOR];
		descriptor[..0x14].copy_from_slice(b"MICROSOFT*XBOX*MEDIA");
		descriptor[0x14..0x18].copy_from_slice(&root.sector.0.to_le_bytes());
		descriptor[0x18..0x1C].copy_from_slice(&root.size.to_le_bytes());
		descriptor[0x1C..0x24].copy_from_slice(&0x01C8_0000_0000_0000u64.to_le_bytes());
		descriptor[0x7EC..].copy_from_slice(b"MICROSOFT*XBOX*MEDIA");

		root
	}

	pub fn finish(self) -> Vec<u8> {
		self.bytes
	}

	fn file(&mut self, size: u32) -> Extent {
		let sector = self.bytes.len() / SECTOR;

		self.append(&vec![sector as u8; size as usize], size)
	}

	fn append(&mut self, data: &[u8], size: u32) -> Extent {
		let sector = Sector((self.bytes.len() / SECTOR) as u32);
		self.bytes.extend_from_slice(data);
		self.bytes.resize(self.bytes.len().next_multiple_of(SECTOR), 0);

		Extent { sector, size }
	}
}

/// The entries of a balanced tree over `count` sorted entries in preorder, each with the roots
/// of its left and right subtrees.
fn preorder(count: usize) -> Vec<(usize, Option<usize>, Option<usize>)> {
	let root_of = |low: usize, high: usize| (low < high).then_some((low + high) / 2);
	let mut order = Vec::new();
	let mut pending = vec![(0, count)];
	while let Some((low, high)) = pending.pop() {
		let Some(middle) = root_of(low, high) else {
			continue;
		};

		order.push((middle, root_of(low, middle), root_of(middle + 1, high)));
		pending.push((middle + 1, high));
		pending.push((low, middle));
	}

	order
}
