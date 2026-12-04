use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashSet;
use std::collections::VecDeque;
use std::ops::Range;

use xenon_io::Effect;
use xenon_io::SharedBytes;
use xenon_io::WriteMachine;
use xenon_io::expect_len;

use crate::error::SvodError;
use crate::gdf::DirectoryEntry;
use crate::gdf::Extent;
use crate::gdf::GdfVolumeDescriptor;
use crate::gdf::ROOT_DIRECTORY_OFFSET;
use crate::gdf::SECTOR_SIZE;
use crate::gdf::Sector;
use crate::gdf::serialize_directory;
use crate::hash::HashedBlock;
use crate::hash::Sha1Digest;
use crate::layout::BLOCK_SIZE;
use crate::layout::DATA_BLOCK_CAPACITY;
use crate::layout::DataFileIndex;
use crate::layout::HASHES_PER_BLOCK;
use crate::layout::SvodFlags;
use crate::layout::SvodLayout;
use crate::layout::SvodVolume;
use crate::layout::data_block_position;
use crate::layout::data_file_len;
use crate::layout::group_hash_block_position;
use crate::read::verify;
use crate::tree::FileNode;
use crate::tree::NodeId;
use crate::tree::NodeKind;
use crate::tree::StoredTable;
use crate::tree::Tree;

const BLOCK: usize = BLOCK_SIZE as usize;
const DIGEST_SIZE: usize = 20;

/// Writes the staged changes of an [`crate::SvodFileSystem`] to its data file, in place, as a
/// [`WriteMachine`] over the data file.
///
/// The data blocks come first: file contents and directory tables, then the volume descriptor
/// when the root directory table moves. In a block that holds stored data, only the span from
/// the first to the last changed byte is written; a block that is only partly rewritten is
/// read, checked against its hash, and hashed whole. New blocks are appended after the last
/// data block, growing the data file. The hash blocks follow: each changed group hash block,
/// then the top hash block. A flush ends the commit, which returns an [`SvodCommitted`] with
/// the volume fields the XContent header must store. A commit with nothing to change reads and
/// writes nothing.
///
/// Every read comes before the first write: the top hash block, checked against the root hash
/// of the layout; the changed groups' hash blocks, checked against the top hash block; and the
/// partly rewritten data blocks, checked against their group hash blocks, whatever the layout's
/// [`crate::Verification`]. A failed check so leaves the data file untouched.
#[derive(Debug)]
pub struct SvodCommit {
	state: CommitState,
}

impl SvodCommit {
	fn new(layout: SvodLayout, data_block_total: u64, blocks: BTreeMap<u64, Vec<Piece>>, outcome: Outcome) -> Self {
		let stored_groups = layout.group_count();
		let touched: BTreeSet<u64> = blocks.keys().map(|block| block / HASHES_PER_BLOCK).collect();
		let groups_to_read = touched.iter().copied().filter(|group| *group < stored_groups).collect();
		let groups = touched
			.iter()
			.copied()
			.filter(|group| *group >= stored_groups)
			.map(|group| (group, HashBlock::new()))
			.collect();
		let blocks_to_read = blocks
			.iter()
			.filter(|(block, pieces)| **block < layout.data_block_total() && !covers_block(pieces))
			.map(|(block, _)| *block)
			.collect();
		let phase = if blocks.is_empty() { Phase::Done } else { Phase::ReadTop };

		let running = Running {
			phase,
			requested: None,
			layout,
			data_block_total,
			root_hash: layout.root_hash(),
			blocks: blocks.into_iter().collect(),
			groups_to_read,
			blocks_to_read,
			top: None,
			groups,
			stored_blocks: BTreeMap::new(),
			run: Vec::new(),
			run_offset: 0,
			outgoing: Vec::new(),
			wrote: false,
			outcome: Some(outcome),
		};

		Self { state: CommitState::Running(Box::new(running)) }
	}

	/// A commit that fails its first step with `error`.
	pub(crate) fn failed(error: SvodError) -> Self {
		Self { state: CommitState::Rejected(error) }
	}
}

impl WriteMachine for SvodCommit {
	type Output = SvodCommitted;
	type Error = SvodError;

	fn step(&mut self) -> Result<Effect<'_, SvodCommitted>, SvodError> {
		if matches!(self.state, CommitState::Rejected(_)) {
			let CommitState::Rejected(error) = std::mem::replace(&mut self.state, CommitState::Finished) else {
				unreachable!("matched Rejected");
			};
			return Err(error);
		}

		let CommitState::Running(running) = &mut self.state else {
			panic!("SvodCommit stepped after completion");
		};

		running.step()
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), SvodError> {
		let CommitState::Running(running) = &mut self.state else {
			panic!("SvodCommit fed without a requested read");
		};

		running.feed(bytes)
	}
}

/// The result of a finished [`SvodCommit`]: the volume fields the XContent header must store,
/// and the state [`crate::SvodFileSystem::apply_commit`] makes current.
#[derive(Debug, Clone)]
pub struct SvodCommitted {
	pub volume: SvodVolume,
	pub(crate) planned_from: PlannedFrom,
	pub(crate) tree: Tree,
	pub(crate) volume_descriptor: GdfVolumeDescriptor,
}

/// The file system state a commit was planned from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlannedFrom {
	pub(crate) root_hash: Sha1Digest,
	/// Changes the file system had staged or committed when the commit was planned.
	pub(crate) revision: u64,
}

/// The planned state a commit hands out when it finishes.
#[derive(Debug)]
struct Outcome {
	planned_from: PlannedFrom,
	tree: Tree,
	volume_descriptor: GdfVolumeDescriptor,
}

#[derive(Debug)]
enum CommitState {
	/// Planning failed; the first step reports why.
	Rejected(SvodError),
	Running(Box<Running>),
	Finished,
}

#[derive(Debug)]
struct Running {
	phase: Phase,
	/// The read the last step requested.
	requested: Option<Requested>,

	/// The layout before the commit.
	layout: SvodLayout,
	data_block_total: u64,
	root_hash: Sha1Digest,

	/// Changed data blocks in ascending order, with the bytes each one changes.
	blocks: VecDeque<(u64, Vec<Piece>)>,
	groups_to_read: VecDeque<u64>,
	/// Stored blocks the changes only partly cover, read and checked before any write.
	blocks_to_read: VecDeque<u64>,
	top: Option<HashBlock>,
	groups: BTreeMap<u64, HashBlock>,
	/// Checked stored bytes of the blocks in `blocks_to_read`.
	stored_blocks: BTreeMap<u64, Vec<u8>>,

	/// Contiguous data writes not yet issued, starting at `run_offset`.
	run: Vec<u8>,
	run_offset: u64,
	/// The bytes of the write the last step issued.
	outgoing: Vec<u8>,
	wrote: bool,

	/// What the commit leaves behind, handed out when it finishes.
	outcome: Option<Outcome>,
}

impl Running {
	fn step(&mut self) -> Result<Effect<'_, SvodCommitted>, SvodError> {
		let effect = match self.advance() {
			Next::Read(range) => Effect::Read(range),
			Next::Write(offset) => Effect::Write { offset, data: &self.outgoing },
			Next::Flush => Effect::Flush,
			Next::Done(volume) => Effect::Done(volume),
		};

		Ok(effect)
	}

	fn advance(&mut self) -> Next {
		loop {
			match self.phase {
				Phase::ReadTop => {
					self.phase = Phase::ReadGroups;
					self.requested = Some(Requested::Top);
					return Next::Read(0..BLOCK_SIZE);
				}
				Phase::ReadGroups => {
					let Some(group) = self.groups_to_read.pop_front() else {
						self.phase = Phase::ReadBlocks;
						continue;
					};

					self.requested = Some(Requested::Group(group));
					let start = group_hash_block_position(group);
					return Next::Read(start..start + BLOCK_SIZE);
				}
				Phase::ReadBlocks => {
					let Some(block) = self.blocks_to_read.pop_front() else {
						self.phase = Phase::Blocks;
						continue;
					};

					self.requested = Some(Requested::Data(block));
					let start = data_block_position(block);
					return Next::Read(start..start + BLOCK_SIZE);
				}
				Phase::Blocks => {
					if let Some(next) = self.next_block_effect() {
						return next;
					}
					self.phase = Phase::GroupWrites;
				}
				Phase::GroupWrites => {
					let Some((group, block)) = self.groups.pop_first() else {
						self.phase = Phase::TopWrite;
						continue;
					};

					let top = self.top.as_mut().expect("the top hash block is read first");
					top.set(group, Sha1Digest::of(&block.current));
					if let Some(next) = self.write_hash_block(group_hash_block_position(group), &block) {
						return next;
					}
				}
				Phase::TopWrite => {
					self.phase = Phase::Flush;
					let top = self.top.take().expect("the top hash block is read first");
					self.root_hash = Sha1Digest::of(&top.current);
					if let Some(next) = self.write_hash_block(0, &top) {
						return next;
					}
				}
				Phase::Flush => {
					self.phase = Phase::Done;
					if self.wrote {
						return Next::Flush;
					}
				}
				Phase::Done => {
					self.phase = Phase::Finished;
					let Outcome { planned_from, tree, volume_descriptor } =
						self.outcome.take().expect("a commit finishes once");
					return Next::Done(SvodCommitted { volume: self.volume(), planned_from, tree, volume_descriptor });
				}
				Phase::Finished => panic!("SvodCommit stepped after completion"),
			}
		}
	}

	/// The next write of the data blocks, or `None` once every block is written.
	fn next_block_effect(&mut self) -> Option<Next> {
		loop {
			let Some((block, pieces)) = self.blocks.pop_front() else {
				if self.run.is_empty() {
					return None;
				}
				return Some(self.emit_run());
			};

			let stored = self.stored_blocks.remove(&block);
			if let Some(next) = self.rewrite_block(block, &pieces, stored.as_deref()) {
				return Some(next);
			}
		}
	}

	/// Applies `pieces` to `block`, whose checked stored bytes are `stored` unless the pieces
	/// cover it or it is new, records its hash, and queues the bytes that changed.
	fn rewrite_block(&mut self, block: u64, pieces: &[Piece], stored: Option<&[u8]>) -> Option<Next> {
		let mut bytes = stored.map_or_else(|| vec![0; BLOCK], <[u8]>::to_vec);
		for piece in pieces {
			piece.apply(&mut bytes);
		}

		let digest = Sha1Digest::of(&bytes);
		let group = self.groups.get_mut(&(block / HASHES_PER_BLOCK)).expect("the groups of changed blocks are loaded");
		let slot = block % HASHES_PER_BLOCK;
		let unchanged = group.stored_digest(slot) == digest;
		group.set(slot, digest);

		let span = match stored {
			Some(stored) => changed_span(stored, &bytes)?,
			None if block >= self.layout.data_block_total() => 0..BLOCK,
			None if unchanged => return None,
			None => 0..BLOCK,
		};

		self.queue_write(data_block_position(block) + span.start as u64, &bytes[span])
	}

	/// Adds a data write to the pending run, issuing the run first when the write does not
	/// continue it.
	fn queue_write(&mut self, offset: u64, bytes: &[u8]) -> Option<Next> {
		let continues = self.run_offset + self.run.len() as u64 == offset;
		let next = match self.run.is_empty() || continues {
			true => None,
			false => Some(self.emit_run()),
		};

		if self.run.is_empty() {
			self.run_offset = offset;
		}
		self.run.extend_from_slice(bytes);

		next
	}

	fn emit_run(&mut self) -> Next {
		self.outgoing = std::mem::take(&mut self.run);
		self.wrote = true;

		Next::Write(self.run_offset)
	}

	fn write_hash_block(&mut self, position: u64, block: &HashBlock) -> Option<Next> {
		let span = block.changed_span()?;
		self.outgoing = block.current[span.clone()].to_vec();
		self.wrote = true;

		Some(Next::Write(position + span.start as u64))
	}

	fn feed(&mut self, bytes: &[u8]) -> Result<(), SvodError> {
		let requested = self.requested.take().expect("SvodCommit fed without a requested read");

		match requested {
			Requested::Top => {
				expect_len(&(0..BLOCK_SIZE), bytes)?;
				verify(HashedBlock::Top { file: DataFileIndex(0) }, self.layout.root_hash(), bytes)?;
				self.top = Some(HashBlock::from_stored(bytes));
			}
			Requested::Group(group) => {
				let start = group_hash_block_position(group);
				expect_len(&(start..start + BLOCK_SIZE), bytes)?;
				let top = self.top.as_ref().expect("the top hash block is read first");
				verify(HashedBlock::Group { group }, top.stored_digest(group), bytes)?;
				self.groups.insert(group, HashBlock::from_stored(bytes));
			}
			Requested::Data(block) => {
				let start = data_block_position(block);
				expect_len(&(start..start + BLOCK_SIZE), bytes)?;
				let group = &self.groups[&(block / HASHES_PER_BLOCK)];
				verify(HashedBlock::Data { data_block: block }, group.stored_digest(block % HASHES_PER_BLOCK), bytes)?;
				self.stored_blocks.insert(block, bytes.to_vec());
			}
		}

		Ok(())
	}

	fn volume(&self) -> SvodVolume {
		SvodVolume {
			flags: SvodFlags::DESCRIPTOR_THEN_IMAGE,
			data_block_count: u32::try_from(self.data_block_total - 1).expect("the data blocks are within capacity"),
			data_block_offset: u32::try_from(self.layout.data_block_offset()).expect("the offset was read from a u32"),
			data_file_count: 1,
			data_file_combined_size: data_file_len(self.data_block_total),
			root_hash: self.root_hash,
		}
	}
}

#[derive(Debug, Clone, Copy)]
enum Phase {
	ReadTop,
	ReadGroups,
	ReadBlocks,
	Blocks,
	GroupWrites,
	TopWrite,
	Flush,
	Done,
	Finished,
}

#[derive(Debug)]
enum Requested {
	Top,
	Group(u64),
	Data(u64),
}

/// What [`Running::advance`] needs next; a write's bytes are in [`Running::outgoing`].
enum Next {
	Read(Range<u64>),
	Write(u64),
	Flush,
	Done(SvodCommitted),
}

/// Bytes `range` of `bytes` written at `block_offset` of a data block.
#[derive(Debug, Clone)]
struct Piece {
	block_offset: usize,
	bytes: SharedBytes,
	range: Range<usize>,
}

impl Piece {
	fn apply(&self, block: &mut [u8]) {
		let end = self.block_offset + self.range.len();
		block[self.block_offset..end].copy_from_slice(&self.bytes[self.range.clone()]);
	}
}

/// A hash block as stored, if it exists yet, and as the commit changes it.
#[derive(Debug)]
struct HashBlock {
	stored: Option<Vec<u8>>,
	current: Vec<u8>,
}

impl HashBlock {
	/// A hash block past the end of the data file, with no digests.
	fn new() -> Self {
		Self { stored: None, current: vec![0; BLOCK] }
	}

	fn from_stored(bytes: &[u8]) -> Self {
		Self { stored: Some(bytes.to_vec()), current: bytes.to_vec() }
	}

	/// The digest at `index` before the commit.
	fn stored_digest(&self, index: u64) -> Sha1Digest {
		let bytes = self.stored.as_deref().unwrap_or(&self.current);
		let start = index as usize * DIGEST_SIZE;

		Sha1Digest(bytes[start..start + DIGEST_SIZE].try_into().expect("a digest is 20 bytes"))
	}

	fn set(&mut self, index: u64, digest: Sha1Digest) {
		let start = index as usize * DIGEST_SIZE;
		self.current[start..start + DIGEST_SIZE].copy_from_slice(&digest.0);
	}

	/// The bytes to write: all of a new block, the changed span of a stored one.
	fn changed_span(&self) -> Option<Range<usize>> {
		match &self.stored {
			Some(stored) => changed_span(stored, &self.current),
			None => Some(0..BLOCK),
		}
	}
}

/// Chooses where the staged changes go and which data block bytes they change.
struct Planner<'a> {
	layout: &'a SvodLayout,
	/// The tree as the commit leaves it, filled in as changes are placed.
	tree: Tree,
	/// Nodes whose stored extent overlaps another node's, which are never rewritten in place.
	shared: HashSet<NodeId>,
	next_block: u64,
	blocks: BTreeMap<u64, Vec<Piece>>,
}

impl Planner<'_> {
	fn place_file(&mut self, id: NodeId) -> Result<(), SvodError> {
		let NodeKind::File(FileNode::Staged { contents, previous }) = &self.tree.node(id).kind else {
			return Ok(());
		};
		let contents = SharedBytes::clone(contents);
		let previous = *previous;
		let size = u32::try_from(contents.len()).expect("staged files are checked to fit an entry");

		let in_place = previous.and_then(|stored| self.in_place(id, stored, size).map(|start| (stored.sector, start)));
		let extent = if contents.is_empty() {
			Extent { sector: previous.map_or(Sector(0), |stored| stored.sector), size: 0 }
		} else if let Some((sector, start)) = in_place {
			self.add_pieces(start, &contents);
			Extent { sector, size }
		} else {
			self.append(&contents)?
		};

		self.tree.node_mut(id).kind = NodeKind::File(FileNode::Stored(extent));

		Ok(())
	}

	/// Rewrites the table of the directory `id` if its entries changed. Its subdirectories must
	/// be placed first.
	fn place_directory(&mut self, id: NodeId) -> Result<(), SvodError> {
		if !matches!(self.tree.node(id).kind, NodeKind::Directory(_)) {
			return Ok(());
		}

		let entries: Vec<DirectoryEntry> = self
			.tree
			.sorted_children(id)
			.into_iter()
			.map(|child| {
				let node = self.tree.node(child);
				DirectoryEntry {
					name: node.name.clone(),
					attributes: node.attributes,
					extent: placed_extent(&node.kind),
				}
			})
			.collect();

		let stored = match &self.tree.directory(id).stored {
			Some(stored) if stored.entries == entries => return Ok(()),
			Some(stored) => Some(stored.extent),
			None => None,
		};

		let table = SharedBytes::from(serialize_directory(&self.tree.path(id), &entries)?);
		let size = u32::try_from(table.len()).expect("directory tables are checked to fit their links");

		let in_place = stored.and_then(|stored| self.in_place(id, stored, size).map(|start| (stored.sector, start)));
		let extent = match in_place {
			Some((sector, start)) => {
				self.add_pieces(start, &table);
				Extent { sector, size }
			}
			None => self.append(&table)?,
		};

		self.tree.directory_mut(id).stored = Some(StoredTable { extent, entries });

		Ok(())
	}

	/// The data offset to rewrite `size` bytes of node `id` at, when they fit in the sectors
	/// of its stored extent and no other node uses those sectors.
	fn in_place(&self, id: NodeId, stored: Extent, size: u32) -> Option<u64> {
		if self.shared.contains(&id) {
			return None;
		}

		let sectors = u64::from(stored.size).div_ceil(SECTOR_SIZE);
		if u64::from(size).div_ceil(SECTOR_SIZE) > sectors {
			return None;
		}

		let start = self.layout.data_offset(stored.sector.image_offset()).ok()?;
		let within = start + sectors * SECTOR_SIZE <= self.layout.data_len();

		within.then_some(start)
	}

	/// Stores `bytes` in new data blocks after the last one.
	fn append(&mut self, bytes: &SharedBytes) -> Result<Extent, SvodError> {
		const SECTORS_PER_BLOCK: u64 = BLOCK_SIZE / SECTOR_SIZE;

		let first = self.next_block;
		let end = first + (bytes.len() as u64).div_ceil(BLOCK_SIZE);
		if end > DATA_BLOCK_CAPACITY {
			return Err(SvodError::CapacityExceeded { data_blocks: end, capacity: DATA_BLOCK_CAPACITY });
		}

		// Data block `d >= 1` holds image block `data_block_offset + d - 1`.
		let image_block = |data_block: u64| self.layout.data_block_offset() + data_block - 1;
		let last_sector = image_block(end) * SECTORS_PER_BLOCK - 1;
		if u32::try_from(last_sector).is_err() {
			return Err(SvodError::SectorOutOfRange { data_block: end - 1 });
		}
		let sector = u32::try_from(image_block(first) * SECTORS_PER_BLOCK).expect("precedes the last sector");
		let size = u32::try_from(bytes.len()).expect("staged files and tables are checked to fit an entry");

		self.next_block = end;
		self.add_pieces(first * BLOCK_SIZE, bytes);

		Ok(Extent { sector: Sector(sector), size })
	}

	/// Records `bytes` as written at data offset `start`, one piece per data block.
	fn add_pieces(&mut self, start: u64, bytes: &SharedBytes) {
		let mut position = 0;
		while position < bytes.len() {
			let offset = start + position as u64;
			let block_offset = (offset % BLOCK_SIZE) as usize;
			let len = (BLOCK - block_offset).min(bytes.len() - position);

			let piece = Piece { block_offset, bytes: SharedBytes::clone(bytes), range: position..position + len };
			self.blocks.entry(offset / BLOCK_SIZE).or_default().push(piece);

			position += len;
		}
	}
}

/// Plans the commit of the staged changes of `tree`.
///
/// Staged files are placed first, in tree order: in place when they fit, appended otherwise.
/// Directory tables follow, each after its subdirectories, since a moved table changes the
/// entry its parent holds for it.
pub(crate) fn plan(
	layout: &SvodLayout,
	volume_descriptor: &GdfVolumeDescriptor,
	tree: &Tree,
	revision: u64,
) -> Result<SvodCommit, SvodError> {
	if !layout.supports_commits() {
		return Err(SvodError::CommitUnsupported {
			flags: layout.flags().0,
			data_file_count: layout.data_file_count(),
		});
	}

	let mut planner = Planner {
		layout,
		tree: tree.clone(),
		shared: overlapping_nodes(tree),
		next_block: layout.data_block_total(),
		blocks: BTreeMap::new(),
	};

	let order = tree.preorder();
	for id in &order {
		planner.place_file(*id)?;
	}

	// Each directory precedes everything below it in preorder.
	for id in order.iter().rev().chain([&Tree::ROOT]) {
		planner.place_directory(*id)?;
	}

	let root = placed_extent(&planner.tree.node(Tree::ROOT).kind);
	let mut volume_descriptor = volume_descriptor.clone();
	if root != volume_descriptor.root_directory {
		let mut bytes = Vec::with_capacity(8);
		bytes.extend_from_slice(&root.sector.0.to_le_bytes());
		bytes.extend_from_slice(&root.size.to_le_bytes());
		planner.add_pieces(ROOT_DIRECTORY_OFFSET as u64, &SharedBytes::from(bytes));
		volume_descriptor.root_directory = root;
	}

	let Planner { tree, next_block, blocks, .. } = planner;
	let outcome =
		Outcome { planned_from: PlannedFrom { root_hash: layout.root_hash(), revision }, tree, volume_descriptor };

	Ok(SvodCommit::new(*layout, next_block, blocks, outcome))
}

/// The extent of a placed node: a file's contents or a directory's table.
fn placed_extent(kind: &NodeKind) -> Extent {
	match kind {
		NodeKind::File(FileNode::Stored(extent)) => *extent,
		NodeKind::Directory(directory) => {
			directory.stored.as_ref().expect("directories are placed before their parent").extent
		}
		NodeKind::File(FileNode::Staged { .. }) => panic!("files are placed before directories"),
	}
}

/// The nodes whose stored extents share a sector with another node's.
fn overlapping_nodes(tree: &Tree) -> HashSet<NodeId> {
	let mut extents: Vec<(u64, u64, NodeId)> = tree
		.preorder()
		.into_iter()
		.chain([Tree::ROOT])
		.filter_map(|id| {
			let extent = match &tree.node(id).kind {
				NodeKind::File(file) => file.stored_extent(),
				NodeKind::Directory(directory) => directory.stored.as_ref().map(|stored| stored.extent),
			}?;
			let start = u64::from(extent.sector.0);
			let end = start + u64::from(extent.size).div_ceil(SECTOR_SIZE);

			(end > start).then_some((start, end, id))
		})
		.collect();
	extents.sort_unstable();

	// Sorted by start, an extent overlaps an earlier one exactly when it starts before the
	// furthest end so far, and then it overlaps the extent reaching that end too.
	let mut shared = HashSet::new();
	let mut furthest: Option<(u64, NodeId)> = None;
	for (start, end, id) in extents {
		if let Some((furthest_end, furthest_id)) = furthest
			&& start < furthest_end
		{
			shared.insert(id);
			shared.insert(furthest_id);
		}

		if furthest.is_none_or(|(furthest_end, _)| end > furthest_end) {
			furthest = Some((end, id));
		}
	}

	shared
}

/// Whether `pieces` together write every byte of a block.
fn covers_block(pieces: &[Piece]) -> bool {
	let mut ranges: Vec<Range<usize>> =
		pieces.iter().map(|piece| piece.block_offset..piece.block_offset + piece.range.len()).collect();
	ranges.sort_unstable_by_key(|range| range.start);

	let mut covered = 0;
	for range in ranges {
		if range.start > covered {
			return false;
		}
		covered = covered.max(range.end);
	}

	covered == BLOCK
}

/// The span from the first to the last byte where `stored` and `current` differ.
fn changed_span(stored: &[u8], current: &[u8]) -> Option<Range<usize>> {
	let differs = |(a, b): (&u8, &u8)| a != b;
	let first = stored.iter().zip(current).position(differs)?;
	let last = stored.iter().zip(current).rposition(differs).expect("a difference was found");

	Some(first..last + 1)
}
