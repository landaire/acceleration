use std::collections::BTreeMap;
use std::collections::HashMap;

use xenon_io::SharedBytes;

use crate::error::SvodError;
use crate::gdf::DirectoryEntry;
use crate::gdf::Extent;
use crate::gdf::GdfAttributes;
use crate::gdf::compare_names;
use crate::package::SvodPackage;
use crate::package::host_path_key;

/// Identifies a node of a [`Tree`] for as long as the node lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct NodeId(u64);

/// The directory tree of an image with staged changes applied.
#[derive(Debug, Clone)]
pub(crate) struct Tree {
	nodes: BTreeMap<NodeId, Node>,
	next_id: u64,
}

impl Tree {
	pub(crate) const ROOT: NodeId = NodeId(0);

	/// The tree of `package`, with nothing staged.
	pub(crate) fn from_package(package: &SvodPackage) -> Self {
		let root = Node {
			name: String::new(),
			attributes: GdfAttributes::DIRECTORY,
			parent: None,
			kind: NodeKind::Directory(DirectoryNode {
				children: Vec::new(),
				stored: Some(StoredTable { extent: package.volume_descriptor.root_directory, entries: Vec::new() }),
			}),
		};
		let mut tree = Self { nodes: BTreeMap::from([(Self::ROOT, root)]), next_id: 1 };

		// Every directory precedes its entries in the package listing.
		let mut directories = HashMap::from([(String::new(), Self::ROOT)]);
		for entry in &package.entries {
			let (parent_path, name) = entry.path.rsplit_once('/').unwrap_or(("", &entry.path));
			let parent = directories[parent_path];

			let kind = if entry.is_directory() {
				NodeKind::Directory(DirectoryNode {
					children: Vec::new(),
					stored: Some(StoredTable { extent: entry.extent, entries: Vec::new() }),
				})
			} else {
				NodeKind::File(FileNode::Stored(entry.extent))
			};
			let id = tree.insert(parent, name.to_owned(), entry.attributes, kind);
			if entry.is_directory() {
				directories.insert(entry.path.clone(), id);
			}

			let stored = tree.directory_mut(parent).stored.as_mut().expect("listed directories have stored tables");
			stored.entries.push(DirectoryEntry {
				name: name.to_owned(),
				attributes: entry.attributes,
				extent: entry.extent,
			});
		}

		for node in tree.nodes.values_mut() {
			if let NodeKind::Directory(DirectoryNode { stored: Some(stored), .. }) = &mut node.kind {
				stored.entries.sort_by(|a, b| compare_names(&a.name, &b.name));
			}
		}

		tree
	}

	pub(crate) fn node(&self, id: NodeId) -> &Node {
		&self.nodes[&id]
	}

	pub(crate) fn node_mut(&mut self, id: NodeId) -> &mut Node {
		self.nodes.get_mut(&id).expect("node ids stay valid while their node lives")
	}

	pub(crate) fn directory(&self, id: NodeId) -> &DirectoryNode {
		match &self.node(id).kind {
			NodeKind::Directory(directory) => directory,
			NodeKind::File(_) => panic!("node {id:?} is a file"),
		}
	}

	pub(crate) fn directory_mut(&mut self, id: NodeId) -> &mut DirectoryNode {
		match &mut self.node_mut(id).kind {
			NodeKind::Directory(directory) => directory,
			NodeKind::File(_) => panic!("node {id:?} is a file"),
		}
	}

	/// The node at `path`, a `/`-separated path from the root matched without regard to case.
	pub(crate) fn resolve(&self, path: &str) -> Result<NodeId, SvodError> {
		let mut current = Self::ROOT;
		for (index, name) in components(path).enumerate() {
			let NodeKind::Directory(directory) = &self.node(current).kind else {
				let walked: Vec<&str> = components(path).take(index).collect();
				return Err(SvodError::NotADirectory { path: walked.join("/") });
			};

			let Some(child) = self.find_child(directory, name) else {
				return Err(SvodError::NotFound { path: normalize(path) });
			};
			current = child;
		}

		Ok(current)
	}

	/// The directory that holds the last component of `path`, and that component. The root
	/// has no parent.
	pub(crate) fn resolve_parent<'p>(&self, path: &'p str) -> Result<(NodeId, &'p str), SvodError> {
		let Some((parent_path, name)) = split_last(path) else {
			return Err(SvodError::RootPath { path: path.to_owned() });
		};

		let parent = self.resolve(parent_path)?;
		if !matches!(self.node(parent).kind, NodeKind::Directory(_)) {
			return Err(SvodError::NotADirectory { path: normalize(parent_path) });
		}

		Ok((parent, name))
	}

	/// The child of `directory` named `name`, ignoring case as the host paths of the package
	/// do.
	pub(crate) fn child(&self, directory: NodeId, name: &str) -> Option<NodeId> {
		self.find_child(self.directory(directory), name)
	}

	fn find_child(&self, directory: &DirectoryNode, name: &str) -> Option<NodeId> {
		let key = host_path_key(name);

		directory.children.iter().copied().find(|child| host_path_key(&self.node(*child).name) == key)
	}

	/// The children of `directory` in directory table order.
	pub(crate) fn sorted_children(&self, directory: NodeId) -> Vec<NodeId> {
		let mut children = self.directory(directory).children.clone();
		children.sort_by(|a, b| compare_names(&self.node(*a).name, &self.node(*b).name));

		children
	}

	/// Every node below the root, each directory before its entries, entries in directory
	/// table order.
	pub(crate) fn preorder(&self) -> Vec<NodeId> {
		let mut order = Vec::new();
		let mut pending = vec![Self::ROOT];
		while let Some(id) = pending.pop() {
			if id != Self::ROOT {
				order.push(id);
			}

			if matches!(self.node(id).kind, NodeKind::Directory(_)) {
				pending.extend(self.sorted_children(id).into_iter().rev());
			}
		}

		order
	}

	/// The path of `id` from the root, joined by `/`.
	pub(crate) fn path(&self, id: NodeId) -> String {
		let mut names = Vec::new();
		let mut current = Some(id);
		while let Some(id) = current {
			let node = self.node(id);
			if node.parent.is_some() {
				names.push(node.name.as_str());
			}
			current = node.parent;
		}
		names.reverse();

		names.join("/")
	}

	/// Whether `ancestor` is `id` or holds it.
	pub(crate) fn is_within(&self, id: NodeId, ancestor: NodeId) -> bool {
		let mut current = Some(id);
		while let Some(id) = current {
			if id == ancestor {
				return true;
			}
			current = self.node(id).parent;
		}

		false
	}

	pub(crate) fn insert(&mut self, parent: NodeId, name: String, attributes: GdfAttributes, kind: NodeKind) -> NodeId {
		let id = NodeId(self.next_id);
		self.next_id += 1;

		self.nodes.insert(id, Node { name, attributes, parent: Some(parent), kind });
		self.directory_mut(parent).children.push(id);

		id
	}

	/// Removes `id`, which has no children, from the tree.
	pub(crate) fn remove(&mut self, id: NodeId) {
		self.detach(id);
		self.nodes.remove(&id);
	}

	/// Moves `id` into `parent` under `name`.
	pub(crate) fn reattach(&mut self, id: NodeId, parent: NodeId, name: String) {
		self.detach(id);
		self.directory_mut(parent).children.push(id);

		let node = self.node_mut(id);
		node.parent = Some(parent);
		node.name = name;
	}

	fn detach(&mut self, id: NodeId) {
		let parent = self.node(id).parent.expect("the root is never detached");
		self.directory_mut(parent).children.retain(|child| *child != id);
	}
}

#[derive(Debug, Clone)]
pub(crate) struct Node {
	pub(crate) name: String,
	pub(crate) attributes: GdfAttributes,
	/// The directory holding the node; the root has none.
	pub(crate) parent: Option<NodeId>,
	pub(crate) kind: NodeKind,
}

#[derive(Debug, Clone)]
pub(crate) enum NodeKind {
	File(FileNode),
	Directory(DirectoryNode),
}

#[derive(Debug, Clone)]
pub(crate) enum FileNode {
	/// The file's bytes as the image stores them.
	Stored(Extent),
	/// New contents for the next commit, which may rewrite `previous` in place.
	Staged { contents: SharedBytes, previous: Option<Extent> },
}

impl FileNode {
	/// The extent the image stores the file in, whether or not it stays the file's.
	pub(crate) fn stored_extent(&self) -> Option<Extent> {
		match self {
			Self::Stored(extent) => Some(*extent),
			Self::Staged { previous, .. } => *previous,
		}
	}
}

#[derive(Debug, Clone)]
pub(crate) struct DirectoryNode {
	pub(crate) children: Vec<NodeId>,
	/// The table the image stores, or `None` for a directory created since the last commit.
	pub(crate) stored: Option<StoredTable>,
}

/// A directory table in the image and the entries it holds.
#[derive(Debug, Clone)]
pub(crate) struct StoredTable {
	pub(crate) extent: Extent,
	/// Sorted by [`compare_names`].
	pub(crate) entries: Vec<DirectoryEntry>,
}

/// The components of a `/`-separated path. Empty components, such as those of a leading or
/// doubled `/`, are skipped.
pub(crate) fn components(path: &str) -> impl Iterator<Item = &str> {
	path.split('/').filter(|component| !component.is_empty())
}

/// `path` with its empty components dropped.
pub(crate) fn normalize(path: &str) -> String {
	components(path).collect::<Vec<_>>().join("/")
}

/// `path` without its last component, and that component; `None` for the root.
fn split_last(path: &str) -> Option<(&str, &str)> {
	let trimmed = path.trim_end_matches('/');
	let (parent, name) = trimmed.rsplit_once('/').unwrap_or(("", trimmed));
	if name.is_empty() {
		return None;
	}

	Some((parent, name))
}
