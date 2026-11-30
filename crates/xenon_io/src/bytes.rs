use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

/// Immutable bytes shared without copying, such as new file contents staged in a file system
/// until a commit writes them. Any `AsRef<[u8]>` owner works, including a `Vec<u8>` or a memory
/// map.
#[derive(Clone)]
pub struct SharedBytes(Arc<dyn AsRef<[u8]> + Send + Sync>);

impl SharedBytes {
	pub fn new<T>(bytes: T) -> Self
	where
		T: AsRef<[u8]> + Send + Sync + 'static,
	{
		Self(Arc::new(bytes))
	}

	pub fn as_slice(&self) -> &[u8] {
		(*self.0).as_ref()
	}
}

impl Deref for SharedBytes {
	type Target = [u8];

	fn deref(&self) -> &[u8] {
		self.as_slice()
	}
}

impl AsRef<[u8]> for SharedBytes {
	fn as_ref(&self) -> &[u8] {
		self.as_slice()
	}
}

impl From<Vec<u8>> for SharedBytes {
	fn from(bytes: Vec<u8>) -> Self {
		Self::new(bytes)
	}
}

impl From<&[u8]> for SharedBytes {
	fn from(bytes: &[u8]) -> Self {
		Self::new(bytes.to_vec())
	}
}

impl fmt::Debug for SharedBytes {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		write!(f, "SharedBytes({:#x} bytes)", self.len())
	}
}

impl PartialEq for SharedBytes {
	fn eq(&self, other: &Self) -> bool {
		self.as_slice() == other.as_slice()
	}
}

impl Eq for SharedBytes {}
