//! Files of a package opened in other tabs. Saving such a file stages it as a replacement in
//! the package tab, which rehashes, resigns and saves the package as usual.

use std::io;
use std::ops::Range;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::sync::Weak;

use crate::io::LinkedFile;
use crate::io::LinkedRead;
use crate::io::LinkedSource;
use crate::io::LinkedWrite;

/// A file a linked tab saved, waiting for the package tab to stage it.
pub struct Replacement {
	pub path: String,
	pub contents: Vec<u8>,
}

/// Replacements from linked tabs. Owned by the package tab; linked files hold it weakly, so
/// they stop accepting writes once the tab is closed or opens another package.
#[derive(Default)]
pub struct Inbox(Mutex<Vec<Replacement>>);

impl Inbox {
	pub fn take(&self) -> Vec<Replacement> {
		std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
	}

	pub fn is_empty(&self) -> bool {
		self.0.lock().unwrap_or_else(PoisonError::into_inner).is_empty()
	}
}

struct PackageFile {
	inbox: Weak<Inbox>,
	ctx: egui::Context,
	package: String,
	path: String,
	contents: Mutex<Arc<[u8]>>,
}

impl PackageFile {
	fn contents(&self) -> Arc<[u8]> {
		Arc::clone(&self.contents.lock().unwrap_or_else(PoisonError::into_inner))
	}
}

/// `path` in the package named `package`, holding `contents`, writing back into `inbox`.
pub fn package_file(
	inbox: &Arc<Inbox>,
	ctx: &egui::Context,
	package: String,
	path: String,
	contents: Vec<u8>,
) -> LinkedFile {
	LinkedFile::new(Arc::new(PackageFile {
		inbox: Arc::downgrade(inbox),
		ctx: ctx.clone(),
		package,
		path,
		contents: Mutex::new(contents.into()),
	}))
}

impl LinkedSource for PackageFile {
	fn name(&self) -> String {
		self.path.rsplit('/').next().unwrap_or(&self.path).to_owned()
	}

	fn location(&self) -> String {
		format!("{}/{}", self.package, self.path)
	}

	fn len(&self) -> u64 {
		self.contents().len() as u64
	}

	fn read_range(&self, range: Range<u64>) -> LinkedRead<'_> {
		let contents = self.contents();
		Box::pin(async move { Ok(contents[range.start as usize..range.end as usize].to_vec()) })
	}

	fn is_writable(&self) -> bool {
		true
	}

	fn write_back(&self, bytes: Vec<u8>) -> LinkedWrite<'_> {
		let result = match self.inbox.upgrade() {
			Some(inbox) => {
				*self.contents.lock().unwrap_or_else(PoisonError::into_inner) = Arc::from(bytes.as_slice());
				inbox
					.0
					.lock()
					.unwrap_or_else(PoisonError::into_inner)
					.push(Replacement { path: self.path.clone(), contents: bytes });
				self.ctx.request_repaint();
				Ok(())
			}
			None => {
				Err(io::Error::new(io::ErrorKind::NotFound, format!("the package tab of {} is closed", self.package)))
			}
		};

		Box::pin(async move { result })
	}
}

#[cfg(test)]
mod tests {
	use futures::executor::block_on;

	use super::*;

	#[test]
	fn saves_stage_in_the_package_tab_until_it_closes() {
		let ctx = egui::Context::default();
		let inbox = Arc::new(Inbox::default());
		let file = package_file(&inbox, &ctx, "pkg".to_owned(), "dir/default.xex".to_owned(), vec![1, 2, 3]);
		assert_eq!(file.location(), "pkg/dir/default.xex");

		block_on(file.write_back(vec![9; 5])).unwrap();
		assert_eq!(block_on(file.read_range(0..10)).unwrap(), vec![9; 5]);
		let staged = inbox.take();
		assert_eq!((staged[0].path.as_str(), staged[0].contents.as_slice()), ("dir/default.xex", &[9u8; 5][..]));

		drop(inbox);
		let error = block_on(file.write_back(vec![0])).unwrap_err();
		assert_eq!(error.kind(), io::ErrorKind::NotFound);
	}
}
