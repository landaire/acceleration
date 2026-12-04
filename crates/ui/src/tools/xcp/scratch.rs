//! Desktop scratch space for packages unpacked from XCPs, so the Package tab can read their data
//! files as needed. Each run owns one folder under a root private to the user and holds a lock on
//! the `.lock` file inside it while it runs. The folder is removed when the app exits; a folder
//! whose lock nobody holds was left by a run that crashed and is removed at the next start.
//!
//! The root is `acceleration-xcp` in the user's runtime folder (`XDG_RUNTIME_DIR`), else in the
//! user's cache folder, else a per-user name in the temporary folder. It is refused when it is a
//! symbolic link or, on Unix, belongs to another user, and the sweep never follows links, so
//! nobody else can steer the removal at their choice of folder.

use std::fs::File;
use std::io;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::time::Duration;
use std::time::SystemTime;

const ROOT: &str = "acceleration-xcp";
const LOCK: &str = ".lock";

/// A folder this young may belong to a run that has created it but not yet locked it.
const GRACE: Duration = Duration::from_secs(60);

static SCRATCH: Mutex<Option<Scratch>> = Mutex::new(None);

/// A folder owned by this run, locked while it lives.
struct Scratch {
	dir: PathBuf,
	lock: File,
}

impl Scratch {
	fn create(root: &Path) -> io::Result<Self> {
		prepare_root(root)?;
		let dir = root.join(std::process::id().to_string());
		// A folder of this name was left by an earlier run with the same process ID.
		if std::fs::symlink_metadata(&dir).is_ok() {
			std::fs::remove_dir_all(&dir)?;
		}
		std::fs::create_dir(&dir)?;
		let lock = File::create(dir.join(LOCK))?;
		lock.try_lock().map_err(io::Error::from)?;

		Ok(Self { dir, lock })
	}

	fn remove(self) -> io::Result<()> {
		// Windows does not delete a file that is open.
		drop(self.lock);

		std::fs::remove_dir_all(&self.dir)
	}
}

/// A folder for the package `name` in this run's scratch folder, created with it on first use.
pub fn package_dir(name: &str) -> io::Result<PathBuf> {
	let mut scratch = SCRATCH.lock().unwrap_or_else(PoisonError::into_inner);
	let scratch = match &mut *scratch {
		Some(scratch) => scratch,
		None => scratch.insert(Scratch::create(&root())?),
	};

	Ok(scratch.dir.join(name))
}

/// Removes this run's scratch folder.
pub fn remove() -> io::Result<()> {
	match SCRATCH.lock().unwrap_or_else(PoisonError::into_inner).take() {
		Some(scratch) => scratch.remove(),
		None => Ok(()),
	}
}

/// Removes the scratch folders of runs that ended without removing theirs.
pub fn remove_stale() -> io::Result<()> {
	remove_stale_under(&root(), SystemTime::now())
}

/// The folder that holds every run's scratch folder.
fn root() -> PathBuf {
	#[cfg(unix)]
	if let Some(runtime) = absolute_var("XDG_RUNTIME_DIR") {
		return runtime.join(ROOT);
	}
	if let Some(cache) = cache_dir() {
		return cache.join(ROOT);
	}

	std::env::temp_dir().join(format!("{ROOT}-{}", user()))
}

fn absolute_var(name: &str) -> Option<PathBuf> {
	std::env::var_os(name).map(PathBuf::from).filter(|path| path.is_absolute())
}

fn cache_dir() -> Option<PathBuf> {
	#[cfg(windows)]
	return absolute_var("LOCALAPPDATA");

	#[cfg(target_os = "macos")]
	return absolute_var("HOME").map(|home| home.join("Library/Caches"));

	#[cfg(all(unix, not(target_os = "macos")))]
	return absolute_var("XDG_CACHE_HOME").or_else(|| absolute_var("HOME").map(|home| home.join(".cache")));
}

/// Tells users apart in a shared temporary folder.
fn user() -> String {
	#[cfg(unix)]
	return effective_uid().to_string();

	// Only used without LOCALAPPDATA; the temporary folder is per user on Windows anyway.
	#[cfg(windows)]
	return std::env::var("USERNAME").unwrap_or_default();
}

#[cfg(unix)]
fn effective_uid() -> u32 {
	// SAFETY: geteuid has no preconditions and cannot fail.
	unsafe { libc::geteuid() }
}

/// Creates `root`, private to the user, or checks that an existing one is a folder of the user's
/// and not a link to elsewhere.
fn prepare_root(root: &Path) -> io::Result<()> {
	if let Some(parent) = root.parent() {
		std::fs::create_dir_all(parent)?;
	}

	let mut builder = std::fs::DirBuilder::new();
	#[cfg(unix)]
	std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
	match builder.create(root) {
		Ok(()) => {}
		Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
		Err(error) => return Err(error),
	}

	check_root(root)
}

/// Refuses a root that is a link, not a folder, or, on Unix, another user's; tightens the
/// permissions of the user's own.
fn check_root(root: &Path) -> io::Result<()> {
	let refused =
		|reason: &str| io::Error::new(io::ErrorKind::PermissionDenied, format!("{} {reason}", root.display()));

	let metadata = std::fs::symlink_metadata(root)?;
	if !metadata.file_type().is_dir() {
		return Err(refused("is not a folder"));
	}

	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		use std::os::unix::fs::PermissionsExt;

		if metadata.uid() != effective_uid() {
			return Err(refused("belongs to another user"));
		}
		if metadata.mode() & 0o077 != 0 {
			std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))?;
		}
	}

	Ok(())
}

fn remove_stale_under(root: &Path, now: SystemTime) -> io::Result<()> {
	match std::fs::symlink_metadata(root) {
		Ok(_) => check_root(root)?,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
		Err(error) => return Err(error),
	}

	for entry in std::fs::read_dir(root)? {
		let entry = entry?;
		// The entry's own type: a link to a folder is not descended into.
		if entry.file_type()?.is_dir() && is_stale(&entry.path(), now)? {
			std::fs::remove_dir_all(entry.path())?;
		}
	}

	Ok(())
}

/// Whether no running instance owns `dir`: nobody holds its lock, and it is not so new that its
/// owner may be about to take the lock.
fn is_stale(dir: &Path, now: SystemTime) -> io::Result<bool> {
	match File::open(dir.join(LOCK)) {
		Ok(lock) => {
			if lock.try_lock().is_err() {
				return Ok(false);
			}
		}
		Err(error) if error.kind() == io::ErrorKind::NotFound => {}
		Err(error) => return Err(error),
	}

	let modified = std::fs::symlink_metadata(dir)?.modified()?;

	Ok(now.duration_since(modified).is_ok_and(|age| age >= GRACE))
}

#[cfg(test)]
mod tests {
	use super::*;

	fn base(name: &str) -> PathBuf {
		let base = std::env::temp_dir().join(format!("acceleration-xcp-test-{name}-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&base);
		std::fs::create_dir_all(&base).unwrap();

		base
	}

	fn later() -> SystemTime {
		SystemTime::now() + GRACE + Duration::from_secs(1)
	}

	#[test]
	fn xcp_scratch_of_a_live_run_survives_and_crashed_runs_are_removed() {
		let base = base("stale");
		let root = base.join(ROOT);
		let live = Scratch::create(&root).unwrap();
		std::fs::write(live.dir.join("Data0000"), b"data").unwrap();

		// A crashed run's lock file is still there but nobody holds it.
		let crashed = root.join("4294967295");
		std::fs::create_dir_all(&crashed).unwrap();
		File::create(crashed.join(LOCK)).unwrap();
		let unlocked = root.join("4294967294");
		std::fs::create_dir_all(&unlocked).unwrap();

		remove_stale_under(&root, later()).unwrap();
		assert!(live.dir.join("Data0000").is_file());
		assert!(!crashed.exists() && !unlocked.exists());

		let dir = live.dir.clone();
		live.remove().unwrap();
		assert!(!dir.exists());
		std::fs::remove_dir_all(&base).unwrap();
	}

	#[test]
	fn xcp_scratch_being_created_is_not_removed() {
		let base = base("new");
		let root = base.join(ROOT);
		let starting = root.join("4294967293");
		std::fs::create_dir_all(&starting).unwrap();

		remove_stale_under(&root, SystemTime::now()).unwrap();
		assert!(starting.exists());
		std::fs::remove_dir_all(&base).unwrap();
	}

	#[cfg(unix)]
	#[test]
	fn xcp_scratch_root_is_private_and_links_are_never_followed() {
		use std::os::unix::fs::PermissionsExt;
		use std::os::unix::fs::symlink;

		let base = base("links");
		let victim = base.join("victim");
		std::fs::create_dir_all(victim.join("old")).unwrap();
		std::fs::write(victim.join("old/keep"), b"keep").unwrap();

		// A root that links elsewhere is refused, for the sweep and for a new run.
		let linked = base.join("linked");
		symlink(&victim, &linked).unwrap();
		assert!(remove_stale_under(&linked, later()).is_err());
		assert!(Scratch::create(&linked).is_err());

		// A link inside the root is skipped, not descended into or removed through.
		let root = base.join(ROOT);
		prepare_root(&root).unwrap();
		assert_eq!(std::fs::metadata(&root).unwrap().permissions().mode() & 0o777, 0o700);
		symlink(victim.join("old"), root.join("4294967292")).unwrap();
		remove_stale_under(&root, later()).unwrap();
		assert!(victim.join("old/keep").is_file());

		std::fs::remove_dir_all(&base).unwrap();
	}
}
