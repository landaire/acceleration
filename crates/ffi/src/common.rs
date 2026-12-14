//! Types shared by every bridge.

// Diplomat needs the lifetimes of borrowed returns spelled out.
#[allow(clippy::needless_lifetimes)]
#[diplomat::bridge]
#[diplomat::abi_rename = "xex2_{0}"]
pub mod ffi {
	use diplomat_runtime::DiplomatWrite;
	use std::fmt::Write;

	/// The error of a failed call. Python raises it as the argument of an `Exception`;
	/// `str()` of either gives the message.
	#[diplomat::opaque]
	#[diplomat::attr(auto, error)]
	pub struct Error(pub(crate) String);

	impl Error {
		#[diplomat::attr(auto, stringifier)]
		pub fn message(&self, out: &mut DiplomatWrite) {
			let _ = out.write_str(&self.0);
		}
	}

	/// An owned byte buffer. `bytes(buffer)` copies it into a Python `bytes`.
	#[diplomat::opaque]
	#[diplomat::attr(
		nanobind,
		custom_extra_code(
			location = "init_block",
			source = "opaque.def(\"__bytes__\", [](const xex2::Bytes& self) { auto data = self._as_slice(); return nb::bytes(data.data(), data.size()); });\nopaque.def(\"__len__\", [](const xex2::Bytes& self) { return self._as_slice().size(); });"
		)
	)]
	pub struct Bytes(pub(crate) Vec<u8>);

	impl Bytes {
		/// The bytes, borrowed. Python reads them through `bytes()` instead.
		#[diplomat::attr(nanobind, rename = "_as_slice")]
		pub fn as_slice<'a>(&'a self) -> &'a [u8] {
			&self.0
		}
	}
}

use std::fmt::Display;

impl ffi::Error {
	pub(crate) fn boxed(error: impl Display) -> Box<Self> {
		Box::new(Self(error.to_string()))
	}

	/// The messages of a report and of its causes, outermost first. The `Display` of a report
	/// draws a tree with source locations instead.
	pub(crate) fn report<C: ?Sized>(report: rootcause::Report<C>) -> Box<Self> {
		let messages: Vec<String> =
			report.iter_reports().map(|report| report.format_current_context().to_string()).collect();
		Box::new(Self(messages.join(": ")))
	}
}

impl ffi::Bytes {
	pub(crate) fn boxed(bytes: impl Into<Vec<u8>>) -> Box<Self> {
		Box::new(Self(bytes.into()))
	}
}
