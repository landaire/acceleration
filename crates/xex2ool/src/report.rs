use std::fmt::Write as _;

use tabled::builder::Builder;
use tabled::settings::Style;

/// A table cell: one or more lines, each an item such as a decoded flag name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell(Vec<String>);

impl Cell {
	pub fn lines(lines: Vec<String>) -> Self {
		Self(lines)
	}
}

impl From<String> for Cell {
	fn from(text: String) -> Self {
		Self(vec![text])
	}
}

impl From<&str> for Cell {
	fn from(text: &str) -> Self {
		Self(vec![text.to_owned()])
	}
}

/// A titled table. A table without headers lists one field per row.
#[derive(Debug)]
pub struct Section {
	pub title: String,
	pub headers: Option<Vec<&'static str>>,
	pub rows: Vec<Vec<Cell>>,
}

impl Section {
	pub fn fields(title: impl Into<String>) -> Self {
		Self { title: title.into(), headers: None, rows: Vec::new() }
	}

	pub fn table(title: impl Into<String>, headers: Vec<&'static str>) -> Self {
		Self { title: title.into(), headers: Some(headers), rows: Vec::new() }
	}

	pub fn push(&mut self, row: Vec<Cell>) {
		self.rows.push(row);
	}

	/// Appends a field row of a table without headers.
	pub fn field(&mut self, name: &str, value: impl Into<Cell>) {
		self.rows.push(vec![Cell::from(name), value.into()]);
	}
}

/// Command output that renders as text tables or Markdown.
#[derive(Debug, Default)]
pub struct Report {
	pub sections: Vec<Section>,
}

impl Report {
	/// Appends the sections of `other`, each title prefixed with `prefix`.
	pub fn append_titled(&mut self, prefix: &str, other: Report) {
		self.sections.extend(other.sections.into_iter().map(|mut section| {
			section.title = format!("{prefix}: {}", section.title);
			section
		}));
	}

	pub fn to_text(&self) -> String {
		let mut out = String::new();
		for (index, section) in self.sections.iter().enumerate() {
			let mut builder = Builder::default();
			if let Some(headers) = &section.headers {
				builder.push_record(headers.iter().copied());
			}
			for row in &section.rows {
				builder.push_record(row.iter().map(|cell| cell.0.join("\n")));
			}

			let mut table = builder.build();
			table.with(Style::rounded());

			let separator = if index == 0 { "" } else { "\n" };
			writeln!(out, "{separator}{}\n{table}", section.title).expect("writing to a String succeeds");
		}

		out
	}

	/// Renders each section as a heading and a table. Every line of a cell is escaped and the
	/// lines are joined with `<br>`, so no cell content can end a row or a cell or form
	/// Markdown or HTML syntax.
	pub fn to_markdown(&self) -> String {
		let mut out = String::new();
		for section in &self.sections {
			let headers = section.headers.clone().unwrap_or_else(|| vec!["Field", "Value"]);
			let rule: Vec<_> = headers.iter().map(|_| "---").collect();

			let mut lines = vec![format!("## {}", escape_markdown(&section.title)), String::new()];
			lines.push(format!(
				"| {} |",
				headers.iter().map(|header| escape_markdown(header)).collect::<Vec<_>>().join(" | ")
			));
			lines.push(format!("| {} |", rule.join(" | ")));
			for row in &section.rows {
				let cells: Vec<_> = row
					.iter()
					.map(|cell| cell.0.iter().map(|line| escape_markdown(line)).collect::<Vec<_>>().join("<br>"))
					.collect();
				lines.push(format!("| {} |", cells.join(" | ")));
			}

			for line in lines {
				writeln!(out, "{line}").expect("writing to a String succeeds");
			}
			out.push('\n');
		}

		out
	}
}

/// Escapes text for a Markdown table cell or heading. Every ASCII punctuation character and line
/// break becomes a numeric character reference, so the text renders literally: it cannot end its
/// cell or form links, images, autolinks, code spans, emphasis, or HTML.
pub(crate) fn escape_markdown(text: &str) -> String {
	let mut out = String::with_capacity(text.len());
	for character in text.chars() {
		if character.is_ascii_punctuation() || character == '\n' || character == '\r' {
			out.push_str(&format!("&#{};", u32::from(character)));
		} else {
			out.push(character);
		}
	}

	out
}

#[cfg(test)]
mod tests {
	use super::*;

	fn sample() -> Report {
		let mut fields = Section::fields("Module Info");
		fields.field("Flags", Cell::lines(vec!["0x00000001".into(), "TITLE".into()]));
		fields.field("Path", "a|b\\c\nd<e>&");

		let mut table = Section::table("Resources", vec!["name", "size"]);
		table.push(vec![Cell::from("x|y"), Cell::from("0x10")]);

		Report { sections: vec![fields, table] }
	}

	#[test]
	fn markdown_escapes_cells() {
		assert_eq!(
			sample().to_markdown(),
			"## Module Info\n\n| Field | Value |\n| --- | --- |\n| Flags | 0x00000001<br>TITLE |\n| Path | a&#124;b&#92;c&#10;d&#60;e&#62;&#38; |\n\n## Resources\n\n| name | size |\n| --- | --- |\n| x&#124;y | 0x10 |\n\n"
		);
	}

	#[test]
	fn markdown_syntax_renders_literally() {
		let cases = [
			("![x](http://h/i.png)", "&#33;&#91;x&#93;&#40;http&#58;&#47;&#47;h&#47;i&#46;png&#41;"),
			("[x](http://h)", "&#91;x&#93;&#40;http&#58;&#47;&#47;h&#41;"),
			("<http://h>", "&#60;http&#58;&#47;&#47;h&#62;"),
			("<img src=x>", "&#60;img src&#61;x&#62;"),
			("`code`", "&#96;code&#96;"),
			("*a* _b_ ~c~", "&#42;a&#42; &#95;b&#95; &#126;c&#126;"),
			("# + - {}", "&#35; &#43; &#45; &#123;&#125;"),
			("&amp;", "&#38;amp&#59;"),
			("caf\u{e9}", "caf\u{e9}"),
		];
		for (text, escaped) in cases {
			assert_eq!(escape_markdown(text), escaped, "{text}");
		}
	}

	#[test]
	fn text_lists_lines_in_cells() {
		let text = sample().to_text();

		assert!(text.starts_with("Module Info\n"));
		assert!(text.contains("\nResources\n"));
		assert!(text.contains("TITLE"));
	}
}
