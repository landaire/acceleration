//! Typed-text filtering for lists, trees and info views, and drawing the letters it matched.
//!
//! Text and query are folded the same way: ASCII letters are lowered, and everything that is not
//! an ASCII letter or digit is dropped and splits words. "bow patch" finds "Bow_patch".
//!
//! A text matches when the folded query is, in order of preference:
//! 1. a run in it (a run starting a word scores higher than one inside a word, and one starting
//!    the text higher still),
//! 2. letters each starting a word or following the one before ("arm op" finds "Armor Opacity"),
//! 3. letters in order, each word they fall in entered at its start but letters inside a word
//!    skipped freely ("shrnhst" finds "Scharnhorst"), scored down for every letter between them.
//!
//! The matched letters map back to byte ranges of the original text, which is what a row draws
//! marked with [`marked`].

use std::ops::Range;

use egui::Color32;
use egui::TextFormat;
use egui::Ui;
use egui::text::LayoutJob;

use crate::theme;

/// A query as typed, folded once for scoring many texts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterQuery {
	folded: Box<[u8]>,
}

/// The folded texts of a long list in one buffer, so that a list of hundreds of thousands of rows
/// is folded once and costs no allocation a row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterKeyTable {
	letters: Vec<Letter>,
	/// Where each row's letters end in `letters`.
	ends: Vec<usize>,
}

/// How well a text matched a query; higher is better.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MatchScore(u32);

/// A folded letter: a lowered ASCII letter or digit, with the top bit set when it starts a word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Letter(u8);

/// Which folded letters of a text a query took.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Alignment {
	Run { start: usize, len: usize },
	Letters(Vec<usize>),
}

/// A text folded with where each folded letter came from.
struct Folded {
	letters: Vec<Letter>,
	origins: Vec<Range<usize>>,
}

impl FilterQuery {
	pub fn new(query: &str) -> Self {
		let mut folded = Vec::with_capacity(query.len());
		fold(query, |byte, _word_start, _origin| folded.push(byte));

		Self { folded: folded.into_boxed_slice() }
	}

	/// Whether the query holds a letter or a digit. Without one it keeps every text and marks
	/// nothing.
	pub fn is_active(&self) -> bool {
		!self.folded.is_empty()
	}

	/// The score of `text`, folding it now, or `None` when it does not match.
	pub fn score(&self, text: &str) -> Option<MatchScore> {
		let folded = Folded::new(text);

		align(&self.folded, &folded.letters).map(|(score, _)| score)
	}

	/// The score of row `index` of `table`, as [`Self::score`] scores its text. Panics past the
	/// table's last row.
	pub fn score_at(&self, table: &FilterKeyTable, index: usize) -> Option<MatchScore> {
		align(&self.folded, table.letters(index)).map(|(score, _)| score)
	}

	/// Whether `text` matches, folding it now.
	pub fn keeps(&self, text: &str) -> bool {
		!self.is_active() || self.score(text).is_some()
	}

	/// The byte ranges of `text` the query matched, merged where they touch. Letters matched one
	/// after the other are marked as one range with the spaces or punctuation between them. Empty
	/// for an inactive query; `None` when `text` does not match.
	pub fn ranges(&self, text: &str) -> Option<Vec<Range<usize>>> {
		if !self.is_active() {
			return Some(Vec::new());
		}

		let folded = Folded::new(text);
		let (_, alignment) = align(&self.folded, &folded.letters)?;
		let positions: Vec<usize> = match alignment {
			Alignment::Run { start, len } => (start..start + len).collect(),
			Alignment::Letters(letters) => letters,
		};

		let mut ranges: Vec<Range<usize>> = Vec::new();
		let mut previous_position: Option<usize> = None;
		for position in positions {
			let matched = folded.origins[position].clone();
			let follows = previous_position.is_some_and(|previous| previous + 1 == position);
			match ranges.last_mut() {
				Some(previous) if follows || previous.end >= matched.start => {
					previous.end = previous.end.max(matched.end);
				}
				_ => ranges.push(matched),
			}
			previous_position = Some(position);
		}

		Some(ranges)
	}
}

impl FilterKeyTable {
	/// Folds `text` as the next row's key.
	pub fn push(&mut self, text: &str) {
		fold(text, |byte, word_start, _origin| self.letters.push(Letter::new(byte, word_start)));
		self.ends.push(self.letters.len());
	}

	pub fn len(&self) -> usize {
		self.ends.len()
	}

	pub fn clear(&mut self) {
		self.letters.clear();
		self.ends.clear();
	}

	/// The folded letters of row `index`. Panics past the last row, as slice indexing does.
	fn letters(&self, index: usize) -> &[Letter] {
		let start = index.checked_sub(1).map_or(0, |previous| self.ends[previous]);
		&self.letters[start..self.ends[index]]
	}
}

/// The background a matched range is drawn on.
pub fn mark_color(ui: &Ui) -> Color32 {
	let colors = theme::colors(ui);
	if ui.visuals().dark_mode { colors.warn.gamma_multiply(0.35) } else { colors.warn.gamma_multiply(0.25) }
}

/// `text` in the body font and text color, with `ranges` drawn on the mark color.
pub fn marked(ui: &Ui, text: &str, ranges: &[Range<usize>]) -> LayoutJob {
	let format = TextFormat::simple(egui::TextStyle::Body.resolve(ui.style()), ui.visuals().text_color());

	marked_with(text, ranges, format, mark_color(ui))
}

/// `text` in `format`, with `ranges` drawn on `mark`. `ranges` are byte ranges on character
/// boundaries, ascending and apart, as [`FilterQuery::ranges`] returns them; a range that does
/// not fit is drawn unmarked.
pub fn marked_with(text: &str, ranges: &[Range<usize>], format: TextFormat, mark: Color32) -> LayoutJob {
	let mut job = LayoutJob::default();
	let marked_format = TextFormat { background: mark, ..format.clone() };
	for (range, is_marked) in pieces(text, ranges) {
		let format = if is_marked { marked_format.clone() } else { format.clone() };
		job.append(&text[range], 0.0, format);
	}

	job
}

/// `text` cut at the edges of `ranges`, each piece with whether it is marked.
fn pieces(text: &str, ranges: &[Range<usize>]) -> Vec<(Range<usize>, bool)> {
	let mut pieces = Vec::with_capacity(ranges.len() * 2 + 1);
	let mut at = 0;
	for range in ranges {
		let fits = at <= range.start
			&& range.start < range.end
			&& range.end <= text.len()
			&& text.is_char_boundary(range.start)
			&& text.is_char_boundary(range.end);
		if !fits {
			continue;
		}
		if at < range.start {
			pieces.push((at..range.start, false));
		}
		pieces.push((range.clone(), true));
		at = range.end;
	}
	if at < text.len() {
		pieces.push((at..text.len(), false));
	}

	pieces
}

impl Letter {
	const WORD_START: u8 = 0x80;

	fn new(byte: u8, word_start: bool) -> Self {
		Self(if word_start { byte | Self::WORD_START } else { byte })
	}

	fn byte(self) -> u8 {
		self.0 & !Self::WORD_START
	}

	fn starts_word(self) -> bool {
		self.0 & Self::WORD_START != 0
	}
}

impl Folded {
	fn new(text: &str) -> Self {
		let mut folded = Self { letters: Vec::new(), origins: Vec::new() };
		fold(text, |byte, word_start, origin| {
			folded.letters.push(Letter::new(byte, word_start));
			folded.origins.push(origin);
		});

		folded
	}
}

/// Feeds `emit` each folded letter of `text`: the lowered ASCII letter or digit, whether it starts
/// a word, and the byte range of the character it came from. Other characters split words and are
/// dropped.
fn fold(text: &str, mut emit: impl FnMut(u8, bool, Range<usize>)) {
	let mut previous_alphanumeric = false;
	let mut previous_alphabetic = false;
	let mut previous_lowercase = false;
	for (start, byte) in text.bytes().enumerate() {
		if !byte.is_ascii_alphanumeric() {
			previous_alphanumeric = false;
			previous_alphabetic = false;
			// A non-ASCII character is several bytes, none of them ASCII, so it splits words once.
			previous_lowercase = false;
			continue;
		}

		// "MidFront" starts a word at the capital F, and "Bow2" at the 2.
		let camel = previous_lowercase && byte.is_ascii_uppercase();
		let word_start = !previous_alphanumeric || camel || (byte.is_ascii_digit() && previous_alphabetic);
		emit(byte.to_ascii_lowercase(), word_start, start..start + 1);
		previous_alphanumeric = true;
		previous_alphabetic = byte.is_ascii_alphabetic();
		previous_lowercase = byte.is_ascii_lowercase();
	}
}

/// The best placement of `query` in `text`, both folded, and its score.
fn align(query: &[u8], text: &[Letter]) -> Option<(MatchScore, Alignment)> {
	const RUN: u32 = 3_000_000;
	const ANCHORED: u32 = 2_000_000;
	const SCATTERED: u32 = 1_000_000;

	if query.is_empty() {
		return Some((MatchScore(0), Alignment::Letters(Vec::new())));
	}

	if query.len() > text.len() {
		return None;
	}

	let runs = text
		.windows(query.len())
		.enumerate()
		.filter(|(_, window)| window.iter().zip(query).all(|(letter, &byte)| letter.byte() == byte))
		.map(|(start, _)| start);
	let mut first_run = None;
	let mut word_run = None;
	for start in runs {
		first_run.get_or_insert(start);
		if text[start].starts_word() {
			word_run = Some(start);
			break;
		}
	}
	if let Some(start) = word_run.or(first_run) {
		let mut bonus = 0;
		if start == 0 && query.len() == text.len() {
			bonus += 400_000;
		}
		if start == 0 {
			bonus += 200_000;
		} else if text[start].starts_word() {
			bonus += 100_000;
		}
		// No term for the text's length: equal matches keep the list's own order.
		let score = RUN + bonus - capped(start, 255) * 256;
		return Some((MatchScore(score), Alignment::Run { start, len: query.len() }));
	}

	if !in_order(query, text) {
		return None;
	}

	let cells = query.len() * text.len();
	if let Some(letters) = with_fits(cells, |fits| anchored(query, text, fits)) {
		let runs = run_count(&letters);
		let score = ANCHORED + 500_000 - capped(runs, 99) * 2_000 - capped(letters[0], 255) * 4;
		return Some((MatchScore(score), Alignment::Letters(letters)));
	}

	let letters = with_fits(cells, |fits| word_local(query, text, fits))?;
	let gaps = letters[letters.len() - 1] + 1 - letters[0] - query.len();
	let word_starts = letters.iter().filter(|&&position| text[position].starts_word()).count();
	let score = SCATTERED + 500_000 + capped(word_starts, 50) * 5_000
		- capped(gaps, 200) * 1_000
		- capped(run_count(&letters), 99) * 2_000;

	Some((MatchScore(score), Alignment::Letters(letters)))
}

fn capped(value: usize, cap: u32) -> u32 {
	u32::try_from(value).map_or(cap, |value| value.min(cap))
}

/// How many separate runs `letters`, ascending positions, fall in.
fn run_count(letters: &[usize]) -> usize {
	1 + letters.windows(2).filter(|pair| pair[1] != pair[0] + 1).count()
}

/// Whether `query` is in `text` in order: the cheap test that turns away most texts before either
/// placement is tried.
fn in_order(query: &[u8], text: &[Letter]) -> bool {
	let mut wanted = query.iter().peekable();
	for letter in text {
		if wanted.next_if_eq(&&letter.byte()).is_some() && wanted.peek().is_none() {
			return true;
		}
	}

	false
}

/// Runs `body` on a placement table of `cells` cells, kept between calls so that scoring a long
/// list allocates it once per thread rather than once per row. The cells hold whatever the last
/// call left; `anchored` and `word_local` write every cell before reading it.
fn with_fits<R>(cells: usize, body: impl FnOnce(&mut [bool]) -> R) -> R {
	thread_local! {
		static FITS: std::cell::RefCell<Vec<bool>> = const { std::cell::RefCell::new(Vec::new()) };
	}

	FITS.with(|fits| {
		let mut fits = fits.borrow_mut();
		if fits.len() < cells {
			fits.resize(cells, false);
		}
		body(&mut fits[..cells])
	})
}

/// The leftmost positions in `text` that take `query` in order, each either on a word start or in
/// the same word as the one before it. Decided backward as [`anchored`] is.
fn word_local(query: &[u8], text: &[Letter], fits: &mut [bool]) -> Option<Vec<usize>> {
	let width = text.len();
	let at = |letter: usize, position: usize| letter * width + position;

	for (letter, &byte) in query.iter().enumerate().rev() {
		let next = letter + 1;
		// Whether a place past `position` fits the next letter, on a word start, or anywhere up
		// to the end of `position`'s word.
		let mut start_ahead = false;
		let mut word_ahead = false;
		for position in (0..width).rev() {
			let rest_fits = next == query.len() || start_ahead || word_ahead;
			fits[at(letter, position)] = text[position].byte() == byte && rest_fits;
			if next < query.len() {
				let next_fits = fits[at(next, position)];
				start_ahead |= text[position].starts_word() && next_fits;
				// Places left of a word start are in an earlier word.
				word_ahead = !text[position].starts_word() && (word_ahead || next_fits);
			}
		}
	}

	let mut picked = Vec::with_capacity(query.len());
	let mut previous: Option<usize> = None;
	for letter in 0..query.len() {
		let from = previous.map_or(0, |previous| previous + 1);
		let mut left_word = false;
		let position = (from..width).find(|&position| {
			left_word |= text[position].starts_word();
			let reachable = text[position].starts_word() || (previous.is_some() && !left_word);
			reachable && fits[at(letter, position)]
		})?;
		picked.push(position);
		previous = Some(position);
	}

	Some(picked)
}

/// The leftmost positions in `text` that take `query` in order, each on a word start or right
/// after the one before it.
///
/// Decided backward over every (letter, position) pair once, rather than by trying placements
/// forward and backing out of them, which costs time exponential in the query's length on texts
/// of many short words.
fn anchored(query: &[u8], text: &[Letter], fits: &mut [bool]) -> Option<Vec<usize>> {
	let width = text.len();
	let at = |letter: usize, position: usize| letter * width + position;

	// `fits[at(letter, position)]`: `query[letter..]` can be placed with `query[letter]` at
	// `position`. Every cell is written before it is read.
	for (letter, &byte) in query.iter().enumerate().rev() {
		let next = letter + 1;
		// Whether a word start past `position` fits the next letter.
		let mut start_ahead = false;
		for position in (0..width).rev() {
			let rest_fits =
				next == query.len() || start_ahead || (position + 1 < width && fits[at(next, position + 1)]);
			fits[at(letter, position)] = text[position].byte() == byte && rest_fits;
			if next < query.len() {
				start_ahead |= text[position].starts_word() && fits[at(next, position)];
			}
		}
	}

	let mut picked = Vec::with_capacity(query.len());
	let mut previous: Option<usize> = None;
	for letter in 0..query.len() {
		let from = previous.map_or(0, |previous| previous + 1);
		let position = (from..width).find(|&position| {
			let reachable = text[position].starts_word() || previous.is_some_and(|previous| previous + 1 == position);
			reachable && fits[at(letter, position)]
		})?;
		picked.push(position);
		previous = Some(position);
	}

	Some(picked)
}

#[cfg(test)]
#[expect(clippy::single_range_in_vec_init, reason = "expected match ranges are lists that often hold one range")]
mod tests {
	use super::*;

	fn score(query: &str, text: &str) -> Option<MatchScore> {
		FilterQuery::new(query).score(text)
	}

	fn ranges(query: &str, text: &str) -> Option<Vec<Range<usize>>> {
		FilterQuery::new(query).ranges(text)
	}

	#[test]
	fn spaces_punctuation_and_case_are_ignored() {
		assert!(score("bow patch", "Bow_patch").is_some());
		assert!(score("bow patch", "Bow_patch_MidFrontShape").is_some());
		assert!(score("Hai-Tun", "hai tun").is_some());
		assert!(score("TITLE ID", "Title ID").is_some());
	}

	#[test]
	fn a_query_without_letters_keeps_everything_unmarked() {
		let query = FilterQuery::new("  -_ ");
		assert!(!query.is_active());
		assert!(query.keeps("Roll"));
		assert_eq!(query.ranges("Roll"), Some(Vec::new()));
	}

	#[test]
	fn word_initial_letters_match() {
		assert!(score("arm op", "Armor Opacity").is_some());
		assert_eq!(ranges("arm op", "Armor Opacity"), Some(vec![0..3, 6..8]));
		assert_eq!(ranges("mfs", "Bow_patch_MidFrontShape"), Some(vec![10..11, 13..14, 18..19]));
	}

	#[test]
	fn letters_in_order_enter_each_word_at_its_start() {
		assert!(score("shrnhst", "Scharnhorst").is_some());
		assert_eq!(ranges("shrnhst", "Scharnhorst"), Some(vec![0..1, 2..3, 4..7, 9..11]));
		assert!(score("hwrk", "Hull Works").is_some());
		assert_eq!(score("rnhrst", "Scharnhorst"), None);
		assert_eq!(score("opac", "Bow_patch_MidFrontShape"), None);
		assert!(score("kv off", "Keyvault offset").is_some());
		assert_eq!(score("yamatox", "Yamato"), None);
		assert_eq!(score("otamay", "Yamato"), None);
	}

	#[test]
	fn a_run_marks_one_span_with_the_punctuation_inside_it() {
		assert_eq!(ranges("OPAC", "Armor Opacity"), Some(vec![6..10]));
		assert_eq!(ranges("bowpa", "Bow_patch"), Some(vec![0..6]));
		assert_eq!(ranges("bow patch", "Bow_patch"), Some(vec![0..9]));
		assert_eq!(ranges("raw xp", "Show Raw XP"), Some(vec![5..11]));
	}

	#[test]
	fn better_matches_score_higher() {
		assert!(score("rom", "Roma Exterior") > score("rom", "Chromed"));
		assert!(score("front", "MidFront") > score("front", "Affronted"));
		assert!(score("arm", "Armor") > score("arm", "Anti Rust Mesh"));
		assert!(score("arm op", "Armor Opacity") > score("arm op", "a ram oops"));
		assert!(score("Yamato", "Yamato") > score("Yamato", "Yamato Kai"));
	}

	#[test]
	fn non_ascii_characters_split_words_and_marks_stay_on_boundaries() {
		assert!(score("land", "Sm\u{e5}land") > score("land", "Smaland"));
		assert_eq!(ranges("land", "Sm\u{e5}land"), Some(vec![4..8]));
	}

	#[test]
	fn a_key_table_row_scores_as_its_text_does() {
		let texts = ["content/a.xml", "Default.xex", "", "gui/c.png"];
		let mut table = FilterKeyTable::default();
		for text in texts {
			table.push(text);
		}
		assert_eq!(table.len(), 4);

		for query in ["xml", "dx", "gc", "zzz", ""] {
			let query = FilterQuery::new(query);
			for (index, text) in texts.iter().enumerate() {
				assert_eq!(query.score_at(&table, index), query.score(text), "{query:?} on {text}");
			}
		}
	}

	#[test]
	fn a_query_that_almost_fits_many_short_words_is_refused_quickly() {
		let text = vec!["s"; 60].join(" ");
		let query = format!("{}x", "s".repeat(30));
		assert_eq!(ranges(&query, &text), None);
	}

	#[test]
	fn marks_split_the_text_into_pieces_and_drop_ranges_that_do_not_fit() {
		assert_eq!(pieces("Yamato", &[0..1, 2..4]), [(0..1, true), (1..2, false), (2..4, true), (4..6, false)]);
		assert_eq!(pieces("Yamato", &[]), [(0..6, false)]);
		assert_eq!(pieces("N\u{fc}rn", &[2..3, 3..4, 1..2, 9..10]), [(0..3, false), (3..4, true), (4..5, false)]);
	}
}
