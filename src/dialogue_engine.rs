use std::{
	cmp::{Ordering, Reverse},
	collections::{BinaryHeap, HashMap, HashSet, VecDeque},
	fs,
	path::{Path, PathBuf},
	sync::OnceLock,
	time::{Duration, Instant, SystemTime, UNIX_EPOCH}
};
use aho_corasick::AhoCorasick;
use fst::{IntoStreamer, Map as FstMap, MapBuilder, Streamer, automaton::Levenshtein};
use petgraph::{Direction, graphmap::DiGraphMap, visit::EdgeRef};
use rand::{
	RngExt, SeedableRng, TryRng,
	rngs::{ChaCha20Rng, SysRng}
};
use parking_lot::Mutex;
use serde::Deserialize;

const BEAST_TRIGGER_PROB: f64 = 0.98;
const BEAST_LEAK_PROB: f64 = 0.02;
const BEAST_HEAT_SPIKE: f32 = 0.75;
const BEAST_HEAT_DECAY: f32 = 0.65;
const BEAST_HEAT_CALM: f32 = 0.30;
const BEAST_HEAT_PROB_SCALE: f64 = 0.85;
const BEAST_HEAT_MAX_PROB: f64 = 0.95;

const BM25_K1: f32 = 1.2;
const BM25_B: f32 = 0.75;
const BM25_DELTA: f32 = 1.0;
const MAX_WALK_STEPS: usize = 50;
const MIN_REPLY_TOKENS: usize = 4;
const MIN_DOC_WORDS: usize = 2;
const WALK_ATTEMPTS: usize = 3;
const MAX_ANCHORS: usize = 4;
const MAX_QUERY_CHARS: usize = 8192;
const MAX_KEYWORDS: usize = 32;
const MAX_KEYWORD_CHARS: usize = 40;
const REPLY_CHAR_LIMIT: usize = 2000;
const SLOT: &str = "<chrname>";
const ANCHOR_COST_BOOST: f32 = 8.0;
const MSA_CROSSOVER_BOOST: f32 = 1.25;
const KN_DISCOUNT: f32 = 0.75;
const KN_SMOOTH: f32 = 0.25;
const NPMI_WINDOW: usize = 5;
const NPMI_MIN_PAIRS: u32 = 2;
const PAGERANK_DAMPING: f64 = 0.85;
const PAGERANK_ITERS: usize = 30;
const PAGERANK_EDGES: usize = 10;
const PATH_CEILING: usize = 8;
const KN_WALK_ATTEMPTS: usize = 2;
const MH_STEPS: usize = 4;
const LEV_MAX_DIST: u32 = 2;
const FST_MATCH_CAP: usize = 16;
const FLUENCY_COST_W: f32 = 0.75;
const FLUENCY_SALIENCE_W: f32 = 2.0;

const PROMPT_MIN_SCORE: f32 = 3.2;
const PROMPT_SINGLE_TERM_MIN: f32 = 4.2;
const BM25_TOP_K: usize = 5;
const BM25_TOP_SCORE_RATIO: f32 = 0.65;
const SCENE_CONTINUITY_WINDOW: u32 = 6;
const SCENE_CONTINUITY_BOOST: f32 = 1.30;

const STANDARD_CTX_MAX_CHARS: usize = 2000;
const STANDARD_CTX_MAX_MSGS: usize = 8;
const SUPPORTER_CTX_MAX_CHARS: usize = 4000;
const SUPPORTER_CTX_MAX_MSGS: usize = 16;
const CONTEXT_RECENCY_DECAY: f32 = 0.35;
const CONTEXT_COOL_SECS: u64 = 300;
const CONTEXT_IDLE_SECS: u64 = 900;
const RECENT_HISTORY_CAP: usize = 24;
const MAX_TRACKED_USERS: usize = 2048;

const TERMINAL_CHARS: [char; 9] = ['.', '!', '?', '\u{2026}', '\u{2015}', '\u{2014}', '\u{266a}', '\u{2661}', '~'];
const GLUE_PUNCT: [char; 3] = [',', ':', ';'];
const OPENERS: [char; 6] = ['(', '[', '{', '\u{300e}', '\u{300c}', '\u{201c}'];
const CLOSERS: [char; 6] = [')', ']', '}', '\u{300f}', '\u{300d}', '\u{201d}'];

const STOPWORDS: [&str; 139] = [
	"a", "an", "the", "and", "or", "but", "if", "then", "than", "so",
	"because", "of", "to", "in", "on", "at", "by", "for", "with", "about",
	"from", "into", "over", "under", "up", "down", "out", "off", "is", "are",
	"was", "were", "be", "been", "being", "am", "do", "does", "did", "have",
	"has", "had", "will", "would", "shall", "should", "can", "could", "may", "might",
	"must", "i", "me", "my", "mine", "you", "your", "yours", "he", "him",
	"his", "she", "her", "hers", "it", "its", "we", "us", "our", "ours",
	"they", "them", "their", "theirs", "this", "that", "these", "those", "there", "here",
	"what", "which", "who", "whom", "whose", "when", "where", "why", "how", "not",
	"no", "yes", "ok", "okay", "im", "ive", "id", "ill", "dont", "cant",
	"wont", "didnt", "doesnt", "isnt", "arent", "wasnt", "werent", "lets", "let", "please",
	"thanks", "thank", "hi", "hello", "hey", "yo", "hmm", "wow", "yeah", "yep",
	"nope", "uh", "um", "er", "ah", "oh", "well", "like", "just", "very",
	"really", "too", "also", "only", "again", "ever", "never", "always", "now"
];

const PROMPT_STOPWORDS: [&str; 118] = [
	"a", "an", "the", "and", "or", "but", "if", "then", "than", "so",
	"because", "of", "to", "in", "on", "at", "by", "for", "with", "about",
	"from", "into", "over", "under", "up", "down", "out", "off", "is", "are",
	"was", "were", "be", "been", "being", "am", "do", "does", "did", "have",
	"has", "had", "will", "would", "shall", "should", "can", "could", "may", "might",
	"must", "i", "me", "my", "mine", "you", "your", "yours", "he", "him",
	"his", "she", "her", "hers", "it", "its", "we", "us", "our", "ours",
	"they", "them", "their", "theirs", "this", "that", "these", "those", "there", "here",
	"what", "which", "who", "whom", "whose", "when", "where", "why", "how", "not",
	"im", "ive", "id", "ill", "dont", "cant", "wont", "didnt", "doesnt", "isnt",
	"arent", "wasnt", "werent", "lets", "let", "like", "just", "very", "really", "too",
	"also", "only", "some", "more", "all", "get", "got", "uh"
];

const TRIGGER_WORDS: [&str; 22] = [
	"race", "fast", "strong", "moon", "blood", "win", "devour", "beat", "rival", "fight", "hunt",
	"prey", "kill", "bite", "feast", "monster", "instinct", "ahaha", "awaken", "battle", "compete", "hungry"
];

const BEAST_LINE_WORDS: [&str; 24] = [
	"devour", "blood", "instinct", "ahaha", "moon", "monster", "madness", "hunger", "prey", "ferocious", "awaken", "beast",
	"hunt", "fang", "howl", "roar", "slaughter", "fight", "race", "rival", "kill", "bite", "feast", "strong"
];

const TIMID_LINE_WORDS: [&str; 19] = [
	"coffee", "tea", "library", "sweet", "fufu", "sorry", "quietly", "whisper", "shy", "timid", "modest", "gentle",
	"parasol", "umbrella", "candy", "cake", "smile", "blush", "embarrass"
];

#[derive(Deserialize)]
struct StoryTimeline {
	#[serde(default)]
	text_block_list: Vec<StoryTextBlock>,
}

#[derive(Deserialize)]
struct StoryTextBlock {
	#[serde(default)]
	name: Option<String>,
	#[serde(default)]
	text: String,
	#[serde(default)]
	choice_data_list: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PersonaState {
	Timid,
	Beast,
}

impl PersonaState {
	fn opposite(self) -> PersonaState {
		match self {
			PersonaState::Timid => PersonaState::Beast,
			PersonaState::Beast => PersonaState::Timid,
		}
	}
}

fn is_punct_char(c: char) -> bool {
	TERMINAL_CHARS.contains(&c) || GLUE_PUNCT.contains(&c) || OPENERS.contains(&c) || CLOSERS.contains(&c) || c == '"'
}

fn is_opener_char(c: char) -> bool {
	OPENERS.contains(&c)
}

fn opener_of(c: char) -> Option<char> {
	match c {
		')' => Some('('),
		']' => Some('['),
		'}' => Some('{'),
		'\u{300f}' => Some('\u{300e}'),
		'\u{300d}' => Some('\u{300c}'),
		'\u{201d}' => Some('\u{201c}'),
		_ => None,
	}
}

fn has_word_char(tok: &str) -> bool {
	tok.chars().any(|c| !is_punct_char(c))
}

fn is_punct_token(tok: &str) -> bool {
	!tok.is_empty() && tok.chars().all(is_punct_char)
}

fn is_terminal_token(tok: &str) -> bool {
	match tok.chars().next_back() {
		Some(c) => TERMINAL_CHARS.contains(&c) && tok.chars().all(is_punct_char),
		None => false,
	}
}

fn starts_valid_token(tok: &str) -> bool {
	match tok.chars().next() {
		Some(c) => {
			c.is_ascii_uppercase()
				|| (!c.is_ascii() && c.is_alphabetic())
				|| OPENERS.contains(&c)
				|| matches!(c, '"' | '\u{2026}' | '\u{2014}' | '\u{2015}')
		}
		None => false,
	}
}

fn is_balanced_text(text: &str) -> bool {
	let mut stack: Vec<char> = Vec::new();
	let mut quote = false;
	for c in text.chars() {
		if c == '"' {
			quote = !quote;
		} else if is_opener_char(c) {
			stack.push(c);
		} else if opener_of(c).is_some() && stack.pop() != opener_of(c) {
			return false;
		}
	}
	stack.is_empty() && !quote
}

fn count_alpha_words(text: &str) -> usize {
	let mut count = 0usize;
	for_each_word(text, &mut |w| {
		if w.chars().any(|c| c.is_alphabetic()) {
			count += 1;
		}
	});
	count
}

fn clean_story_text(raw: &str) -> String {
	let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
	collapsed.chars().filter(|c| !c.is_control()).collect()
}

fn clean_choice_prompt(raw: &str) -> String {
	let cleaned = clean_story_text(raw);
	let trimmed = cleaned.trim();
	if trimmed.starts_with('(') && trimmed.ends_with(')') && trimmed.len() >= 2 {
		trimmed[1..trimmed.len() - 1].trim().to_string()
	} else {
		trimmed.to_string()
	}
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
	text.chars().take(max_chars).collect()
}

fn collect_json_files(dir: &Path, out: &mut Vec<PathBuf>) {
	let entries = match fs::read_dir(dir) {
		Ok(entries) => entries,
		Err(e) => {
			eprintln!("Failed to read story directory {:?}: {}", dir, e);
			return;
		}
	};
	for entry in entries.flatten() {
		let path = entry.path();
		if path.is_dir() {
			collect_json_files(&path, out);
		} else if path.extension().and_then(|s| s.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("json")) {
			out.push(path);
		}
	}
}

fn tokenize_line(line: &str) -> Vec<String> {
	let mut out: Vec<String> = Vec::new();
	let mut buf = String::new();
	let mut buf_punct = false;
	for ch in line.chars() {
		if ch.is_whitespace() {
			if !buf.is_empty() {
				out.push(std::mem::take(&mut buf));
			}
			continue;
		}
		let punct = is_punct_char(ch);
		if !buf.is_empty() && punct != buf_punct {
			out.push(std::mem::take(&mut buf));
		}
		if buf.is_empty() {
			buf_punct = punct;
		}
		buf.push(ch);
	}
	if !buf.is_empty() {
		out.push(buf);
	}
	out
}

fn for_each_word(text: &str, f: &mut impl FnMut(&str)) {
	let mut start: Option<usize> = None;
	for (i, ch) in text.char_indices() {
		if ch.is_whitespace() || is_punct_char(ch) {
			if let Some(s) = start.take() {
				f(&text[s..i]);
			}
		} else if start.is_none() {
			start = Some(i);
		}
	}
	if let Some(s) = start {
		f(&text[s..]);
	}
}

fn scan_window(message: &str) -> &str {
	let mut end = MAX_QUERY_CHARS.min(message.len());
	while end > 0 && !message.is_char_boundary(end) {
		end -= 1;
	}
	&message[..end]
}

fn extends_oscillation(seq: &[u32], next: u32) -> bool {
	let n = seq.len();
	if n < 5 {
		return false;
	}
	seq[n - 5] == seq[n - 3] && seq[n - 3] == seq[n - 1] && seq[n - 4] == seq[n - 2] && seq[n - 2] == next
}

fn starts_with_glue(tok: &str) -> bool {
	tok.chars().next().is_some_and(|c| CLOSERS.contains(&c) || TERMINAL_CHARS.contains(&c) || GLUE_PUNCT.contains(&c) || c == '"')
}

fn ends_with_glue(tok: &str) -> bool {
	tok.chars().next_back().is_some_and(|c| OPENERS.contains(&c) || c == '"')
}

fn seal(text: String, user_name: &str) -> Option<String> {
	if text.is_empty() || text.chars().count() > REPLY_CHAR_LIMIT {
		return None;
	}
	if !text.contains(SLOT) {
		return Some(text);
	}
	let clean: String = user_name.chars().filter(|c| !c.is_control()).collect();
	let out = text.replace(SLOT, &clean);
	if out.is_empty() || out.chars().count() > REPLY_CHAR_LIMIT {
		return None;
	}
	Some(out)
}

fn bitset_words(len: usize) -> usize {
	len.div_ceil(64)
}

fn bit_get(bits: &[u64], id: u32) -> bool {
	let idx = id as usize;
	bits.get(idx >> 6).is_some_and(|w| (w >> (idx & 63)) & 1 == 1)
}

fn bit_set(bits: &mut [u64], id: u32) {
	let idx = id as usize;
	if idx < bits.len() << 6 {
		bits[idx >> 6] |= 1u64 << (idx & 63);
	}
}

fn extract_keywords_with_stops(message: &str, stops: &[&str]) -> Vec<String> {
	let scan = scan_window(message);
	let mut keywords: Vec<String> = Vec::new();
	for_each_word(scan, &mut |word| {
		if keywords.len() >= MAX_KEYWORDS {
			return;
		}
		let trimmed = word.trim_matches(|c: char| !c.is_alphanumeric());
		let char_count = trimmed.chars().count();
		if !(2..=MAX_KEYWORD_CHARS).contains(&char_count) {
			return;
		}
		if stops.iter().any(|s| trimmed.eq_ignore_ascii_case(s)) {
			return;
		}
		let low = trimmed.to_lowercase();
		if !keywords.contains(&low) {
			keywords.push(low);
		}
	});
	keywords
}

fn extract_keywords(message: &str) -> Vec<String> {
	extract_keywords_with_stops(message, &STOPWORDS)
}

fn extract_prompt_keywords(message: &str) -> Vec<String> {
	extract_keywords_with_stops(message, &PROMPT_STOPWORDS)
}

fn build_weighted_keywords(current_message: &str, history: &VecDeque<String>) -> Vec<(String, f32)> {
	let mut weights: HashMap<String, f32> = HashMap::new();
	for kw in extract_keywords(current_message) {
		weights.insert(kw, 1.0);
	}
	for (age, past_msg) in history.iter().rev().enumerate() {
		let decay = CONTEXT_RECENCY_DECAY.powi((age + 1) as i32);
		if decay < 0.08 {
			break;
		}
		for kw in extract_keywords(past_msg) {
			weights
				.entry(kw)
				.and_modify(|w| {
					if decay > *w {
						*w = decay;
					}
				})
				.or_insert(decay);
		}
	}
	let mut out: Vec<(String, f32)> = weights.into_iter().collect();
	out.sort_unstable_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
	out.truncate(MAX_KEYWORDS);
	out
}

fn is_recent(recent: &VecDeque<String>, candidate: &str) -> bool {
	recent.iter().any(|r| r == candidate)
}

fn scene_boost(last_scene: Option<(u32, u32)>, story_id: u32, block_idx: u32) -> f32 {
	match last_scene {
		Some((last_story, last_block)) if last_story == story_id && block_idx > last_block && block_idx <= last_block.saturating_add(SCENE_CONTINUITY_WINDOW) => {
			SCENE_CONTINUITY_BOOST
		}
		_ => 1.0,
	}
}

struct PersonaAutomaton {
	triggers: AhoCorasick,
	beast_words: AhoCorasick,
	timid_words: AhoCorasick,
}

fn build_automaton(patterns: &[&str]) -> AhoCorasick {
	aho_corasick::AhoCorasickBuilder::new()
		.ascii_case_insensitive(true)
		.build(patterns.iter().copied())
		.expect("static pattern list")
}

impl PersonaAutomaton {
	fn build() -> Self {
		Self {
			triggers: build_automaton(&TRIGGER_WORDS),
			beast_words: build_automaton(&BEAST_LINE_WORDS),
			timid_words: build_automaton(&TIMID_LINE_WORDS),
		}
	}

	fn word_prefix_hit(automaton: &AhoCorasick, word: &str) -> bool {
		automaton.find(word).is_some_and(|m| m.start() == 0)
	}

	fn has_trigger(&self, message: &str) -> bool {
		let mut hit = false;
		for_each_word(scan_window(message), &mut |word| {
			if !hit && Self::word_prefix_hit(&self.triggers, word) {
				hit = true;
			}
		});
		hit
	}

	fn has_timid_word(&self, message: &str) -> bool {
		let mut hit = false;
		for_each_word(scan_window(message), &mut |word| {
			if !hit && Self::word_prefix_hit(&self.timid_words, word) {
				hit = true;
			}
		});
		hit
	}

	fn classify_line(&self, line: &str) -> bool {
		let mut beast = 0u32;
		let mut timid = 0u32;
		for_each_word(line, &mut |word| {
			if Self::word_prefix_hit(&self.beast_words, word) {
				beast += 2;
			}
			if Self::word_prefix_hit(&self.timid_words, word) {
				timid += 1;
			}
		});
		beast > timid
	}
}

fn trigger_automaton() -> &'static PersonaAutomaton {
	static AUTOMATON: OnceLock<PersonaAutomaton> = OnceLock::new();
	AUTOMATON.get_or_init(PersonaAutomaton::build)
}

struct StoryLineRecord {
	text: String,
	story_id: u32,
	block_idx: u32,
}

struct RawPromptPair {
	prompt: String,
	reply: String,
	state: PersonaState,
	story_id: u32,
	block_idx: u32,
}

struct PromptPair {
	reply: String,
	state: PersonaState,
	story_id: u32,
	block_idx: u32,
	prompt_tokens: Vec<u32>,
}

struct PromptIndex {
	vocab: HashMap<String, u32>,
	pairs: Vec<PromptPair>,
	postings: HashMap<u32, Vec<u32>>,
	avg_len: f32,
}

impl PromptIndex {
	fn build(raw_pairs: &[RawPromptPair]) -> Self {
		let mut index = PromptIndex {
			vocab: HashMap::new(),
			pairs: Vec::with_capacity(raw_pairs.len()),
			postings: HashMap::new(),
			avg_len: 1.0,
		};

		for raw in raw_pairs {
			let kws = extract_prompt_keywords(&raw.prompt);
			if kws.is_empty() {
				continue;
			}
			let mut prompt_tokens = Vec::with_capacity(kws.len());
			for kw in kws {
				let next_id = index.vocab.len() as u32;
				let id = *index.vocab.entry(kw).or_insert(next_id);
				prompt_tokens.push(id);
			}
			let pair_idx = index.pairs.len() as u32;
			let mut seen = HashSet::new();
			for &tok_id in &prompt_tokens {
				if seen.insert(tok_id) {
					index.postings.entry(tok_id).or_default().push(pair_idx);
				}
			}
			index.pairs.push(PromptPair {
				reply: raw.reply.clone(),
				state: raw.state,
				story_id: raw.story_id,
				block_idx: raw.block_idx,
				prompt_tokens,
			});
		}

		if !index.pairs.is_empty() {
			let total: usize = index.pairs.iter().map(|p| p.prompt_tokens.len()).sum();
			index.avg_len = (total as f32 / index.pairs.len() as f32).max(1.0);
		}
		index
	}

	fn match_reply(
		&self,
		message: &str,
		desired_state: PersonaState,
		user_name: &str,
		recent: &VecDeque<String>,
		last_scene: Option<(u32, u32)>,
		rng: &mut ChaCha20Rng,
	) -> Option<(String, (u32, u32))> {
		if self.pairs.is_empty() {
			return None;
		}
		let kws = extract_prompt_keywords(message);
		if kws.is_empty() {
			return None;
		}

		let n = self.pairs.len() as f32;
		let mut scores: HashMap<u32, (f32, u32)> = HashMap::with_capacity(32);
		for kw in &kws {
			let tok_id = match self.vocab.get(kw) {
				Some(&id) => id,
				None => continue,
			};
			let posting = match self.postings.get(&tok_id) {
				Some(p) => p,
				None => continue,
			};
			let df = posting.len() as f32;
			let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
			for &pair_idx in posting {
				let pair = &self.pairs[pair_idx as usize];
				if desired_state == PersonaState::Beast && pair.state != PersonaState::Beast {
					continue;
				}
				let tf = pair.prompt_tokens.iter().filter(|&&t| t == tok_id).count() as f32;
				let sat = tf * (BM25_K1 + 1.0) / (tf + BM25_K1 * (1.0 - BM25_B + BM25_B * pair.prompt_tokens.len() as f32 / self.avg_len));
				let mut score = idf * (sat + BM25_DELTA);
				if pair.state == desired_state {
					score *= 1.15;
				}
				score *= scene_boost(last_scene, pair.story_id, pair.block_idx);
				let entry = scores.entry(pair_idx).or_insert((0.0, 0));
				entry.0 += score;
				entry.1 += 1;
			}
		}

		let multi_kw = kws.len() >= 2;
		let mut ranked: Vec<(u32, f32)> = scores
			.into_iter()
			.filter_map(|(idx, (s, hits))| {
				let passes = if multi_kw {
					(hits >= 2 && s >= PROMPT_MIN_SCORE) || s >= PROMPT_SINGLE_TERM_MIN
				} else {
					s >= PROMPT_MIN_SCORE
				};
				passes.then_some((idx, s))
			})
			.collect();
		if ranked.is_empty() {
			return None;
		}
		ranked.sort_unstable_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));

		let best = ranked[0].1;
		let floor = best * BM25_TOP_SCORE_RATIO;

		let mut fresh: Vec<(u32, f32)> = Vec::new();
		for &(idx, score) in ranked.iter().take(BM25_TOP_K * 2) {
			if score < floor {
				break;
			}
			let pair = &self.pairs[idx as usize];
			if !is_recent(recent, &pair.reply) {
				fresh.push((idx, score));
				if fresh.len() >= BM25_TOP_K {
					break;
				}
			}
		}

		if fresh.is_empty() {
			return None;
		}
		let total: f32 = fresh.iter().map(|&(_, s)| s).sum();
		let chosen_idx = sample_weighted(&fresh, total, rng);
		let chosen = &self.pairs[chosen_idx as usize];
		let text = seal(chosen.reply.clone(), user_name)?;
		Some((text, (chosen.story_id, chosen.block_idx)))
	}
}

struct DocEntry {
	text: String,
	tokens: Vec<u32>,
	story_id: u32,
	block_idx: u32,
}

struct PathCandidate {
	nodes: Vec<u32>,
	cost: f32,
	kn_logprob: f32,
	salience: u32,
	fluency: f32,
}

struct HeapEntry(f32, usize);

impl Eq for HeapEntry {}

impl PartialEq for HeapEntry {
	fn eq(&self, other: &Self) -> bool {
		self.0.total_cmp(&other.0) == Ordering::Equal && self.1 == other.1
	}
}

impl Ord for HeapEntry {
	fn cmp(&self, other: &Self) -> Ordering {
		self.0.total_cmp(&other.0).then(self.1.cmp(&other.1))
	}
}

impl PartialOrd for HeapEntry {
	fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
		Some(self.cmp(other))
	}
}

struct StateGraph {
	tokens: Vec<String>,
	surface: Vec<String>,
	low_vocab: HashMap<String, u32>,
	freq: Vec<u32>,
	fwd: DiGraphMap<u32, f32>,
	rev: DiGraphMap<u32, f32>,
	bi_count: HashMap<(u32, u32), u32>,
	tri_count: HashMap<(u32, u32, u32), u32>,
	tri_succ: HashMap<(u32, u32), u32>,
	succ_count: Vec<u32>,
	pred_count: Vec<u32>,
	total_bigram_types: u32,
	starts: Vec<u32>,
	start_bits: Vec<u64>,
	terminals: Vec<u32>,
	terminal_bits: Vec<u64>,
	docs: Vec<DocEntry>,
	plain_docs: Vec<u32>,
	postings: HashMap<u32, Vec<u32>>,
	avg_len: f32,
	cum_weights: Vec<f32>,
	plain_cum_weights: Vec<f32>,
	npmi: HashMap<u32, Vec<(u32, f32)>>,
	vocab_fst: FstMap<Vec<u8>>,
}

impl StateGraph {
	fn build(records: &[StoryLineRecord]) -> Self {
		let mut graph = StateGraph {
			tokens: Vec::new(),
			surface: Vec::new(),
			low_vocab: HashMap::new(),
			freq: Vec::new(),
			fwd: DiGraphMap::new(),
			rev: DiGraphMap::new(),
			bi_count: HashMap::new(),
			tri_count: HashMap::new(),
			tri_succ: HashMap::new(),
			succ_count: Vec::new(),
			pred_count: Vec::new(),
			total_bigram_types: 0,
			starts: Vec::new(),
			start_bits: Vec::new(),
			terminals: Vec::new(),
			terminal_bits: Vec::new(),
			docs: Vec::new(),
			plain_docs: Vec::new(),
			postings: HashMap::new(),
			avg_len: 1.0,
			cum_weights: Vec::new(),
			plain_cum_weights: Vec::new(),
			npmi: HashMap::new(),
			vocab_fst: MapBuilder::memory().into_map(),
		};
		let mut tok_lists: Vec<Vec<String>> = Vec::with_capacity(records.len());
		for rec in records {
			tok_lists.push(tokenize_line(&rec.text));
		}
		let mut seqs: Vec<Vec<u32>> = Vec::with_capacity(tok_lists.len());
		let mut casing_counts: HashMap<(u32, String), (u64, u64)> = HashMap::new();
		let mut terminal_seen: HashSet<u32> = HashSet::new();
		let mut start_candidates: HashSet<u32> = HashSet::new();
		for toks in &tok_lists {
			if toks.is_empty() {
				continue;
			}
			let mut seq: Vec<u32> = Vec::with_capacity(toks.len());
			for (pos, tok) in toks.iter().enumerate() {
				let low = tok.to_lowercase();
				let id = graph.intern(&low);
				graph.freq[id as usize] += 1;
				seq.push(id);
				let starts = u64::from(pos == 0 && starts_valid_token(tok));
				let entry = casing_counts.entry((id, tok.clone())).or_insert((0, 0));
				entry.0 += 1;
				entry.1 += starts;
			}
			for i in 0..seq.len() {
				if i + 1 < seq.len() {
					*graph.bi_count.entry((seq[i], seq[i + 1])).or_insert(0) += 1;
				}
				if i + 2 < seq.len() {
					*graph.tri_count.entry((seq[i], seq[i + 1], seq[i + 2])).or_insert(0) += 1;
				}
				if is_terminal_token(&graph.tokens[seq[i] as usize]) && terminal_seen.insert(seq[i]) {
					graph.terminals.push(seq[i]);
				}
			}
			if starts_valid_token(&toks[0]) {
				start_candidates.insert(seq[0]);
			}
			seqs.push(seq);
		}
		graph.terminals.sort_unstable();
		graph.terminal_bits = vec![0u64; bitset_words(graph.tokens.len())];
		for &id in &graph.terminals {
			bit_set(&mut graph.terminal_bits, id);
		}
		let mut bi_sent: HashMap<(u32, u32), u32> = HashMap::new();
		for seq in &seqs {
			let mut seen: HashSet<(u32, u32)> = HashSet::new();
			for i in 0..seq.len().saturating_sub(1) {
				if seen.insert((seq[i], seq[i + 1])) {
					*bi_sent.entry((seq[i], seq[i + 1])).or_insert(0) += 1;
				}
			}
		}
		for id in 0..graph.tokens.len() as u32 {
			graph.fwd.add_node(id);
			graph.rev.add_node(id);
		}
		let mut edge_keys: Vec<&(u32, u32)> = graph.bi_count.keys().collect();
		edge_keys.sort_unstable();
		for key in edge_keys {
			let (u, v) = *key;
			let count = graph.bi_count[key];
			let diversity = bi_sent.get(key).copied().unwrap_or(1);
			let boost = if diversity >= 2 { MSA_CROSSOVER_BOOST } else { 1.0 };
			let weight = (graph.freq[u as usize] + graph.freq[v as usize]) as f32 / (count as f32 * boost);
			graph.fwd.add_edge(u, v, weight);
			graph.rev.add_edge(v, u, weight);
		}
		graph.total_bigram_types = graph.bi_count.len() as u32;
		for id in 0..graph.tokens.len() as u32 {
			let succ = graph.fwd.neighbors_directed(id, Direction::Outgoing).count() as u32;
			let pred = graph.rev.neighbors_directed(id, Direction::Outgoing).count() as u32;
			graph.succ_count.push(succ);
			graph.pred_count.push(pred);
		}
		for key in graph.tri_count.keys() {
			*graph.tri_succ.entry((key.0, key.1)).or_insert(0) += 1;
		}
		let mut casings: Vec<((u64, u64), u32, String)> = casing_counts
			.into_iter()
			.map(|((id, casing), (count, starts))| ((count, starts), id, casing))
			.collect();
		casings.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(a.2.cmp(&b.2)));
		graph.surface = vec![String::new(); graph.tokens.len()];
		for ((_, _), id, casing) in casings {
			if graph.surface[id as usize].is_empty() {
				graph.surface[id as usize] = casing;
			}
		}
		graph.starts = start_candidates
			.into_iter()
			.filter(|&id| starts_valid_token(&graph.surface[id as usize]))
			.collect();
		graph.starts.sort_unstable();
		graph.start_bits = vec![0u64; bitset_words(graph.tokens.len())];
		for &id in &graph.starts {
			bit_set(&mut graph.start_bits, id);
		}
		for (rec, toks) in records.iter().zip(&tok_lists) {
			if toks.is_empty() || count_alpha_words(&rec.text) < MIN_DOC_WORDS {
				continue;
			}
			if !starts_valid_token(&toks[0]) || !is_terminal_token(toks.last().unwrap()) || !is_balanced_text(&rec.text) {
				continue;
			}
			let mut doc_tokens: Vec<u32> = Vec::with_capacity(toks.len());
			for tok in toks {
				if has_word_char(tok) {
					doc_tokens.push(graph.intern(&tok.to_lowercase()));
				}
			}
			let idx = graph.docs.len() as u32;
			if !rec.text.contains(SLOT) {
				graph.plain_docs.push(idx);
			}
			let mut seen: HashSet<u32> = HashSet::new();
			for &low_id in &doc_tokens {
				if seen.insert(low_id) {
					graph.postings.entry(low_id).or_default().push(idx);
				}
			}
			graph.docs.push(DocEntry {
				text: rec.text.clone(),
				tokens: doc_tokens,
				story_id: rec.story_id,
				block_idx: rec.block_idx,
			});
		}
		if !graph.docs.is_empty() {
			let total: usize = graph.docs.iter().map(|d| d.tokens.len()).sum();
			graph.avg_len = (total as f32 / graph.docs.len() as f32).max(1.0);
		}
		let centrality = graph.build_centrality();
		let mut acc = 0.0f32;
		graph.cum_weights = centrality.iter().map(|c| {
			acc += c;
			acc
		}).collect();
		let mut acc = 0.0f32;
		graph.plain_cum_weights = graph.plain_docs.iter().map(|&d| {
			acc += centrality[d as usize];
			acc
		}).collect();
		graph.npmi = build_npmi(&seqs, &graph.tokens);
		let mut fst_entries: Vec<(&str, u64)> = graph.low_vocab.iter().map(|(k, &v)| (k.as_str(), u64::from(v))).collect();
		fst_entries.sort_unstable();
		let mut builder = MapBuilder::memory();
		for (k, v) in fst_entries {
			builder.insert(k, v).expect("sorted keys");
		}
		graph.vocab_fst = builder.into_map();
		graph
	}

	fn intern(&mut self, low: &str) -> u32 {
		if let Some(&id) = self.low_vocab.get(low) {
			return id;
		}
		let id = self.tokens.len() as u32;
		self.tokens.push(low.to_string());
		self.freq.push(0);
		self.low_vocab.insert(low.to_string(), id);
		id
	}

	fn build_centrality(&self) -> Vec<f32> {
		let n = self.docs.len();
		if n == 0 {
			return Vec::new();
		}
		let mut overlap: Vec<Vec<(u32, u32)>> = vec![Vec::new(); n];
		for (low_id, posting) in &self.postings {
			if posting.len() < 2 {
				continue;
			}
			if STOPWORDS.iter().any(|s| *s == self.tokens[*low_id as usize]) {
				continue;
			}
			for i in 0..posting.len() {
				for j in 0..i {
					let a = posting[i];
					let b = posting[j];
					overlap[a as usize].push((b, 1));
					overlap[b as usize].push((a, 1));
				}
			}
		}
		let mut adjacency: Vec<Vec<(u32, f64)>> = Vec::with_capacity(n);
		for edges in &mut overlap {
			edges.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
			edges.truncate(PAGERANK_EDGES);
			let mut reduced: Vec<(u32, f64)> = Vec::with_capacity(edges.len());
			let mut idx = 0;
			while idx < edges.len() {
				let target = edges[idx].0;
				let mut total = 0u32;
				while idx < edges.len() && edges[idx].0 == target {
					total += edges[idx].1;
					idx += 1;
				}
				reduced.push((target, f64::from(total)));
			}
			adjacency.push(reduced);
		}
		let mut rank = vec![1.0 / n as f64; n];
		for _ in 0..PAGERANK_ITERS {
			let mut next = vec![(1.0 - PAGERANK_DAMPING) / n as f64; n];
			for (w, edges) in adjacency.iter().enumerate() {
				let out: f64 = edges.iter().map(|&(_, wt)| wt).sum();
				if out <= f64::EPSILON {
					continue;
				}
				for &(v, wt) in edges {
					next[v as usize] += PAGERANK_DAMPING * rank[w] * wt / out;
				}
			}
			let sum: f64 = next.iter().sum();
			if sum > 0.0 {
				for r in next.iter_mut() {
					*r /= sum;
				}
			}
			rank = next;
		}
		rank.into_iter().map(|r| r as f32).collect()
	}
}

fn build_npmi(seqs: &[Vec<u32>], tokens: &[String]) -> HashMap<u32, Vec<(u32, f32)>> {
	let mut pair_windows: HashMap<(u32, u32), u32> = HashMap::new();
	let mut token_windows: HashMap<u32, u32> = HashMap::new();
	let mut total_windows: u64 = 0;
	for seq in seqs {
		let word_seq: Vec<u32> = seq.iter().copied().filter(|&id| has_word_char(&tokens[id as usize])).collect();
		if word_seq.len() < 2 {
			continue;
		}
		let windows = if word_seq.len() >= NPMI_WINDOW { word_seq.len() - NPMI_WINDOW + 1 } else { 1 };
		for s in 0..windows {
			let end = (s + NPMI_WINDOW).min(word_seq.len());
			let mut uniq: Vec<u32> = Vec::with_capacity(NPMI_WINDOW);
			for &id in &word_seq[s..end] {
				if !uniq.contains(&id) {
					uniq.push(id);
				}
			}
			total_windows += 1;
			for &id in &uniq {
				*token_windows.entry(id).or_insert(0) += 1;
			}
			for i in 0..uniq.len() {
				for j in 0..i {
					let (a, b) = if uniq[i] < uniq[j] { (uniq[j], uniq[i]) } else { (uniq[i], uniq[j]) };
					*pair_windows.entry((a, b)).or_insert(0) += 1;
				}
			}
		}
	}
	let mut out: HashMap<u32, Vec<(u32, f32)>> = HashMap::new();
	if total_windows == 0 {
		return out;
	}
	let total = total_windows as f64;
	let mut scored: Vec<(u32, u32, f32)> = Vec::new();
	for ((a, b), count) in pair_windows {
		if count < NPMI_MIN_PAIRS {
			continue;
		}
		let pa = token_windows.get(&a).copied().unwrap_or(0) as f64 / total;
		let pb = token_windows.get(&b).copied().unwrap_or(0) as f64 / total;
		let pxy = f64::from(count) / total;
		if pxy <= 0.0 || pxy >= 1.0 || pa <= 0.0 || pb <= 0.0 {
			continue;
		}
		let pmi = (pxy / (pa * pb)).ln();
		let npmi = (pmi / (-pxy.ln())) as f32;
		if npmi.is_finite() {
			scored.push((a, b, npmi));
		}
	}
	scored.sort_unstable_by_key(|entry| (entry.0, entry.1));
	for (a, b, score) in scored {
		out.entry(a).or_default().push((b, score));
		out.entry(b).or_default().push((a, score));
	}
	out
}

impl StateGraph {
	fn bm25_plus_term(&self, doc: &DocEntry, low_id: u32, idf: f32) -> f32 {
		let tf = doc.tokens.iter().filter(|&&t| t == low_id).count() as f32;
		let sat = tf * (BM25_K1 + 1.0) / (tf + BM25_K1 * (1.0 - BM25_B + BM25_B * doc.tokens.len() as f32 / self.avg_len));
		idf * (sat + BM25_DELTA)
	}

	fn keyword_salience(&self, keywords: &[String]) -> Vec<f32> {
		let mut out = vec![0.0f32; keywords.len()];
		if self.docs.is_empty() {
			return out;
		}
		let n = self.docs.len() as f32;
		for (ki, kw) in keywords.iter().enumerate() {
			let low_id = match self.low_vocab.get(kw) {
				Some(&l) => l,
				None => continue,
			};
			let posting = match self.postings.get(&low_id) {
				Some(p) => p,
				None => continue,
			};
			let df = posting.len() as f32;
			let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
			let mut best = 0.0f32;
			for &di in posting {
				let score = self.bm25_plus_term(&self.docs[di as usize], low_id, idf);
				if score > best {
					best = score;
				}
			}
			out[ki] = best;
		}
		out
	}

	fn top_anchor_keywords(&self, keywords: &[String]) -> Vec<usize> {
		let salience = self.keyword_salience(keywords);
		let mut heap: BinaryHeap<Reverse<HeapEntry>> = BinaryHeap::with_capacity(MAX_ANCHORS + 1);
		for (i, s) in salience.iter().enumerate() {
			heap.push(Reverse(HeapEntry(*s, i)));
			if heap.len() > MAX_ANCHORS {
				heap.pop();
			}
		}
		let mut picked: Vec<usize> = heap.into_iter().map(|Reverse(e)| e.1).collect();
		picked.sort_unstable_by(|&a, &b| salience[b].partial_cmp(&salience[a]).unwrap_or(Ordering::Equal).then(a.cmp(&b)));
		picked
	}

	fn resolve_anchor(&self, kw: &str, seeds: &[u32]) -> Option<u32> {
		if self.tokens.is_empty() {
			return None;
		}
		if let Some(&id) = self.low_vocab.get(kw) {
			return Some(id);
		}
		if let Ok(lev) = Levenshtein::new(kw, LEV_MAX_DIST) {
			let mut stream = self.vocab_fst.search(&lev).into_stream();
			let mut best: Option<(u32, Reverse<u32>, u32)> = None;
			let mut seen = 0;
			while let Some((_, val)) = stream.next() {
				seen += 1;
				if seen > FST_MATCH_CAP {
					break;
				}
				let id = val as u32;
				if (id as usize) < self.freq.len() && has_word_char(&self.tokens[id as usize]) {
					let entry = (edit_distance(kw, &self.tokens[id as usize], LEV_MAX_DIST), Reverse(self.freq[id as usize]), id);
					if best.is_none_or(|b| entry < b) {
						best = Some(entry);
					}
				}
			}
			if let Some((_, _, id)) = best {
				return Some(id);
			}
		}
		if !seeds.is_empty() {
			let mut best: Option<(f32, u32)> = None;
			for &s in seeds {
				if let Some(list) = self.npmi.get(&s) {
					for &(other, score) in list {
						if has_word_char(&self.tokens[other as usize]) && best.is_none_or(|(bs, _)| score > bs) {
							best = Some((score, other));
						}
					}
				}
			}
			if let Some((_, id)) = best {
				return Some(id);
			}
		}
		for (i, _) in kw.char_indices().rev() {
			if i == kw.len() || kw[..i].chars().count() < 3 {
				continue;
			}
			if let Some(&id) = self.low_vocab.get(&kw[..i]) {
				if has_word_char(&self.tokens[id as usize]) {
					return Some(id);
				}
			}
		}
		None
	}

	fn p_cont(&self, w: u32) -> f32 {
		if self.total_bigram_types == 0 {
			return 0.0;
		}
		self.pred_count[w as usize].max(1) as f32 / self.total_bigram_types as f32
	}

	fn kn_bi(&self, v: u32, w: u32) -> f32 {
		let cvw = self.bi_count.get(&(v, w)).copied().unwrap_or(0) as f32;
		let fv = self.freq[v as usize].max(1) as f32;
		let base = (cvw - KN_DISCOUNT).max(0.0) / fv;
		let lambda = KN_DISCOUNT * self.succ_count[v as usize] as f32 / fv;
		base + lambda * self.p_cont(w)
	}

	fn kn_tri(&self, u: u32, v: u32, w: u32) -> f32 {
		let c2 = self.bi_count.get(&(u, v)).copied().unwrap_or(0);
		if c2 == 0 {
			return self.kn_bi(v, w);
		}
		let c3 = self.tri_count.get(&(u, v, w)).copied().unwrap_or(0) as f32;
		let lambda = KN_DISCOUNT * self.tri_succ.get(&(u, v)).copied().unwrap_or(0) as f32 / c2 as f32;
		(c3 - KN_DISCOUNT).max(0.0) / c2 as f32 + lambda * self.kn_bi(v, w)
	}

	fn kn_logprob(&self, seq: &[u32]) -> f32 {
		if seq.is_empty() {
			return 0.0;
		}
		let mut lp = 0.0f32;
		for i in 0..seq.len() {
			let p = if i >= 2 {
				self.kn_tri(seq[i - 2], seq[i - 1], seq[i])
			} else if i == 1 {
				self.kn_bi(seq[i - 1], seq[i])
			} else {
				self.p_cont(seq[0])
			};
			lp += p.max(1e-9).ln();
		}
		lp
	}

	fn path_cost(&self, nodes: &[u32]) -> f32 {
		let mut total = 0.0f32;
		for i in 1..nodes.len() {
			total += self.fwd.edge_weight(nodes[i - 1], nodes[i]).copied().unwrap_or(0.0);
		}
		total
	}

	fn is_terminal_id(&self, id: u32) -> bool {
		is_terminal_token(&self.tokens[id as usize])
	}

	fn salience_hits(&self, nodes: &[u32], automaton: &AhoCorasick) -> u32 {
		nodes.iter().filter(|id| automaton.find(&self.tokens[**id as usize]).is_some_and(|m| m.start() == 0)).count() as u32
	}
}

impl StateGraph {
	fn anchor_paths(&self, anchors: &[u32], budget: &mut usize) -> Vec<PathCandidate> {
		let mut out = Vec::new();
		if self.starts.is_empty() || self.terminals.is_empty() {
			return out;
		}
		let mut bits: Vec<u64> = vec![0u64; bitset_words(self.tokens.len())];
		for &a in anchors {
			bit_set(&mut bits, a);
		}
		for &a in anchors {
			if *budget < 2 {
				break;
			}
			*budget -= 2;
			if let Some(cand) = self.anchor_path(a, &bits) {
				out.push(cand);
			}
		}
		out
	}

	fn anchor_path(&self, anchor: u32, bits: &[u64]) -> Option<PathCandidate> {
		let start_bits = &self.start_bits;
		let left = petgraph::algo::dijkstra::with_dynamic_goal(
			&self.rev,
			anchor,
			|n: &u32| bit_get(start_bits, *n),
			|e| {
				let boost = if bit_get(bits, e.source()) || bit_get(bits, e.target()) { ANCHOR_COST_BOOST } else { 1.0 };
				*e.weight() / boost
			},
		);
		let starter = left.goal_node?;
		let term_bits = &self.terminal_bits;
		let right = petgraph::algo::dijkstra::with_dynamic_goal(
			&self.fwd,
			anchor,
			|n: &u32| bit_get(term_bits, *n),
			|e| {
				let boost = if bit_get(bits, e.source()) || bit_get(bits, e.target()) { ANCHOR_COST_BOOST } else { 1.0 };
				*e.weight() / boost
			},
		);
		let terminal = right.goal_node?;
		let mut nodes = self.reconstruct(&self.rev, |n| left.scores.get(&n).copied(), starter, anchor)?;
		let right_walk = self.reconstruct(&self.fwd, |n| right.scores.get(&n).copied(), terminal, anchor)?;
		nodes.extend(right_walk.into_iter().rev().skip(1));
		let cost_l = left.scores.get(&starter).copied().unwrap_or(0.0);
		let cost_r = right.scores.get(&terminal).copied().unwrap_or(0.0);
		Some(PathCandidate { nodes, cost: cost_l + cost_r, kn_logprob: 0.0, salience: 0, fluency: 0.0 })
	}

	fn reconstruct(&self, graph: &DiGraphMap<u32, f32>, score_of: impl Fn(u32) -> Option<f32>, goal: u32, source: u32) -> Option<Vec<u32>> {
		let mut path = Vec::with_capacity(16);
		path.push(goal);
		let mut cur = goal;
		let mut steps = 0usize;
		while cur != source {
			steps += 1;
			if steps > self.tokens.len() {
				return None;
			}
			let cur_score = score_of(cur)?;
			let mut best: Option<(f32, u32)> = None;
			for pred in graph.neighbors_directed(cur, Direction::Incoming) {
				if let Some(s) = score_of(pred) {
					if s < cur_score && best.is_none_or(|(bs, _)| s < bs) {
						best = Some((s, pred));
					}
				}
			}
			let (_, pred) = best?;
			path.push(pred);
			cur = pred;
		}
		Some(path)
	}

	fn kn_walk_left(&self, seq: &mut Vec<u32>, visited: &mut [u64], rng: &mut ChaCha20Rng) -> bool {
		for _ in 0..MAX_WALK_STEPS {
			let cur = *seq.last().unwrap();
			if bit_get(&self.start_bits, cur) {
				return true;
			}
			let right = if seq.len() >= 2 { seq[seq.len() - 2] } else { u32::MAX };
			let mut total = 0.0f32;
			let mut cands: Vec<(u32, f32)> = Vec::new();
			for pred in self.rev.neighbors_directed(cur, Direction::Outgoing) {
				if bit_get(visited, pred) || extends_oscillation(seq, pred) {
					continue;
				}
				let mut w = (self.bi_count.get(&(pred, cur)).copied().unwrap_or(0) as f32 - KN_DISCOUNT).max(0.0) + KN_SMOOTH * self.p_cont(pred);
				if right != u32::MAX {
					w += (self.tri_count.get(&(pred, cur, right)).copied().unwrap_or(0) as f32 - KN_DISCOUNT).max(0.0);
				}
				if w > 0.0 {
					total += w;
					cands.push((pred, w));
				}
			}
			if cands.is_empty() {
				return false;
			}
			let chosen = sample_weighted(&cands, total, rng);
			seq.push(chosen);
			bit_set(visited, chosen);
		}
		false
	}

	fn kn_walk_right(&self, seq: &mut Vec<u32>, visited: &mut [u64], rng: &mut ChaCha20Rng) -> bool {
		if self.is_terminal_id(*seq.last().unwrap()) {
			return true;
		}
		for _ in 0..MAX_WALK_STEPS {
			let cur = *seq.last().unwrap();
			let mut total = 0.0f32;
			let mut cands: Vec<(u32, f32)> = Vec::new();
			for next in self.fwd.neighbors_directed(cur, Direction::Outgoing) {
				if bit_get(visited, next) || extends_oscillation(seq, next) {
					continue;
				}
				let p = if seq.len() >= 2 {
					self.kn_tri(seq[seq.len() - 2], cur, next)
				} else {
					self.kn_bi(cur, next)
				};
				if p > 0.0 {
					total += p;
					cands.push((next, p));
				}
			}
			if cands.is_empty() {
				return self.close_with_terminal(seq, visited, rng);
			}
			let chosen = sample_weighted(&cands, total, rng);
			seq.push(chosen);
			bit_set(visited, chosen);
			if self.is_terminal_id(chosen) {
				return true;
			}
		}
		false
	}

	fn close_with_terminal(&self, seq: &mut Vec<u32>, visited: &mut [u64], rng: &mut ChaCha20Rng) -> bool {
		if seq.len() >= 2 && self.is_terminal_id(*seq.last().unwrap()) {
			return true;
		}
		if self.terminals.is_empty() {
			return false;
		}
		for _ in 0..4 {
			let t = self.terminals[rng.random_range(0..self.terminals.len())];
			if !bit_get(visited, t) {
				seq.push(t);
				bit_set(visited, t);
				return true;
			}
		}
		false
	}

	fn kn_walk_candidate(&self, anchors: &[u32], rng: &mut ChaCha20Rng) -> Option<PathCandidate> {
		let anchor = anchors[rng.random_range(0..anchors.len())];
		let mut left: Vec<u32> = vec![anchor];
		let mut right: Vec<u32> = vec![anchor];
		let mut visited: Vec<u64> = vec![0u64; bitset_words(self.tokens.len())];
		bit_set(&mut visited, anchor);
		if !self.kn_walk_left(&mut left, &mut visited, rng) {
			return None;
		}
		if !self.kn_walk_right(&mut right, &mut visited, rng) {
			return None;
		}
		let mut nodes: Vec<u32> = left.into_iter().rev().collect();
		nodes.extend(right.into_iter().skip(1));
		let cost = self.path_cost(&nodes);
		Some(PathCandidate { nodes, cost, kn_logprob: 0.0, salience: 0, fluency: 0.0 })
	}

	fn metropolis_hastings(cands: &[PathCandidate], rng: &mut ChaCha20Rng) -> usize {
		let mut cur = 0usize;
		for _ in 0..MH_STEPS {
			let prop = rng.random_range(0..cands.len());
			let diff = cands[prop].fluency - cands[cur].fluency;
			if diff >= 0.0 || rng.random_range(0.0f32..1.0) < diff.exp() {
				cur = prop;
			}
		}
		cur
	}

	fn finalize(&self, seq: &mut Vec<u32>, rng: &mut ChaCha20Rng) -> bool {
		if seq.is_empty() {
			return false;
		}
		for _ in 0..4 {
			let drop_set = self.delimiter_drops(seq);
			if drop_set.is_empty() {
				break;
			}
			let mut w = 0;
			for r in 0..seq.len() {
				if !drop_set.contains(&(r as u32)) {
					seq[w] = seq[r];
					w += 1;
				}
			}
			seq.truncate(w);
			if seq.is_empty() {
				return false;
			}
		}
		if !self.is_terminal_id(*seq.last().unwrap()) {
			if self.terminals.is_empty() {
				return false;
			}
			let t = self.terminals[rng.random_range(0..self.terminals.len())];
			seq.push(t);
		}
		starts_valid_token(&self.surface[seq[0] as usize]) && self.tokens_balanced(seq)
	}

	fn delimiter_drops(&self, seq: &[u32]) -> HashSet<u32> {
		let mut drop_set: HashSet<u32> = HashSet::new();
		let mut stack: Vec<(u32, char)> = Vec::new();
		let mut quote_tok: Option<u32> = None;
		for (i, &id) in seq.iter().enumerate() {
			for ch in self.surface[id as usize].chars() {
				if ch == '"' {
					if quote_tok.is_some() {
						quote_tok = None;
					} else {
						quote_tok = Some(i as u32);
					}
				} else if is_opener_char(ch) {
					stack.push((i as u32, ch));
				} else if let Some(opener) = opener_of(ch) {
					match stack.last() {
						Some(&(_, o)) if o == opener => {
							stack.pop();
						}
						_ => {
							drop_set.insert(i as u32);
						},
					}
				}
			}
		}
		for (i, _) in &stack {
			drop_set.insert(*i);
		}
		if let Some(q) = quote_tok {
			drop_set.insert(q);
		}
		drop_set
	}

	fn tokens_balanced(&self, seq: &[u32]) -> bool {
		let mut stack: Vec<char> = Vec::new();
		let mut quote = false;
		for &id in seq {
			for ch in self.surface[id as usize].chars() {
				if ch == '"' {
					quote = !quote;
				} else if is_opener_char(ch) {
					stack.push(ch);
				} else if opener_of(ch).is_some() && stack.pop() != opener_of(ch) {
					return false;
				}
			}
		}
		stack.is_empty() && !quote
	}

	fn render(&self, seq: &[u32]) -> String {
		let mut size = 1;
		for &id in seq {
			size += self.surface[id as usize].len() + 1;
		}
		let mut out = String::with_capacity(size);
		for (i, &id) in seq.iter().enumerate() {
			let tok = &self.surface[id as usize];
			if i > 0 {
				let prev = &self.surface[seq[i - 1] as usize];
				let glue = (starts_with_glue(tok) && !is_punct_token(prev)) || (ends_with_glue(prev) && !is_punct_token(tok));
				if !glue {
					out.push(' ');
				}
			}
			out.push_str(tok);
		}
		out
	}

	fn generate(&self, keywords: &[String], rng: &mut ChaCha20Rng, beast: bool, recent: &VecDeque<String>) -> Option<String> {
		if self.tokens.is_empty() || keywords.is_empty() || self.starts.is_empty() || self.terminals.is_empty() {
			return None;
		}
		let picked = self.top_anchor_keywords(keywords);
		let mut anchors: Vec<u32> = Vec::with_capacity(MAX_ANCHORS);
		for &i in &picked {
			if anchors.len() >= MAX_ANCHORS {
				break;
			}
			if let Some(id) = self.resolve_anchor(&keywords[i], &anchors) {
				if !anchors.contains(&id) {
					anchors.push(id);
				}
			}
		}
		if anchors.is_empty() {
			return None;
		}
		let mut budget = PATH_CEILING;
		let mut cands: Vec<PathCandidate> = self.anchor_paths(&anchors, &mut budget);
		for _ in 0..KN_WALK_ATTEMPTS {
			if let Some(cand) = self.kn_walk_candidate(&anchors, rng) {
				cands.push(cand);
			}
		}
		if cands.is_empty() {
			return None;
		}
		let automaton = trigger_automaton();
		let salient = if beast { &automaton.beast_words } else { &automaton.timid_words };
		for cand in &mut cands {
			cand.kn_logprob = self.kn_logprob(&cand.nodes);
			cand.salience = self.salience_hits(&cand.nodes, salient);
			cand.fluency = cand.kn_logprob / cand.nodes.len() as f32 - FLUENCY_COST_W * cand.cost / cand.nodes.len() as f32 + FLUENCY_SALIENCE_W * cand.salience as f32;
		}
		cands.sort_unstable_by(|a, b| b.fluency.partial_cmp(&a.fluency).unwrap_or(Ordering::Equal).then(a.nodes.len().cmp(&b.nodes.len())));
		let selected = Self::metropolis_hastings(&cands, rng);
		let mut tries: Vec<usize> = vec![selected];
		for i in 0..cands.len() {
			if i != selected {
				tries.push(i);
			}
		}
		for idx in tries {
			let mut nodes = std::mem::take(&mut cands[idx].nodes);
			if self.finalize(&mut nodes, rng) && nodes.len() >= MIN_REPLY_TOKENS {
				let rendered = self.render(&nodes);
				if !is_recent(recent, &rendered) {
					return Some(rendered);
				}
			}
		}
		None
	}

	fn bm25_plus_reply_weighted(
		&self,
		weighted_keywords: &[(String, f32)],
		user_name: &str,
		recent: &VecDeque<String>,
		last_scene: Option<(u32, u32)>,
		rng: &mut ChaCha20Rng,
	) -> Option<(String, (u32, u32))> {
		if weighted_keywords.is_empty() || self.docs.is_empty() {
			return None;
		}
		let n = self.docs.len() as f32;
		let mut scores: HashMap<u32, f32> = HashMap::with_capacity(64);
		for (kw, weight) in weighted_keywords {
			let low_id = match self.low_vocab.get(kw) {
				Some(&l) => l,
				None => continue,
			};
			let posting = match self.postings.get(&low_id) {
				Some(p) => p,
				None => continue,
			};
			let df = posting.len() as f32;
			let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
			for &doc_idx in posting {
				let doc = &self.docs[doc_idx as usize];
				let score = self.bm25_plus_term(doc, low_id, idf) * *weight * scene_boost(last_scene, doc.story_id, doc.block_idx);
				*scores.entry(doc_idx).or_insert(0.0) += score;
			}
		}
		if scores.is_empty() {
			return None;
		}
		let mut ranked: Vec<(u32, f32)> = scores.into_iter().collect();
		ranked.sort_unstable_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));

		let floor = ranked[0].1 * BM25_TOP_SCORE_RATIO;
		let mut fresh: Vec<(u32, f32)> = Vec::new();
		for &(doc_idx, score) in ranked.iter().take(BM25_TOP_K * 2) {
			if score < floor {
				break;
			}
			let text = &self.docs[doc_idx as usize].text;
			if !is_recent(recent, text) {
				fresh.push((doc_idx, score));
				if fresh.len() >= BM25_TOP_K {
					break;
				}
			}
		}

		if fresh.is_empty() {
			return None;
		}
		let total: f32 = fresh.iter().map(|&(_, s)| s).sum();
		let chosen_idx = sample_weighted(&fresh, total, rng);
		let doc = &self.docs[chosen_idx as usize];
		let text = seal(doc.text.clone(), user_name)?;
		Some((text, (doc.story_id, doc.block_idx)))
	}

	fn fst_fuzzy_reply(
		&self,
		keywords: &[String],
		user_name: &str,
		recent: &VecDeque<String>,
		last_scene: Option<(u32, u32)>,
		rng: &mut ChaCha20Rng,
	) -> Option<(String, (u32, u32))> {
		if keywords.is_empty() || self.docs.is_empty() {
			return None;
		}
		let mut seeds: Vec<u32> = Vec::with_capacity(MAX_ANCHORS);
		let mut resolved: Vec<(String, f32)> = Vec::new();
		for kw in keywords.iter().take(MAX_ANCHORS * 2) {
			if let Some(id) = self.resolve_anchor(kw, &seeds) {
				if !seeds.contains(&id) {
					seeds.push(id);
					let tok = &self.tokens[id as usize];
					if !STOPWORDS.contains(&tok.as_str()) {
						resolved.push((tok.clone(), 0.9));
					}
				}
			}
		}
		if resolved.is_empty() {
			return None;
		}
		self.bm25_plus_reply_weighted(&resolved, user_name, recent, last_scene, rng)
	}

	fn starter_reply(&self, rng: &mut ChaCha20Rng) -> Option<String> {
		if self.starts.is_empty() {
			return None;
		}
		for _ in 0..WALK_ATTEMPTS {
			let start = self.starts[rng.random_range(0..self.starts.len())];
			let mut seq: Vec<u32> = vec![start];
			let mut visited: Vec<u64> = vec![0u64; bitset_words(self.tokens.len())];
			bit_set(&mut visited, start);
			if self.kn_walk_right(&mut seq, &mut visited, rng) {
				let mut nodes = std::mem::take(&mut seq);
				if self.finalize(&mut nodes, rng) && nodes.len() >= MIN_REPLY_TOKENS {
					return Some(self.render(&nodes));
				}
			}
		}
		None
	}

	fn weighted_pick(cum: &[f32], rng: &mut ChaCha20Rng) -> Option<usize> {
		let total = cum.last().copied()?;
		if total <= 0.0 {
			return Some(rng.random_range(0..cum.len()));
		}
		let r = rng.random_range(0.0f32..total);
		Some(cum.partition_point(|c| *c < r).min(cum.len().saturating_sub(1)))
	}

	fn centrality_reply(&self, rng: &mut ChaCha20Rng, user_name: &str, recent: &VecDeque<String>) -> Option<(String, (u32, u32))> {
		if self.docs.is_empty() {
			return None;
		}
		for _ in 0..4 {
			let idx = Self::weighted_pick(&self.cum_weights, rng).unwrap_or(0);
			let doc = &self.docs[idx];
			if !is_recent(recent, &doc.text) {
				if let Some(out) = seal(doc.text.clone(), user_name) {
					return Some((out, (doc.story_id, doc.block_idx)));
				}
			}
		}
		let idx = Self::weighted_pick(&self.cum_weights, rng).unwrap_or(0);
		let doc = &self.docs[idx];
		if let Some(out) = seal(doc.text.clone(), user_name) {
			return Some((out, (doc.story_id, doc.block_idx)));
		}
		if self.plain_docs.is_empty() {
			return None;
		}
		let plain = Self::weighted_pick(&self.plain_cum_weights, rng).unwrap_or(0);
		let plain_doc = &self.docs[self.plain_docs[plain] as usize];
		let out = seal(plain_doc.text.clone(), user_name)?;
		Some((out, (plain_doc.story_id, plain_doc.block_idx)))
	}
}

fn sample_weighted(cands: &[(u32, f32)], total: f32, rng: &mut ChaCha20Rng) -> u32 {
	if total <= 0.0 {
		return cands[rng.random_range(0..cands.len())].0;
	}
	let mut pick = rng.random_range(0.0f32..total);
	let mut chosen = cands[cands.len() - 1].0;
	for (id, p) in cands {
		pick -= *p;
		if pick <= 0.0 {
			chosen = *id;
			break;
		}
	}
	chosen
}

fn edit_distance(a: &str, b: &str, cap: u32) -> u32 {
	let a: Vec<char> = a.chars().collect();
	let b: Vec<char> = b.chars().collect();
	if a.len().abs_diff(b.len()) > cap as usize {
		return cap + 1;
	}
	let mut prev: Vec<u32> = (0..=b.len() as u32).collect();
	let mut cur: Vec<u32> = vec![0; b.len() + 1];
	for i in 1..=a.len() {
		cur[0] = i as u32;
		let mut row_min = cur[0];
		for j in 1..=b.len() {
			let cost = u32::from(a[i - 1] != b[j - 1]);
			cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
			row_min = row_min.min(cur[j]);
		}
		if row_min > cap {
			return cap + 1;
		}
		prev.copy_from_slice(&cur);
	}
	prev[b.len()]
}

fn default_seed() -> u64 {
	let mut seed_bytes = [0u8; 8];
	if SysRng.try_fill_bytes(&mut seed_bytes).is_ok() {
		u64::from_le_bytes(seed_bytes)
	} else {
		SystemTime::now().duration_since(UNIX_EPOCH).map_or(0x9E37_79B9_7F4A_7C15, |d| d.as_nanos() as u64)
	}
}

struct UserContext {
	history: VecDeque<String>,
	total_chars: usize,
	recent_replies: VecDeque<String>,
	beast_heat: f32,
	last_scene: Option<(u32, u32)>,
	last_active: Instant,
}

impl UserContext {
	fn new(now: Instant) -> Self {
		Self {
			history: VecDeque::new(),
			total_chars: 0,
			recent_replies: VecDeque::with_capacity(RECENT_HISTORY_CAP),
			beast_heat: 0.0,
			last_scene: None,
			last_active: now,
		}
	}

	fn apply_idle_decay(&mut self, now: Instant) {
		let elapsed = now.saturating_duration_since(self.last_active);
		if elapsed >= Duration::from_secs(CONTEXT_IDLE_SECS) {
			self.history.clear();
			self.total_chars = 0;
			self.beast_heat = 0.0;
			self.last_scene = None;
		} else if elapsed >= Duration::from_secs(CONTEXT_COOL_SECS) {
			self.beast_heat *= 0.5;
		}
	}

	fn push_message(&mut self, message: &str, is_supporter: bool, now: Instant) {
		let (max_msgs, max_chars) = if is_supporter {
			(SUPPORTER_CTX_MAX_MSGS, SUPPORTER_CTX_MAX_CHARS)
		} else {
			(STANDARD_CTX_MAX_MSGS, STANDARD_CTX_MAX_CHARS)
		};

		let cleaned = clean_story_text(message);
		if !cleaned.is_empty() {
			let entry = truncate_chars(&cleaned, max_chars);
			let entry_chars = entry.chars().count();
			self.history.push_back(entry);
			self.total_chars += entry_chars;
		}

		while self.history.len() > max_msgs || (self.total_chars > max_chars && self.history.len() > 1) {
			if let Some(oldest) = self.history.pop_front() {
				self.total_chars = self.total_chars.saturating_sub(oldest.chars().count());
			}
		}
		self.last_active = now;
	}

	fn record_reply(&mut self, reply: &str, scene: Option<(u32, u32)>) {
		if !reply.is_empty() {
			if self.recent_replies.len() >= RECENT_HISTORY_CAP {
				self.recent_replies.pop_front();
			}
			self.recent_replies.push_back(reply.to_string());
		}
		if scene.is_some() {
			self.last_scene = scene;
		}
	}
}

struct EngineRuntime {
	rng: ChaCha20Rng,
	users: HashMap<u64, UserContext>,
}

impl EngineRuntime {
	fn prune_if_needed(&mut self, now: Instant) {
		if self.users.len() > MAX_TRACKED_USERS {
			let cutoff = Duration::from_secs(CONTEXT_IDLE_SECS);
			self.users.retain(|_, ctx| now.saturating_duration_since(ctx.last_active) < cutoff);
		}
	}
}

pub struct DialogueEngine {
	timid: StateGraph,
	beast: StateGraph,
	prompts: PromptIndex,
	runtime: Mutex<EngineRuntime>,
}

impl DialogueEngine {
	#[allow(dead_code)]
	pub fn new(corpus: &str) -> Self {
		Self::with_seed(corpus, default_seed())
	}

	#[allow(dead_code)]
	pub fn with_seed(corpus: &str, seed: u64) -> Self {
		let mut timid_lines: Vec<StoryLineRecord> = Vec::new();
		let mut beast_lines: Vec<StoryLineRecord> = Vec::new();
		for (idx, line) in corpus.lines().enumerate() {
			let clean = clean_story_text(line);
			if clean.is_empty() || clean.contains("<itemname>") {
				continue;
			}
			let rec = StoryLineRecord {
				text: clean,
				story_id: 0,
				block_idx: idx as u32,
			};
			if trigger_automaton().classify_line(&rec.text) {
				beast_lines.push(rec);
			} else {
				timid_lines.push(rec);
			}
		}
		Self {
			timid: StateGraph::build(&timid_lines),
			beast: StateGraph::build(&beast_lines),
			prompts: PromptIndex::build(&[]),
			runtime: Mutex::new(EngineRuntime {
				rng: ChaCha20Rng::seed_from_u64(seed),
				users: HashMap::new(),
			}),
		}
	}

	pub fn from_story_dir(dir: &Path) -> Self {
		Self::from_story_dir_with_seed(dir, default_seed())
	}

	pub fn from_story_dir_with_seed(dir: &Path, seed: u64) -> Self {
		let mut json_files: Vec<PathBuf> = Vec::new();
		if dir.exists() {
			collect_json_files(dir, &mut json_files);
			json_files.sort_unstable();
		} else {
			eprintln!("Story directory {:?} does not exist.", dir);
		}

		let mut timid_lines: Vec<StoryLineRecord> = Vec::new();
		let mut beast_lines: Vec<StoryLineRecord> = Vec::new();
		let mut raw_pairs: Vec<RawPromptPair> = Vec::new();
		let automaton = trigger_automaton();

		for (story_idx, path) in json_files.iter().enumerate() {
			let story_id = (story_idx + 1) as u32;
			let raw = match fs::read_to_string(path) {
				Ok(s) => s,
				Err(e) => {
					eprintln!("Failed to read story JSON {:?}: {}", path, e);
					continue;
				}
			};
			let timeline: StoryTimeline = match serde_json::from_str(&raw) {
				Ok(t) => t,
				Err(e) => {
					eprintln!("Failed to parse story JSON {:?}: {}", path, e);
					continue;
				}
			};

			let mut prev_choices: Vec<String> = Vec::new();
			for (block_idx, block) in timeline.text_block_list.into_iter().enumerate() {
				let block_idx = block_idx as u32;
				let speaker_kind = match block.name.as_deref() {
					Some("Still in Love") => Some(false),
					Some("Inner Crimson") => Some(true),
					_ => None,
				};

				if let Some(force_beast) = speaker_kind {
					let clean = clean_story_text(&block.text);
					if !clean.is_empty() && !clean.contains("<itemname>") {
						let is_beast = force_beast || automaton.classify_line(&clean);
						let state = if is_beast { PersonaState::Beast } else { PersonaState::Timid };
						let rec = StoryLineRecord {
							text: clean.clone(),
							story_id,
							block_idx,
						};

						if is_beast {
							beast_lines.push(rec);
						} else {
							timid_lines.push(rec);
						}

						if !prev_choices.is_empty() && count_alpha_words(&clean) >= MIN_DOC_WORDS {
							for choice in &prev_choices {
								let cleaned_prompt = clean_choice_prompt(choice);
								if !cleaned_prompt.is_empty() {
									raw_pairs.push(RawPromptPair {
										prompt: cleaned_prompt,
										reply: clean.clone(),
										state,
										story_id,
										block_idx,
									});
								}
							}
						}
					}
				}

				prev_choices = block.choice_data_list;
			}
		}

		let timid = StateGraph::build(&timid_lines);
		let beast = StateGraph::build(&beast_lines);
		let prompts = PromptIndex::build(&raw_pairs);

		println!(
			"Dialogue engine loaded from {:?}: {} JSON files, {} timid docs, {} beast docs, {} trainer-response pairs.",
			dir,
			json_files.len(),
			timid.docs.len(),
			beast.docs.len(),
			prompts.pairs.len(),
		);

		Self {
			timid,
			beast,
			prompts,
			runtime: Mutex::new(EngineRuntime {
				rng: ChaCha20Rng::seed_from_u64(seed),
				users: HashMap::new(),
			}),
		}
	}

	#[allow(dead_code)]
	pub fn is_empty(&self) -> bool {
		self.timid.docs.is_empty() && self.beast.docs.is_empty() && self.prompts.pairs.is_empty()
	}

	#[allow(dead_code)]
	pub fn generate_reply(&self, message: &str, user_name: &str) -> String {
		self.generate_reply_for_user(0, message, user_name, false)
	}

	pub fn generate_reply_for_user(&self, user_id: u64, message: &str, user_name: &str, is_supporter: bool) -> String {
		let now = Instant::now();
		let mut runtime = self.runtime.lock();
		runtime.prune_if_needed(now);

		let EngineRuntime { rng, users } = &mut *runtime;
		let user_ctx = users.entry(user_id).or_insert_with(|| UserContext::new(now));
		user_ctx.apply_idle_decay(now);

		let automaton = trigger_automaton();
		let triggered = automaton.has_trigger(message);
		let calmed = automaton.has_timid_word(message);

		if triggered {
			user_ctx.beast_heat = (user_ctx.beast_heat + BEAST_HEAT_SPIKE).min(1.0);
		} else {
			user_ctx.beast_heat *= BEAST_HEAT_DECAY;
			if calmed {
				user_ctx.beast_heat = (user_ctx.beast_heat - BEAST_HEAT_CALM).max(0.0);
			}
		}

		let beast_prob = if triggered {
			BEAST_TRIGGER_PROB
		} else {
			(BEAST_LEAK_PROB + f64::from(user_ctx.beast_heat) * BEAST_HEAT_PROB_SCALE).clamp(BEAST_LEAK_PROB, BEAST_HEAT_MAX_PROB)
		};
		let state = if rng.random_bool(beast_prob) {
			PersonaState::Beast
		} else {
			PersonaState::Timid
		};

		let current_keywords = extract_keywords(message);
		let weighted_keywords = build_weighted_keywords(message, &user_ctx.history);
		let (reply, scene) = self.reply_for_state(
			rng,
			state,
			message,
			&current_keywords,
			&weighted_keywords,
			user_name,
			&user_ctx.recent_replies,
			user_ctx.last_scene,
		);

		user_ctx.push_message(message, is_supporter, now);
		user_ctx.record_reply(&reply, scene);
		reply
	}

	fn graph_for(&self, state: PersonaState) -> &StateGraph {
		match state {
			PersonaState::Timid => &self.timid,
			PersonaState::Beast => &self.beast,
		}
	}

	#[allow(clippy::too_many_arguments)]
	fn reply_for_state(
		&self,
		rng: &mut ChaCha20Rng,
		state: PersonaState,
		message: &str,
		current_keywords: &[String],
		weighted_keywords: &[(String, f32)],
		user_name: &str,
		recent: &VecDeque<String>,
		last_scene: Option<(u32, u32)>,
	) -> (String, Option<(u32, u32)>) {
		let graph = self.graph_for(state);

		if let Some((out, scene)) = self.prompts.match_reply(message, state, user_name, recent, last_scene, rng) {
			return (out, Some(scene));
		}
		if let Some((out, scene)) = graph.bm25_plus_reply_weighted(weighted_keywords, user_name, recent, last_scene, rng) {
			return (out, Some(scene));
		}
		if let Some((out, scene)) = graph.fst_fuzzy_reply(current_keywords, user_name, recent, last_scene, rng) {
			return (out, Some(scene));
		}
		if let Some(text) = graph.generate(current_keywords, rng, state == PersonaState::Beast, recent) {
			if let Some(out) = seal(text, user_name) {
				return (out, None);
			}
		}
		if let Some((out, scene)) = graph.centrality_reply(rng, user_name, recent) {
			return (out, Some(scene));
		}
		if let Some(text) = graph.starter_reply(rng) {
			if let Some(out) = seal(text, user_name) {
				return (out, None);
			}
		}
		let other = self.graph_for(state.opposite());
		if let Some((out, scene)) = other.centrality_reply(rng, user_name, recent) {
			return (out, Some(scene));
		}
		(String::new(), None)
	}
}
