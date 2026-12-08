//! Typo-tolerant search for the Hub's Roll Call and Board (pure, allocation-bounded).
//!
//! Matching rules, applied per query word (every query word must match some text word):
//! - Case and common Latin accents are ignored (`élodie` == `ELODIE`).
//! - A query word matches a text word that starts with it (`insul` → `insulin`).
//! - Query words of 3+ characters also match within a small Damerau–Levenshtein distance
//!   (a swapped pair of letters is one edit): 1 edit for words up to 5 characters, 2 for longer ones. The
//!   text word is compared whole and truncated to the query's length, so a typo inside a prefix
//!   still matches (`insluin` → `insulin`, `watr` → `water`, `dvae` → `Dave`).
//! - 1–2 character query words only ever match as a prefix, so `d` doesn't match everything.
//!
//! [`fuzzy_score`] ranks a match: [`Score::Phrase`] (the whole query appears as-is, starting
//! at a word) beats
//! [`Score::Prefix`] beats [`Score::Typo`].

/// How well a query matched; higher is better.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Score {
    /// At least one query word needed a typo allowance.
    Typo,
    /// Every query word is the start of some text word.
    Prefix,
    /// The normalized query appears verbatim in the normalized text, starting at a word.
    Phrase,
}

/// Lower-case, fold common Latin accents, and turn punctuation into spaces.
pub fn normalize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().flat_map(char::to_lowercase) {
        match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' => out.push('a'),
            'ç' | 'ć' | 'č' => out.push('c'),
            'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ę' => out.push('e'),
            'ì' | 'í' | 'î' | 'ï' | 'ī' => out.push('i'),
            'ñ' | 'ń' => out.push('n'),
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' => out.push('o'),
            'ù' | 'ú' | 'û' | 'ü' | 'ū' => out.push('u'),
            'ý' | 'ÿ' => out.push('y'),
            'ß' => out.push_str("ss"),
            'æ' => out.push_str("ae"),
            'œ' => out.push_str("oe"),
            c if c.is_alphanumeric() => out.push(c),
            _ => out.push(' '),
        }
    }
    out
}

/// Unrestricted Damerau–Levenshtein distance (insert, delete, substitute, swap adjacent
/// letters, with later edits allowed inside a swapped pair), or `None` if it exceeds `max`.
///
/// Lowrance–Wagner with a per-character "last row seen" map. Inputs are at most a few dozen
/// characters (search text and post words), so the full matrix is cheap.
fn edit_distance_within(a: &[char], b: &[char], max: usize) -> Option<usize> {
    if a.len().abs_diff(b.len()) > max {
        return None;
    }
    let (n, m) = (a.len(), b.len());
    let inf = n + m;
    let w = m + 2;
    let mut d = vec![0usize; (n + 2) * w];
    let at = |i: usize, j: usize| i * w + j;
    d[at(0, 0)] = inf;
    for i in 0..=n {
        d[at(i + 1, 0)] = inf;
        d[at(i + 1, 1)] = i;
    }
    for j in 0..=m {
        d[at(0, j + 1)] = inf;
        d[at(1, j + 1)] = j;
    }
    let mut last_row: std::collections::BTreeMap<char, usize> = std::collections::BTreeMap::new();
    for i in 1..=n {
        let mut last_col = 0usize;
        for j in 1..=m {
            let k = last_row.get(&b[j - 1]).copied().unwrap_or(0);
            let l = last_col;
            let cost = if a[i - 1] == b[j - 1] {
                last_col = j;
                0
            } else {
                1
            };
            d[at(i + 1, j + 1)] = (d[at(i, j)] + cost)
                .min(d[at(i + 1, j)] + 1)
                .min(d[at(i, j + 1)] + 1)
                .min(d[at(k, l)] + (i - k - 1) + 1 + (j - l - 1));
        }
        last_row.insert(a[i - 1], i);
    }
    let dist = d[at(n + 1, m + 1)];
    (dist <= max).then_some(dist)
}

/// Typo allowance for a query word of `len` characters.
fn allowance(len: usize) -> usize {
    match len {
        0..=2 => 0,
        3..=5 => 1,
        _ => 2,
    }
}

/// Best match of one normalized query word against the text words.
fn word_score(q: &[char], words: &[Vec<char>]) -> Option<Score> {
    let mut best = None;
    for w in words {
        if w.starts_with(q) {
            return Some(Score::Prefix);
        }
        let k = allowance(q.len());
        if k > 0 {
            let head = &w[..w.len().min(q.len())];
            if edit_distance_within(q, w, k).is_some() || edit_distance_within(q, head, k).is_some()
            {
                best = Some(Score::Typo);
            }
        }
    }
    best
}

/// Score `text` against `query`; `None` if any query word finds no match. A blank query
/// matches nothing (callers treat "no query" separately).
pub fn fuzzy_score(query: &str, text: &str) -> Option<Score> {
    let q = normalize(query);
    let q_words: Vec<Vec<char>> = q.split_whitespace().map(|w| w.chars().collect()).collect();
    if q_words.is_empty() {
        return None;
    }
    let t = normalize(text);
    let q_phrase = q.split_whitespace().collect::<Vec<_>>().join(" ");
    let t_phrase = t.split_whitespace().collect::<Vec<_>>().join(" ");
    // The phrase must start at a word, so "av" never matches inside "Dave".
    if t_phrase.starts_with(&q_phrase) || t_phrase.contains(&format!(" {q_phrase}")) {
        return Some(Score::Phrase);
    }
    let t_words: Vec<Vec<char>> = t.split_whitespace().map(|w| w.chars().collect()).collect();
    q_words
        .iter()
        .map(|qw| word_score(qw, &t_words))
        .try_fold(Score::Prefix, |acc, s| s.map(|s| acc.min(s)))
}
