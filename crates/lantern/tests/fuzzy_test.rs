//! Typo-tolerant Hub search: examples, ranking, and seeded property sampling.

use lantern::fuzzy::{Score, fuzzy_score, normalize};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

#[test]
fn examples_people_will_actually_type() {
    let yes = [
        ("dave", "Dave", Score::Phrase),
        ("DAV", "Dave", Score::Phrase),
        ("dvae", "Dave", Score::Typo),   // swapped letters
        ("jon", "John D.", Score::Typo), // missing letter
        ("john d", "John D.", Score::Phrase),
        ("d john", "John D.", Score::Prefix), // words in any order
        ("elodie", "Élodie", Score::Phrase),  // accents folded
        ("insul", "insulin cooler", Score::Phrase),
        ("insluin", "insulin cooler", Score::Typo),
        ("watr", "20L drinking water", Score::Typo),
        ("need water", "20L drinking water need Water", Score::Phrase),
        ("need drink", "20L drinking water need Water", Score::Prefix),
        ("atoceldmaw", "atoceldwm", Score::Typo), // swap, then insert inside the swapped pair
        ("gas", "Gas leak 3", Score::Phrase),
        ("chargng", "phone charging at the gym", Score::Typo),
    ];
    for (q, text, want) in yes {
        assert_eq!(fuzzy_score(q, text), Some(want), "{q:?} vs {text:?}");
    }
    let no = [
        ("x", "Dave"), // 1-2 letters only match as a prefix
        ("av", "Dave"),
        ("zzz", "Dave"),
        ("water", "Dave all good"),
        ("dave smith", "Dave"),   // every query word must match
        ("insurance", "insulin"), // too many edits
        ("", "Dave"),
        ("  -- ", "Dave"),
    ];
    for (q, text) in no {
        assert_eq!(fuzzy_score(q, text), None, "{q:?} vs {text:?}");
    }
}

#[test]
fn scores_rank_phrase_over_prefix_over_typo() {
    assert!(Score::Phrase > Score::Prefix && Score::Prefix > Score::Typo);
    // The weakest word decides: one typo word makes the whole match a typo match.
    assert_eq!(fuzzy_score("dvae smith", "Dave Smith"), Some(Score::Typo));
    assert_eq!(fuzzy_score("smi dav", "Dave Smith"), Some(Score::Prefix));
}

const ALPHABET: &[char] = &[
    'a', 'b', 'c', 'd', 'e', 'g', 'h', 'i', 'k', 'l', 'm', 'n', 'o', 'p', 'r', 's', 't', 'u', 'w',
    'y', '2', '7',
];

fn word(rng: &mut ChaCha8Rng, len: usize) -> String {
    (0..len)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())])
        .collect()
}

/// A word whose length is drawn from `lens`.
fn word_in(rng: &mut ChaCha8Rng, lens: std::ops::Range<usize>) -> String {
    let len = rng.gen_range(lens);
    word(rng, len)
}

/// One random edit: substitute, insert, delete, or swap two adjacent letters.
fn one_edit(rng: &mut ChaCha8Rng, w: &str) -> String {
    let mut c: Vec<char> = w.chars().collect();
    let i = rng.gen_range(0..c.len());
    match rng.gen_range(0..4) {
        0 => c[i] = ALPHABET[rng.gen_range(0..ALPHABET.len())],
        1 => c.insert(i, ALPHABET[rng.gen_range(0..ALPHABET.len())]),
        2 if c.len() > 1 => {
            c.remove(i);
        }
        _ if i + 1 < c.len() => c.swap(i, i + 1),
        _ => c[i] = ALPHABET[rng.gen_range(0..ALPHABET.len())],
    }
    c.into_iter().collect()
}

fn sentence(rng: &mut ChaCha8Rng, with: &str) -> String {
    let n = rng.gen_range(0..5);
    let mut words: Vec<String> = (0..n).map(|_| word_in(rng, 1..9)).collect();
    let at = rng.gen_range(0..=words.len());
    words.insert(at, with.to_string());
    words.join(" ")
}

#[test]
fn contained_words_always_match_and_typos_within_allowance_match_property() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xF022);
    let (mut one, mut two) = (0, 0);
    for _ in 0..4000 {
        let len = rng.gen_range(1..12);
        let w = word(&mut rng, len);
        let text = sentence(&mut rng, &w);
        assert!(
            fuzzy_score(&w, &text).is_some(),
            "{w:?} must match {text:?}"
        );

        // Typo tolerance applies to typed queries of 3+ characters (shorter ones are
        // prefix-only by design), so only those are expected to match.
        if len >= 3 {
            let typo = one_edit(&mut rng, &w);
            if typo.chars().count() >= 3 {
                assert!(
                    fuzzy_score(&typo, &text).is_some(),
                    "1 edit {typo:?} (of {w:?}) vs {text:?}"
                );
                one += 1;
            }
        }
        if len >= 6 {
            let first = one_edit(&mut rng, &w);
            let typo2 = one_edit(&mut rng, &first);
            if typo2.chars().count() >= 6 {
                assert!(
                    fuzzy_score(&typo2, &text).is_some(),
                    "2 edits {typo2:?} (of {w:?}) vs {text:?}"
                );
                two += 1;
            }
        }
    }
    assert!(
        one > 2000 && two > 700,
        "coverage: {one} one-edit, {two} two-edit cases"
    );
}

#[test]
fn adding_text_never_loses_a_match_and_case_accents_never_matter_property() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xACC3);
    for _ in 0..3000 {
        let q = word_in(&mut rng, 1..8);
        let inner = word_in(&mut rng, 1..8);
        let text = sentence(&mut rng, &inner);
        let more = format!("{text} {}", word_in(&mut rng, 1..8));
        if let Some(s) = fuzzy_score(&q, &text) {
            assert!(
                fuzzy_score(&q, &more).is_some_and(|m| m >= s),
                "{q:?}: {text:?} -> {more:?}"
            );
        }
        let shouty = text.to_uppercase().replace('E', "É").replace('A', "Ä");
        assert_eq!(
            fuzzy_score(&q, &text),
            fuzzy_score(&q, &shouty),
            "{q:?} vs {shouty:?}"
        );
    }
}

#[test]
fn arbitrary_unicode_never_panics_property() {
    let mut rng = ChaCha8Rng::seed_from_u64(0xBAD5);
    let pool = [
        'a', 'Z', 'é', 'ß', '漢', '🔥', ' ', '-', '\'', '"', '<', '\u{301}', '\u{0}', 'İ',
    ];
    for _ in 0..3000 {
        let mk = |rng: &mut ChaCha8Rng| -> String {
            let n = rng.gen_range(0..40);
            (0..n).map(|_| pool[rng.gen_range(0..pool.len())]).collect()
        };
        let (q, t) = (mk(&mut rng), mk(&mut rng));
        let _ = fuzzy_score(&q, &t);
        let _ = normalize(&q);
    }
}
