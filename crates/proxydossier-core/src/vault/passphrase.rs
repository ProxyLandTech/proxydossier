//! Passphrase rules. Live in core so the CLI and the GUI enforce one policy.
//!
//! - A **vault** passphrase (`init`, `passwd`, the new owner's passphrase on a vault import)
//!   needs at least [`MIN_CHARS`] characters and nothing else. Characters are
//!   counted after NFKC normalization, the same form the key derivation uses.
//! - A **transfer** passphrase for a `.pdvault` hand-off file must reach zxcvbn score
//!   [`MIN_SCORE`], because that file travels by message, USB or cloud
//!   folder.
//!
//! Only counts and the numeric score are ever reported, never the passphrase or zxcvbn's
//! feedback text, which can echo guessed words.

use std::sync::OnceLock;

use secrecy::{ExposeSecret, SecretString};
use unicode_normalization::UnicodeNormalization;

use crate::error::{CoreError, Result};

/// The EFF long word list for generated transfer phrases: 7776 words, one per line after a
/// five-digit dice number. Source: <https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt>,
/// published by the Electronic Frontier Foundation under Creative Commons Attribution (CC BY);
/// credit is also in the repository's `NOTICE` file. Kept byte for byte as downloaded.
const EFF_LONG_LIST: &str = include_str!("../../data/eff_large_wordlist.txt");

/// Words in a generated transfer phrase: 6 words from 7776 = about 77.5 bits.
pub const PHRASE_WORDS: usize = 6;

/// Words in the EFF long list (6^5).
const WORD_COUNT: usize = 7776;

/// Largest multiple of [`WORD_COUNT`] that fits in a `u16` (8 × 7776). Random values at or above
/// it are thrown away, so every word is equally likely (no modulo bias).
const ACCEPT_BELOW: u16 = 62_208;

/// Give up after this many rejected draws in a row (a broken random source, not bad luck:
/// the chance of even 8 rejections in a row is below 1 in 10 billion).
const MAX_DRAWS: usize = 64;

/// The word list, parsed once.
fn eff_words() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        EFF_LONG_LIST
            .lines()
            .filter_map(|l| l.split_whitespace().nth(1))
            .collect()
    })
}

/// One uniform index below [`WORD_COUNT`] from 16-bit random draws, by rejection sampling.
fn pick_index(mut next: impl FnMut() -> Result<u16>) -> Result<usize> {
    for _ in 0..MAX_DRAWS {
        let r = next()?;
        if r < ACCEPT_BELOW {
            return Ok(usize::from(r) % WORD_COUNT);
        }
    }
    Err(CoreError::Crypto)
}

fn random_u16() -> Result<u16> {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).map_err(|_| CoreError::Crypto)?;
    Ok(u16::from_le_bytes(b))
}

fn phrase_from(words: &[&str], mut next: impl FnMut() -> Result<u16>) -> Result<SecretString> {
    // Sized up front (longest word 9 letters) so the buffer never reallocates and leaves an
    // un-wiped copy behind.
    let mut out = String::with_capacity(PHRASE_WORDS * 10);
    for i in 0..PHRASE_WORDS {
        let idx = pick_index(&mut next)?;
        let word = words.get(idx).ok_or(CoreError::Crypto)?;
        if i > 0 {
            out.push(' ');
        }
        out.push_str(word);
    }
    Ok(SecretString::from(out))
}

/// A new transfer passphrase for a `.pdvault` file: [`PHRASE_WORDS`] words from the EFF long
/// list, separated by single spaces. Always passes [`check_strength`].
pub fn generate_transfer_phrase() -> Result<SecretString> {
    phrase_from(eff_words(), random_u16)
}

/// Fewest characters a vault passphrase may have.
pub const MIN_CHARS: usize = 4;

/// zxcvbn score (0–4) a transfer passphrase must reach.
pub const MIN_SCORE: u8 = 3;

/// The rule for a vault passphrase: at least [`MIN_CHARS`] characters, no strength score.
pub fn check_vault_passphrase(passphrase: &SecretString) -> Result<()> {
    if passphrase.expose_secret().nfkc().count() < MIN_CHARS {
        return Err(CoreError::PassphraseTooShort { min: MIN_CHARS });
    }
    Ok(())
}

/// The rule for a transfer passphrase: zxcvbn score of at least [`MIN_SCORE`].
pub fn check_strength(passphrase: &SecretString) -> Result<()> {
    let score = u8::from(zxcvbn::zxcvbn(passphrase.expose_secret(), &[]).score());
    if score < MIN_SCORE {
        return Err(CoreError::WeakPassphrase {
            score,
            required: MIN_SCORE,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pw(s: &str) -> SecretString {
        SecretString::from(s.to_string())
    }

    #[test]
    fn the_word_list_is_the_eff_long_list() {
        let words = eff_words();
        assert_eq!(words.len(), WORD_COUNT);
        assert_eq!(words.first().copied(), Some("abacus"));
        assert_eq!(words.last().copied(), Some("zoom"));
        let unique: std::collections::BTreeSet<&&str> = words.iter().collect();
        assert_eq!(unique.len(), WORD_COUNT, "no word twice");
        for w in words {
            assert!(
                !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'),
                "unexpected characters in a word"
            );
        }
        // every line is `<5 dice digits><tab><word>`
        for (i, line) in EFF_LONG_LIST.lines().enumerate() {
            let mut parts = line.split('\t');
            let dice = parts.next().unwrap();
            assert_eq!(dice.len(), 5, "line {i}");
            assert!(dice.bytes().all(|b| (b'1'..=b'6').contains(&b)), "line {i}");
            assert!(parts.next().is_some() && parts.next().is_none(), "line {i}");
        }
    }

    #[test]
    fn a_generated_phrase_is_six_listed_words_and_strong_enough() {
        let words = eff_words();
        for _ in 0..50 {
            let phrase = generate_transfer_phrase().unwrap();
            let parts: Vec<&str> = phrase.expose_secret().split(' ').collect();
            assert_eq!(parts.len(), PHRASE_WORDS);
            assert!(parts.iter().all(|p| words.contains(p)));
            assert!(check_strength(&phrase).is_ok());
        }
        // two phrases differ (the chance of a repeat is 2^-77)
        assert_ne!(
            generate_transfer_phrase().unwrap().expose_secret(),
            generate_transfer_phrase().unwrap().expose_secret()
        );
    }

    #[test]
    fn values_in_the_biased_tail_are_rejected_not_wrapped() {
        // 62207 is the last accepted value, 62208 the first rejected one
        assert_eq!(pick_index(|| Ok(62_207)).unwrap(), 62_207 % WORD_COUNT);
        let mut calls = 0;
        let idx = pick_index(|| {
            calls += 1;
            Ok(if calls <= 3 { 65_535 - calls } else { 7 })
        })
        .unwrap();
        assert_eq!(
            (idx, calls),
            (7, 4),
            "three rejected draws, then an accepted one"
        );
        // a random source that only ever returns rejected values fails instead of looping
        assert!(matches!(
            pick_index(|| Ok(u16::MAX)),
            Err(CoreError::Crypto)
        ));
        // the first draw that is accepted maps evenly: each word has exactly 8 accepted values
        let mut hits = vec![0u32; WORD_COUNT];
        for r in 0..=u16::MAX {
            if r < ACCEPT_BELOW {
                hits[usize::from(r) % WORD_COUNT] += 1;
            }
        }
        assert!(hits.iter().all(|&h| h == 8));
    }

    #[test]
    fn the_phrase_follows_the_draws() {
        let words = eff_words();
        let mut draws = [0u16, 1, 2, 7775, 7776, 15_552].into_iter();
        let phrase = phrase_from(words, || Ok(draws.next().unwrap())).unwrap();
        let expect: Vec<&str> = [0usize, 1, 2, 7775, 0, 0]
            .iter()
            .map(|&i| words[i])
            .collect();
        assert_eq!(phrase.expose_secret(), &expect.join(" "));
    }

    #[test]
    fn a_vault_passphrase_needs_four_characters_and_nothing_else() {
        for short in ["", "a", "abc", "ab\u{0065}\u{0301}"] {
            assert!(
                matches!(
                    check_vault_passphrase(&pw(short)),
                    Err(CoreError::PassphraseTooShort { min: 4 })
                ),
                "{short:?}"
            );
        }
        for ok in ["1234", "pass", "abcd", "    ", "password1"] {
            assert!(check_vault_passphrase(&pw(ok)).is_ok(), "{ok:?}");
        }
    }

    #[test]
    fn vault_passphrase_characters_are_counted_after_normalization() {
        // two ligature characters normalize to "fifi": four characters
        assert!(check_vault_passphrase(&pw("\u{FB01}\u{FB01}")).is_ok());
        // "e" + combining accent is one character after normalization
        assert!(check_vault_passphrase(&pw("ab\u{0065}\u{0301}")).is_err());
    }

    #[test]
    fn weak_transfer_passphrases_are_rejected() {
        for weak in ["", "password", "password1", "qwerty123", "abc", "1234"] {
            assert!(
                matches!(
                    check_strength(&pw(weak)),
                    Err(CoreError::WeakPassphrase { .. })
                ),
                "{weak:?}"
            );
        }
    }

    #[test]
    fn strong_transfer_passphrase_is_accepted() {
        assert!(check_strength(&pw("Vq7!mR2#xLp9$wTz-ocean-lantern")).is_ok());
    }
}
