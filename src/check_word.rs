//! The password check word, the optional profile MHFE-PASSWORD-CHECK-1 of the specification
//! (README, "Optional password check word"). Five words drawn from the EFF large wordlist get a
//! sixth computed from them; the six words are the password. The check word lets a program notice
//! and repair a typing error before any Argon2 work: one forgotten or unreadable word at a known
//! place, the check word included, is restored uniquely; one wrong word is noticed, but not where
//! it is.
//!
//! The five drawn words carry about 64.6 bits; the check word adds none and is as secret as the
//! rest. A check word that fits shows only that the six words belong together, never that the
//! password opens a given container.

use std::convert::Infallible;
use std::ops::Range;

use mhfe_core::password_check::Check;
use mhfe_core::Password;

use crate::memory::LockedText;
use crate::MhfeError;

#[cfg(any(
    not(target_arch = "wasm32"),
    feature = "browser-core",
    feature = "browser-passwords"
))]
pub(crate) mod known_answers;

/// The profile's name in the specification.
pub const PROFILE: &str = "MHFE-PASSWORD-CHECK-1";
/// The words drawn at random, before the check word.
pub const DRAWN_WORDS: usize = 5;
/// What a person types for a word they cannot read; any other word outside the list counts the
/// same, but this one says it on purpose.
pub const UNREADABLE: &str = "?";

/// What a password is under the profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    /// Not six words of the list with at most one gap: the profile does not apply to it.
    NotThisShape,
    /// The six words fit together.
    Fits,
    /// One word was left out or is not in the list; the check word restores it.
    Restorable,
    /// All six words are in the list but do not fit: one is wrong, at a place that cannot be told.
    /// Each place allows exactly one repair, so there are six.
    Mismatch,
}

/// How the written form of a password differs from the text typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Correction {
    /// Spaces before, after or between the words were removed.
    ExtraSpaces,
    /// Capital letters were made small.
    Capitals,
    /// Both: extra spaces removed and capitals made small.
    SpacesAndCapitals,
}

impl Correction {
    /// What the correction does, in the words the tools show.
    pub fn text(self) -> &'static str {
        match self {
            Self::ExtraSpaces => "extra spaces removed",
            Self::Capitals => "capitals made small",
            Self::SpacesAndCapitals => "spaces and capitals corrected",
        }
    }
}

/// One word of the reviewed password replaced so that the six fit.
#[derive(Clone, PartialEq, Eq)]
pub struct Repair {
    position: usize,
    word: &'static str,
    /// Where the word as typed lies in the reviewed text.
    typed: Range<usize>,
}

impl Repair {
    /// The place of the word, from 1; 6 is the check word.
    pub fn position(&self) -> usize {
        self.position
    }

    /// The word it becomes.
    pub fn word(&self) -> &'static str {
        self.word
    }
}

/// A choice for a reviewed password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewChoice {
    /// The password exactly as typed.
    AsTyped,
    /// The written form, which fits; offered when the review has a correction and no repairs.
    Corrected,
    /// The repair at this place, from 1, applied to the reviewed text.
    Repair(usize),
}

/// The review of a typed password under the profile. A password typed with extra spaces or
/// capitals is read in the profile's written form when that is of the profile's shape. Every
/// correction and repair is used only when chosen, and the password as typed is always a choice:
/// a container does not record whether its password has a check word.
pub struct PasswordReview {
    typed: LockedText,
    written: Option<(LockedText, Correction)>,
    reading: Reading,
    repairs: Vec<Repair>,
}

impl PasswordReview {
    /// Reviews `typed`. The text is copied once, locked, and wiped with the review.
    pub fn of(typed: &str) -> Self {
        let typed = LockedText::copy_of(typed);
        let (reading, repairs) = read(&typed);
        if reading != Reading::NotThisShape {
            return Self {
                typed,
                written: None,
                reading,
                repairs,
            };
        }
        match written_form(&typed) {
            Some((form, correction)) => {
                let (reading, repairs) = read(&form);
                let written = (reading != Reading::NotThisShape).then_some((form, correction));
                Self {
                    typed,
                    written,
                    reading,
                    repairs,
                }
            }
            None => Self {
                typed,
                written: None,
                reading,
                repairs,
            },
        }
    }

    /// The reading of the reviewed text: the written form when there is a correction.
    pub fn reading(&self) -> Reading {
        self.reading
    }

    /// How the reviewed text differs from the text typed, if it does.
    pub fn correction(&self) -> Option<Correction> {
        self.written.as_ref().map(|(_, correction)| *correction)
    }

    /// The repairs offered: one for a restorable word, six for a mismatch, else none.
    pub fn repairs(&self) -> &[Repair] {
        &self.repairs
    }

    /// The word as typed that the repair of this review at `position`, from 1, replaces: "?" or
    /// another word outside the list for a restorable word; `None` where this review offers no
    /// repair, as for a position from another review (AUD-051-API004).
    pub fn typed_word(&self, position: usize) -> Option<&str> {
        let repair = self
            .repairs
            .iter()
            .find(|repair| repair.position == position)?;
        Some(&self.reviewed()[repair.typed.clone()])
    }

    /// Whether the repairs, or the correction, should be offered before the password as typed.
    /// A word typed as "?" asks for the repair, and a corrected password that fits is strong
    /// evidence of the profile. Any other word may belong to a password made without a check
    /// word, which is used as typed unless a repair is chosen.
    pub fn repairs_first(&self) -> bool {
        self.repairs
            .iter()
            .any(|repair| self.typed_word(repair.position) == Some(UNREADABLE))
            || (self.repairs.is_empty() && self.offers_correction())
    }

    /// Whether [`ReviewChoice::Corrected`] is offered: a written form that fits as it is.
    pub fn offers_correction(&self) -> bool {
        self.written.is_some() && self.reading == Reading::Fits
    }

    /// The password for `choice`, built at its final size and locked.
    pub fn apply(&self, choice: ReviewChoice) -> Result<LockedText, MhfeError> {
        match choice {
            ReviewChoice::AsTyped => Ok(LockedText::copy_of(&self.typed)),
            ReviewChoice::Corrected if self.offers_correction() => {
                Ok(LockedText::copy_of(self.reviewed()))
            }
            ReviewChoice::Repair(position) => self
                .repairs
                .iter()
                .find(|repair| repair.position == position)
                .map(|repair| repaired(self.reviewed(), repair))
                .ok_or(MhfeError::PasswordRepairNotOffered),
            ReviewChoice::Corrected => Err(MhfeError::PasswordRepairNotOffered),
        }
    }

    /// The text the reading is of.
    fn reviewed(&self) -> &str {
        self.written.as_ref().map_or(&*self.typed, |(form, _)| form)
    }
}

/// Checks a new password as every front end does, in this order: the password's own rules first
/// ([`Password::new`]), then that `repeat`, where it is typed twice, is exactly the same text
/// (`PASSWORDS_DIFFER`), compared before any review.
pub fn check_typed_twice(typed: &str, repeat: Option<&str>) -> Result<(), MhfeError> {
    Password::new(typed)?;
    match repeat {
        Some(repeat) => require_same(typed, repeat),
        None => Ok(()),
    }
}

/// Refuses a repetition that is not exactly the password typed first (`PASSWORDS_DIFFER`): for a
/// front end that checks the first entry's rules before it asks for the repetition.
pub fn require_same(typed: &str, repeat: &str) -> Result<(), MhfeError> {
    if repeat != typed {
        return Err(MhfeError::PasswordsDiffer);
    }
    Ok(())
}

/// The password a person typed for a new container or wallet, after the review choice they made:
/// `choice` applies a correction or repair the review offered, and `None` keeps the text as typed.
pub fn chosen_password(typed: &str, choice: Option<ReviewChoice>) -> Result<LockedText, MhfeError> {
    match choice {
        None | Some(ReviewChoice::AsTyped) => Ok(LockedText::copy_of(typed)),
        Some(choice) => PasswordReview::of(typed).apply(choice),
    }
}

/// The password a person typed, twice for a new one, checked as [`check_typed_twice`], then with
/// the review `choice` applied and the text that gives checked as a password again.
pub fn typed_password(
    typed: &str,
    repeat: Option<&str>,
    choice: Option<ReviewChoice>,
) -> Result<Password, MhfeError> {
    check_typed_twice(typed, repeat)?;
    Ok(Password::new(&chosen_password(typed, choice)?)?)
}

/// The reading of a password, with each repair told where the word it replaces lies in `text`,
/// which the core does not say.
fn read(text: &str) -> (Reading, Vec<Repair>) {
    let ranges = token_ranges(text);
    let repair = |position: usize, word| Repair {
        position,
        word,
        typed: ranges[position - 1].clone(),
    };
    match Check::of(text) {
        Check::Fits => (Reading::Fits, Vec::new()),
        Check::OneErased { position, word } => (Reading::Restorable, vec![repair(position, word)]),
        Check::Mismatch { candidates } => (
            Reading::Mismatch,
            (1..)
                .zip(candidates)
                .map(|(position, word)| repair(position, word))
                .collect(),
        ),
        Check::NotApplicable => (Reading::NotThisShape, Vec::new()),
    }
}

/// The byte ranges of the words of `text` split at single spaces, as [`Check::of`] splits it.
fn token_ranges(text: &str) -> Vec<Range<usize>> {
    let mut ranges = Vec::new();
    let mut start = 0;
    for token in text.split(' ') {
        ranges.push(start..start + token.len());
        start += token.len() + 1;
    }
    ranges
}

/// `text` with one word replaced, built at its final size and locked, so that no unwiped copy is
/// left behind.
fn repaired(text: &str, repair: &Repair) -> LockedText {
    let capacity = text.len() - repair.typed.len() + repair.word.len();
    let Ok(result) = LockedText::build::<Infallible>(capacity, |result| {
        result.push_str(&text[..repair.typed.start]);
        result.push_str(repair.word);
        result.push_str(&text[repair.typed.end..]);
        Ok(())
    });
    result
}

/// The profile's written form of a typed password, its words in small letters one space apart
/// with no space before or after, and what that changed; `None` when nothing changes. It is built
/// at its final size and locked, as the password itself is.
fn written_form(typed: &str) -> Option<(LockedText, Correction)> {
    let extra_spaces = typed.split(' ').any(str::is_empty);
    let capitals = typed.bytes().any(|byte| byte.is_ascii_uppercase());
    let correction = match (extra_spaces, capitals) {
        (false, false) => return None,
        (true, false) => Correction::ExtraSpaces,
        (false, true) => Correction::Capitals,
        (true, true) => Correction::SpacesAndCapitals,
    };
    // Never longer than typed: spaces are only removed, and ASCII letters keep their length.
    let Ok(text) = LockedText::build::<Infallible>(typed.len(), |text| {
        for (index, word) in typed.split(' ').filter(|word| !word.is_empty()).enumerate() {
            if index > 0 {
                text.push(' ');
            }
            for letter in word.chars() {
                text.push(letter.to_ascii_lowercase());
            }
        }
        Ok(())
    });
    Some((text, correction))
}

#[cfg(test)]
mod tests {
    use mhfe_core::password_check::{check_word, EFF_WORDS};

    use super::*;
    use crate::eff::index_of_rolls;

    fn drawn(rolls: &str) -> [u16; DRAWN_WORDS] {
        let indexes: Vec<u16> = rolls
            .split(' ')
            .map(|roll| index_of_rolls(roll).unwrap() as u16)
            .collect();
        indexes.try_into().unwrap()
    }

    /// The password of five drawn word indexes and their check word.
    fn password(drawn: [u16; DRAWN_WORDS]) -> String {
        drawn
            .into_iter()
            .chain(check_word(&drawn))
            .map(|index| EFF_WORDS[usize::from(index)])
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The public vectors of the specification.
    const VECTORS: [(&str, u16, &str); 4] = [
        (
            "11111 11112 11113 11114 11115",
            104,
            "abacus abdomen abdominal abide abiding aids",
        ),
        (
            "66666 66666 66666 66666 66666",
            7739,
            "zoom zoom zoom zoom zoom yelling",
        ),
        (
            "35214 62431 15543 44126 21365",
            4150,
            "jovial trailing chokehold pavilion cresting ninth",
        ),
        (
            "24255 61534 11111 66622 26522",
            5527,
            "drop-down t-shirt abacus yo-yo felt-tip rubble",
        ),
    ];

    #[test]
    fn the_public_vectors_are_reproduced() {
        for (rolls, check, expected) in VECTORS {
            assert_eq!(check_word(&drawn(rolls)), Some(check), "{rolls}");
            assert_eq!(password(drawn(rolls)), expected);
            assert_eq!(PasswordReview::of(expected).reading(), Reading::Fits);
        }
    }

    /// "In the third row, an erased third word is recovered as chokehold."
    #[test]
    fn the_erased_third_word_of_the_third_vector_is_chokehold() {
        let review = PasswordReview::of("jovial trailing ? pavilion cresting ninth");
        assert_eq!(review.reading(), Reading::Restorable);
        let repair = &review.repairs()[0];
        assert_eq!((repair.position(), repair.word()), (3, "chokehold"));
        assert_eq!(review.typed_word(repair.position()), Some(UNREADABLE));
        // A place this review repairs nothing at, as one from another review, gives no word
        // (AUD-051-API004).
        assert_eq!(review.typed_word(6), None);
        assert!(review.repairs_first());
    }

    #[test]
    fn one_missing_word_is_restored_at_any_place() {
        for (_, _, expected) in VECTORS {
            for position in 0..=DRAWN_WORDS {
                let mut words: Vec<&str> = expected.split(' ').collect();
                words[position] = "unreadable";
                let review = PasswordReview::of(&words.join(" "));
                assert_eq!(
                    review.reading(),
                    Reading::Restorable,
                    "{expected}, {position}"
                );
                assert!(
                    !review.repairs_first(),
                    "only a ? asks for the repair first"
                );
                let restored = review.apply(ReviewChoice::Repair(position + 1)).unwrap();
                assert_eq!(&*restored, expected);
            }
        }
    }

    #[test]
    fn one_wrong_word_leaves_six_repairs_with_the_right_one_among_them() {
        let (_, _, expected) = VECTORS[0];
        let typed = expected.replace("abide", "zoom");
        let review = PasswordReview::of(&typed);
        assert_eq!(review.reading(), Reading::Mismatch);
        assert_eq!(review.repairs().len(), DRAWN_WORDS + 1);
        let right: Vec<usize> = review
            .repairs()
            .iter()
            .filter(|repair| {
                &*review
                    .apply(ReviewChoice::Repair(repair.position()))
                    .unwrap()
                    == expected
            })
            .map(Repair::position)
            .collect();
        assert_eq!(right, [4]);
        assert_eq!(
            review.typed_word(review.repairs()[3].position()),
            Some("zoom")
        );
        // Every one of the six makes the words fit.
        for repair in review.repairs() {
            let repaired = review
                .apply(ReviewChoice::Repair(repair.position()))
                .unwrap();
            assert_eq!(PasswordReview::of(&repaired).reading(), Reading::Fits);
        }
        assert_eq!(&*review.apply(ReviewChoice::AsTyped).unwrap(), typed);
    }

    #[test]
    fn extra_spaces_and_capitals_give_the_written_form() {
        let review = PasswordReview::of(" jovial trailing ? pavilion  cresting ninth ");
        assert_eq!(review.correction(), Some(Correction::ExtraSpaces));
        assert_eq!(review.reading(), Reading::Restorable);
        // A repair of the written form carries the correction with it.
        assert_eq!(
            &*review.apply(ReviewChoice::Repair(3)).unwrap(),
            "jovial trailing chokehold pavilion cresting ninth"
        );
        assert!(!review.offers_correction());
        let review = PasswordReview::of("JOVIAL Trailing chokehold pavilion cresting ninth");
        assert_eq!(review.correction(), Some(Correction::Capitals));
        assert_eq!(review.reading(), Reading::Fits);
        assert!(review.offers_correction());
        assert!(review.repairs_first());
        assert_eq!(
            &*review.apply(ReviewChoice::Corrected).unwrap(),
            "jovial trailing chokehold pavilion cresting ninth"
        );
        let review = PasswordReview::of("  Jovial trailing chokehold pavilion cresting ninth");
        assert_eq!(review.correction(), Some(Correction::SpacesAndCapitals));
        assert_eq!(
            Correction::SpacesAndCapitals.text(),
            "spaces and capitals corrected"
        );
        // The written form already: nothing to correct.
        let review = PasswordReview::of("jovial trailing chokehold pavilion cresting ninth");
        assert_eq!(review.correction(), None);
    }

    #[test]
    fn a_typed_password_needs_its_rules_then_the_same_repetition() {
        let typed = "jovial trailing ? pavilion cresting ninth";
        assert!(matches!(
            typed_password(typed, Some("jovial"), None),
            Err(MhfeError::PasswordsDiffer)
        ));
        // The password's own rules come before the repetition.
        assert!(matches!(
            typed_password("", Some("jovial"), None),
            Err(MhfeError::EmptyPassword)
        ));
        assert_eq!(
            typed_password(typed, Some(typed), None)
                .unwrap()
                .read(<[u8]>::to_vec),
            typed.as_bytes()
        );
        assert_eq!(
            typed_password(typed, Some(typed), Some(ReviewChoice::Repair(3)))
                .unwrap()
                .read(<[u8]>::to_vec),
            b"jovial trailing chokehold pavilion cresting ninth"
        );
        assert_eq!(
            &*chosen_password(typed, Some(ReviewChoice::Repair(3))).unwrap(),
            "jovial trailing chokehold pavilion cresting ninth"
        );
    }

    #[test]
    fn choices_not_offered_are_refused() {
        let review = PasswordReview::of("jovial trailing ? pavilion cresting ninth");
        assert!(matches!(
            review.apply(ReviewChoice::Repair(2)),
            Err(MhfeError::PasswordRepairNotOffered)
        ));
        assert!(matches!(
            review.apply(ReviewChoice::Corrected),
            Err(MhfeError::PasswordRepairNotOffered)
        ));
    }

    #[test]
    fn other_passwords_are_left_alone() {
        for typed in [
            "correct horse battery staple",
            "abacus abdomen abdominal abide abiding",
            "abacus ? ? abide abiding aids",
            "Abacus abdomen abdominal abide abiding aids extra",
        ] {
            let review = PasswordReview::of(typed);
            assert_eq!(review.reading(), Reading::NotThisShape, "{typed}");
            assert_eq!(review.correction(), None, "{typed}");
            assert!(review.repairs().is_empty());
        }
        // Words count only as written: "yoyo" and "yo-yo" are different words of the list.
        assert_eq!(
            PasswordReview::of("drop-down t-shirt abacus yoyo felt-tip rubble").reading(),
            Reading::Mismatch
        );
    }
}
