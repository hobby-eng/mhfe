//! The README sections that the screens link to. While a command runs, a screen names a point in
//! a short line and links here for the explanation, so that the work is not buried in text. A test
//! checks that every link leads to a heading of README.md.

/// A section of the README on GitHub, by the anchor GitHub gives its heading.
macro_rules! section {
    ($anchor:literal) => {
        concat!("https://github.com/hobby-eng/mhfe#", $anchor)
    };
}

/// A trusted offline computer, and why unencrypted swap matters.
pub(crate) const SAFE_COMPUTER: &str = section!("getting-started");
/// What PIM and memory level change, and that recovery needs them again.
pub(crate) const SETTINGS: &str = section!("settings-pim-and-memory-level");
/// A 24-word container or one as long as the phrase: what each gives and costs.
pub(crate) const CONTAINER_LENGTH: &str = section!("24-words-or-the-same-length");
/// Making a password, and what makes one strong.
pub(crate) const PASSWORD: &str = section!("mhfe-password");
/// A password with a check word: what it repairs, and what it does not tell.
pub(crate) const CHECK_WORD: &str = section!("a-check-word");
/// What to keep after an encryption, and the rehearsal before relying on it.
pub(crate) const ENCRYPT: &str = section!("mhfe-encrypt");
/// What a check can and cannot tell.
pub(crate) const CHECK: &str = section!("mhfe-check");
/// What a recovered phrase that is not verified means.
pub(crate) const DECRYPT: &str = section!("mhfe-decrypt");
/// What a new password or new settings change, and what they do not.
pub(crate) const REKEY: &str = section!("mhfe-rekey");
/// Several passwords in one recovery, what hidden wallets are, and how to keep them hidden.
pub(crate) const HIDDEN_WALLETS: &str = section!("several-passwords-and-hidden-wallets");
/// What a failed self-test means.
pub(crate) const SELF_TEST: &str = section!("mhfe-self-test");
/// Repair words for a container phrase: what they repair, and where to keep them.
pub(crate) const REPAIR: &str = section!("mhfe-repair");

/// The section of the command whose screens `title` heads; every one of them links it under the
/// title. None for the menu and the fast mode.
pub(crate) fn of_command(title: &str) -> Option<&'static str> {
    use crate::settings::Operation;
    let commands = [
        (Operation::Encrypt.title(), ENCRYPT),
        (Operation::Decrypt.title(), DECRYPT),
        (Operation::Check.title(), CHECK),
        (Operation::Rekey.title(), REKEY),
        (Operation::Repair.title(), REPAIR),
        (crate::container_repair::WORDS_TITLE, REPAIR),
        (crate::diceware::TITLE, PASSWORD),
        (crate::self_test::TITLE, SELF_TEST),
    ];
    commands
        .into_iter()
        .find(|(heading, _)| *heading == title)
        .map(|(_, place)| place)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &str = "https://github.com/hobby-eng/mhfe#";
    const ALL: &[&str] = &[
        SAFE_COMPUTER,
        SETTINGS,
        CONTAINER_LENGTH,
        PASSWORD,
        CHECK_WORD,
        ENCRYPT,
        CHECK,
        DECRYPT,
        REKEY,
        HIDDEN_WALLETS,
        SELF_TEST,
        REPAIR,
    ];

    /// The anchor GitHub gives a heading: lower case, spaces as hyphens, and only letters,
    /// digits, hyphens and underscores kept, so "`mhfe check`" becomes "mhfe-check".
    fn anchor(heading: &str) -> String {
        heading
            .trim()
            .to_lowercase()
            .chars()
            .filter_map(|c| match c {
                ' ' => Some('-'),
                c if c.is_alphanumeric() || c == '-' || c == '_' => Some(c),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn every_link_leads_to_a_readme_heading() {
        let readme = include_str!("../../../README.md");
        let anchors: Vec<String> = readme
            .lines()
            .filter_map(|line| line.strip_prefix('#'))
            .map(|line| anchor(line.trim_start_matches('#')))
            .collect();
        for link in ALL {
            let wanted = link.strip_prefix(PREFIX).unwrap();
            assert!(
                anchors.iter().any(|found| found == wanted),
                "README.md has no heading for #{wanted}"
            );
        }
    }

    /// Each command's screens link its own section; the menu's link none.
    #[test]
    fn every_command_links_its_section() {
        use crate::settings::Operation;
        assert_eq!(of_command(Operation::Decrypt.title()), Some(DECRYPT));
        assert_eq!(of_command(Operation::Rekey.title()), Some(REKEY));
        assert_eq!(of_command(crate::diceware::TITLE), Some(PASSWORD));
        assert_eq!(of_command(crate::self_test::TITLE), Some(SELF_TEST));
        assert_eq!(
            of_command("Memory-Hard Feistel Encryption for BIP39 Mnemonics"),
            None
        );
    }

    #[test]
    fn anchors_follow_github() {
        assert_eq!(anchor(" `mhfe check`"), "mhfe-check");
        assert_eq!(
            anchor(" Settings: PIM and memory level"),
            "settings-pim-and-memory-level"
        );
        assert_eq!(
            anchor(" 24 words or the same length"),
            "24-words-or-the-same-length"
        );
    }
}
