# MHFE API reference

Every public item of the `mhfe` library, every item its WebAssembly bindings export, and every declaration of the browser package, each with its documentation and its declaration as the source writes it. `cargo xtask reference` writes this file from the sources, and `cargo xtask reference --check` refuses it when it differs from them, so it is never edited by hand. The [API guide](API.md) explains how the parts are used. Links in the Rust documentation are rustdoc's.

## Module `mhfe`

MHFE: Memory-Hard Feistel Encryption for BIP39 Mnemonics, suites
`MHFE-BIP39-256-EXPERIMENTAL-3` and `MHFE-BIP39-LP-EXPERIMENTAL-4`.

[`encrypt`] turns an English BIP39 phrase of 12 to 24 words into a password-protected
24-word container that is itself a valid BIP39 phrase, or, with `Suite::SameLength`, a 12- to
21-word phrase into a container of its own length; [`decrypt`] turns the container back into
the original, the container's word count selecting the suite. Every one of the twelve
Feistel rounds runs Argon2id with 2 GiB of memory by default, on RustCrypto's `argon2`
natively and on the reference C implementation in a browser. The cipher is [`mhfe_core`]'s;
this crate adds the front ends' rules and refusals around it.

The construction is experimental and has not been independently reviewed.

```rust
use std::ops::ControlFlow;
use mhfe::engine::reserve;
use mhfe::{decrypt, encrypt, PhraseLength, Recovery, GO_ON};
use mhfe_core::{Mhfe, Password, Suite, WorkFactor};

let password = Password::new("correct horse battery staple")?;
let work = WorkFactor::default();
let mut mhfe = Mhfe::with_engine(work, reserve(work)?); // reserves 2 GiB
let original = "abandon abandon abandon abandon abandon abandon \
                abandon abandon abandon abandon abandon about";
// A callback's `Ok(ControlFlow::Break(()))` stops the operation, which then returns `Break`.
let ControlFlow::Continue(container) = encrypt(
    &mut mhfe,
    original,
    &password,
    Suite::TwentyFourWords,
    &mut |round, rounds| {
        println!("Round {round}/{rounds}");
        GO_ON
    },
    &mut |_| GO_ON,
)?
else {
    return Ok(());
};
let recovery = decrypt(
    &mut mhfe,
    container.as_str(),
    &password,
    PhraseLength::Detect,
    &mut |_, _| GO_ON,
)?;
if let ControlFlow::Continue(Recovery::Phrase(phrase)) = recovery {
    assert_eq!(phrase.phrase(), original);
}
```

### Enum `ConfirmationNeeded`

How a phrase recovered to be encrypted again is confirmed before it is (the re-encryption
guard of [`crate::rekey::Rekey`]).

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmationNeeded {
    /// Its built-in check at the length the owner states: a 12- to 21-word original of a 24-word
    /// container.
    BuiltInCheck,
    /// A receiving address or the master key fingerprint of the wallet, or the owner, who compares
    /// the phrase with their backup: a 24-word original and a same-length container have no check,
    /// and a detected length is not confirmed by one, as a 24-word original may pass a short check
    /// by chance (AUD-017-FUN001).
    WalletOrOwner,
}
```

### Struct `ContainerChoice`

A container an original phrase can have, with what a person needs to know to choose it.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContainerChoice {
    /* private fields */
}
```

#### `ContainerChoice::suite`

```rust
// impl ContainerChoice
pub fn suite(self) -> Suite
```

The suite of the container: [`Suite::SameLength`] only for the phrase's own length.

#### `ContainerChoice::word_count`

```rust
// impl ContainerChoice
pub fn word_count(self) -> usize
```

The number of words of the container.

#### `ContainerChoice::wrong_word_passes_one_in`

```rust
// impl ContainerChoice
pub fn wrong_word_passes_one_in(self) -> u32
```

How rarely a word copied wrongly still passes the container's BIP39 checksum: about once
in 256 for 24 words, but once in 16 for 12, whose checksum is shorter.

### Struct `ContainerFacts`

A container as read, with what its words alone tell: its suite, the lengths its original may
have and the checks a recovery of it can be compared with.

```rust
pub struct ContainerFacts {
    /* private fields */
}
```

#### `ContainerFacts::read`

```rust
// impl ContainerFacts
pub fn read(text: &str) -> Result<Self, MhfeError>
```

Reads a container, refusing anything but a valid English BIP39 phrase of 12, 15, 18, 21
or 24 words with [`MhfeError::InvalidContainer`]. Any spacing and letter case and the first
four letters of a word are accepted, as for an original phrase.

#### `ContainerFacts::words`

```rust
// impl ContainerFacts
pub fn words(&self) -> &str
```

The container as read: every word written out in full and in lower case, one space apart,
so that a person can compare it with the backup.

#### `ContainerFacts::phrase`

```rust
// impl ContainerFacts
pub fn phrase(&self) -> &Phrase
```

The container as read, for what takes a phrase, such as [`crate::repair::repair_words`].

#### `ContainerFacts::word_count`

```rust
// impl ContainerFacts
pub fn word_count(&self) -> usize
```

The number of words of the container: 24, or 12 to 21 for a same-length container.

#### `ContainerFacts::suite`

```rust
// impl ContainerFacts
pub fn suite(&self) -> Suite
```

The suite, which the word count selects: 24 words are suite 3, 12 to 21 words suite 4.

#### `ContainerFacts::phrase_lengths`

```rust
// impl ContainerFacts
pub fn phrase_lengths(&self) -> &[usize]
```

The lengths the original phrase may have: any of the five for a 24-word container, whose
owner states the length where it matters, and the container's own for a same-length one.

#### `ContainerFacts::built_in_check_lengths`

```rust
// impl ContainerFacts
pub fn built_in_check_lengths(&self) -> &'static [usize]
```

The lengths of an original whose built-in check a recovery can be compared with: 12 to 21
words for a 24-word container, none for a same-length container, which has no check.

#### `ContainerFacts::opens_hidden_wallets`

```rust
// impl ContainerFacts
pub fn opens_hidden_wallets(&self) -> bool
```

Whether other passwords open hidden wallets on this container
([`crate::derive_wallet`]): on a 24-word container only, for now.

#### `ContainerFacts::require_length`

```rust
// impl ContainerFacts
pub fn require_length(&self, length: PhraseLength) -> Result<(), MhfeError>
```

Refuses a `length` the phrase of this container cannot have: a same-length container keeps
the length of its original (`LENGTH_CHOICE_NOT_APPLICABLE`), which detection gives.

#### `ContainerFacts::require_reference`

```rust
// impl ContainerFacts
pub fn require_reference(&self, reference: &crate::Reference<'_>) -> Result<(), MhfeError>
```

Refuses a reference this container cannot be checked with, before any Argon2 work, as a
check refuses it: the built-in check or the phrase's own checks of a same-length container,
a length without a built-in check, and the wallet check where it does not apply or has no
passphrase.

#### `ContainerFacts::require_hidden_wallets`

```rust
// impl ContainerFacts
pub fn require_hidden_wallets(&self) -> Result<(), MhfeError>
```

Refuses hidden wallets on a container that opens none, before any Argon2 work.

#### `ContainerFacts::offers_wallet_check`

```rust
// impl ContainerFacts
pub fn offers_wallet_check(&self) -> bool
```

Whether a recovery can be compared with the wallet check of a phrase drawn to pass it
([`crate::wallet_check`]). Such a phrase has 24 words, so only a 24-word container holds it.

#### `ContainerFacts::confirmation_needed`

```rust
// impl ContainerFacts
pub fn confirmation_needed(
    &self,
    length: PhraseLength,
) -> Result<ConfirmationNeeded, MhfeError>
```

How a phrase of the given `length` recovered from this container is confirmed before it is
encrypted again. A same-length container keeps the length of its original, so another
length is refused with [`MhfeError::LengthChoiceNotApplicable`], and detection gives that
length.

#### `ContainerFacts::fingerprint`

```rust
// impl ContainerFacts
pub fn fingerprint(&self) -> Result<[u8; 4], MhfeError>
```

The master key fingerprint of the wallet that the container's own words open without a
BIP39 passphrase. A container is a valid phrase too, but that wallet is not the owner's.
It costs one PBKDF2-HMAC-SHA512 of 2,048 iterations, as BIP39 seeds do.

### Struct `OriginalFacts`

An original seed phrase as read, with what it tells before it is encrypted: its length, the
other lengths a recovery with automatic detection would take it for, and the containers it can
have.

```rust
pub struct OriginalFacts {
    /* private fields */
}
```

#### `OriginalFacts::read`

```rust
// impl OriginalFacts
pub fn read(phrase: &str) -> Result<Self, MhfeError>
```

Reads an original phrase, refusing anything but a valid English BIP39 phrase of 12, 15,
18, 21 or 24 words with [`MhfeError::InvalidPhrase`]. Any spacing and letter case and the
first four letters of a word are accepted.

#### `OriginalFacts::words`

```rust
// impl OriginalFacts
pub fn words(&self) -> &str
```

The phrase as read: every word written out in full and in lower case, one space apart, so
that a person can see what was understood.

#### `OriginalFacts::word_count`

```rust
// impl OriginalFacts
pub fn word_count(&self) -> usize
```

The number of words of the phrase: 12, 15, 18, 21 or 24.

#### `OriginalFacts::other_lengths`

```rust
// impl OriginalFacts
pub fn other_lengths(&self) -> &[usize]
```

The lengths other than the phrase's own that a recovery with automatic detection would
also accept from a 24-word container: empty for almost every phrase
([`mhfe_core::Phrase::other_detected_lengths`]). When not, the owner keeps the word count
and states it during recovery.

#### `OriginalFacts::other_lengths_in`

```rust
// impl OriginalFacts
pub fn other_lengths_in(&self, suite: Suite) -> &[usize]
```

[`Self::other_lengths`] for a container of `suite`: only a 24-word container carries the
built-in checks that detection could misread, so a same-length container has none.

#### `OriginalFacts::container_choices`

```rust
// impl OriginalFacts
pub fn container_choices(&self) -> Vec<ContainerChoice>
```

The containers this phrase can have, the recommended one first: 24 words, and for a 12- to
21-word phrase a container as long as the phrase, which only the person's own choice may
select.

### Constant `BUILT_IN_CHECK_WORD_COUNTS`

The lengths of an original that has a built-in check in a 24-word container: 12, 15, 18 and
21 words. A 24-word original fills the container's state and leaves no room for one.

```rust
pub const BUILT_IN_CHECK_WORD_COUNTS: [usize; 4] = packing::SHORT_WORD_COUNTS;
```

### Enum `MhfeError`

Why an MHFE operation stopped. Each variant has a stable code ([`MhfeError::code`]) and one
message, written by its `Display`.

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MhfeError {
    /// The original seed phrase is not a valid English BIP39 phrase.
    InvalidPhrase(String),
    /// The container is not a valid English BIP39 phrase of 12, 15, 18, 21 or 24 words.
    InvalidContainer(String),
    /// A phrase length other than 12, 15, 18, 21 or 24 words was selected.
    InvalidWordCount(usize),
    /// A built-in check asked for at a length that has none: only a 12- to 21-word original of a
    /// 24-word container carries one.
    NoBuiltInCheckAtLength(usize),
    /// The wallet check asked for of a phrase that is not 24 words long: only a new 24-word phrase
    /// is drawn with it.
    NoWalletCheckAtLength(usize),
    /// A same-length container was asked for a 24-word original, which has none: its container
    /// always has 24 words.
    SameLengthNeedsShortPhrase,
    /// A length was chosen for a same-length container, which keeps the length of its original.
    LengthChoiceNotApplicable {
        /// The number of words of the container.
        container_words: usize,
    },
    /// The built-in check was asked for a same-length container, which has none.
    NoBuiltInCheck {
        /// The number of words of the container.
        container_words: usize,
    },
    /// The wallet check was asked for a same-length container, whose phrase is never one drawn to
    /// pass it ([`crate::ContainerFacts::offers_wallet_check`]).
    NoWalletCheck {
        /// The number of words of the container.
        container_words: usize,
    },
    /// Hidden wallets were asked of a same-length container, which opens none
    /// ([`crate::ContainerFacts::opens_hidden_wallets`]).
    NoHiddenWallets {
        /// The number of words of the container.
        container_words: usize,
    },
    /// A recovery to re-encrypt has no built-in check, a 24-word original or a same-length
    /// container, and no address or fingerprint was given to confirm it.
    ReferenceRequired,
    /// The phrase recovered to re-encrypt does not match the address or fingerprint given.
    ReferenceMismatch,
    /// The wallet a password opens on a container passes the check of a 12- to 21-word phrase, or
    /// the wallet check of a phrase drawn to pass it, so it cannot serve as a hidden wallet (rule
    /// I29).
    HiddenWalletPassesCheck,
    /// Repair words that are not 2, 4, 6 or 8 English BIP39 words.
    InvalidRepairWords(String),
    /// No repair within the bound of the repair words passes the BIP39 checksum: more damage than
    /// they repair, or a card of another container phrase, as far as the decoder can tell.
    RepairNotPossible {
        /// The number of repair words given.
        repair_words: usize,
    },
    /// More words are missing from a container phrase than a search without its repair words
    /// looks for: each further word multiplies the candidates by about 2,048.
    TooManyMissingWords {
        /// The number of missing words.
        missing: usize,
        /// The most missing words the search looks for.
        limit: usize,
    },
    /// The PIM is above [`mhfe_core::WorkFactor::MAX_PIM`]; the value is the PIM given.
    InvalidPim(u32),
    /// The memory level is above [`mhfe_core::WorkFactor::MAX_MEMORY_LEVEL`]; the value is the level
    /// given.
    InvalidMemoryLevel(u32),
    /// The password is empty.
    EmptyPassword,
    /// The normalized password is longer than 1024 bytes; the value is its length.
    PasswordTooLong(usize),
    /// The password given as bytes is not UTF-8 text.
    InvalidPasswordUtf8,
    /// The password contains a control character (General_Category Cc), U+2028 or U+2029, which
    /// the specification forbids.
    ControlCharacterInPassword,
    /// The password contains a code point that Unicode 18.0.0 does not assign.
    UnassignedCharacter,
    /// No built-in check passes where a short length was stated or needed: a wrong password,
    /// setting or container, or a 24-word original.
    VerifierMismatch,
    /// Detection found several short lengths whose built-in check passes, by accident about once
    /// in four billion containers, where one phrase is needed: the length must be stated, one of
    /// `readings`, the lengths it can be read as in ascending order, 24 words last.
    AmbiguousLength {
        /// The lengths in words the container can be read as, ascending, 24 last.
        readings: Vec<usize>,
    },
    /// A phrase to be encrypted again whose built-in check finds another length, `found`, than the
    /// one stated, `stated`: the check takes precedence, but a receiving address or the master key
    /// fingerprint of the wallet must confirm the phrase before a rekey seals it, since a stated
    /// length is usually right (the specification's re-encryption rules). Where 24 words were
    /// stated, only they tell the readings apart.
    LengthDiffers {
        /// The length in words that was stated.
        stated: usize,
        /// The length in words whose built-in check passes.
        found: usize,
    },
    /// The container would equal the original phrase (see the specification, step 4 of
    /// "Creating a container"). This practically means a broken Argon2 engine.
    FixedPoint,
    /// The new container did not turn back into the original when it was checked (step 6 of
    /// "Creating a container"): a memory error or another fault. Nothing was produced.
    VerificationFailed,
    /// A reference address for the rehearsal check cannot be used.
    InvalidAddress(String),
    /// A derivation path for the rehearsal check cannot be used; the text says why.
    InvalidDerivationPath(String),
    /// A master key fingerprint for the rehearsal check cannot be used; the text says why.
    InvalidFingerprint(String),
    /// The BIP39 passphrase given as bytes is not UTF-8 text.
    InvalidPassphrase,
    /// The computer reports less free memory than the memory level needs.
    NotEnoughMemory {
        /// The memory the level needs, in bytes.
        needed_bytes: u64,
        /// The free memory the computer reports, in bytes.
        available_bytes: u64,
    },
    /// The operating system refused to reserve the Argon2 memory.
    MemoryAllocation {
        /// The memory asked for, in bytes.
        bytes: u64,
    },
    /// The memory level needs more memory than this environment can address, for example a
    /// browser, where WebAssembly is limited to 4 GiB.
    MemoryLevelNotSupportedHere {
        /// The memory level asked for.
        level: u32,
        /// The highest memory level this environment can use.
        highest_supported: u32,
    },
    /// Argon2 itself reported an error; the text gives the reference implementation's return value.
    Argon2(String),
    /// A call that the API does not take, such as an unknown choice or a step out of its order;
    /// the text says which. The browser bindings report it for what a page passed them.
    InvalidRequest(String),
    /// A generated password of this size is not offered: 1 to 32 words or 1 to 64 characters.
    InvalidPasswordSize(String),
    /// Dice digits for a word are not five digits from 1 to 6; the value names the word.
    InvalidDiceRolls(usize),
    /// A password review choice that the review did not offer, such as a repair at a place
    /// without one.
    PasswordRepairNotOffered,
    /// The wallet check needs a BIP39 passphrase: without one, anyone who sees the phrase can test
    /// it.
    WalletCheckNeedsPassphrase,
    /// The random source failed or gave bytes that cannot be random; nothing was drawn.
    RandomFailed(String),
    /// A password typed twice differs from its repetition.
    PasswordsDiffer,
    /// A password already used in this session, compared after Unicode normalization.
    PasswordAlreadyUsed,
    /// A rekey whose new password and settings would give the same container as the old ones.
    NewPasswordSameAsOld,
    /// The recovered phrase was shown to its owner, who said it is not theirs.
    NotConfirmedByOwner,
    /// The coin of an address is not one the check knows.
    InvalidCoin(String),
    /// A part of the program gave another answer than its known answer in a self-check
    /// ([`crate::self_check`]): nothing that part computes can be trusted on this computer. The
    /// component is its label, such as "Repair words (MHFE-REPAIR-1)", and the detail says which
    /// case differs, never with a secret, a vector's text or a coin's name.
    SelfCheckFailed {
        /// The label of the part that failed.
        component: String,
        /// Which case gave another answer.
        detail: String,
    },
    /// A fault of the program itself, such as an invariant that did not hold; the text says which.
    Internal(String),
}
```

Implements `fmt::Display`, `std::error::Error`, `From<mhfe_core::Error>`.

#### `MhfeError::code`

```rust
// impl MhfeError
pub const fn code(&self) -> &'static str
```

Stable machine-readable code for the browser API and for scripts.

### Type alias `Outcome`

What an operation that a callback can stop comes to: `Continue` with its result, `Break` when a
callback stopped it, as a person who cancels does, or the error that refused it. A callback
returns one of its own, with no value.

```rust
pub type Outcome<T = ()> = Result<std::ops::ControlFlow<(), T>, MhfeError>;
```

Implements `Unstopped<T>`.

### Constant `GO_ON`

The [`Outcome`] of a callback that lets the operation go on.

```rust
pub const GO_ON: Outcome = Ok(std::ops::ControlFlow::Continue(()));
```

### Function `derive_wallet`

The wallet that `password` opens on a 24-word container, read as 24 words. It has no
built-in check. A password whose reading passes the check of a 12- to 21-word phrase, about
once in a billion, is refused (rule I29): recovery would take the hidden wallet for that
short phrase and call it verified. So is one whose reading passes the wallet check with
`passphrase`, the main wallet's BIP39 passphrase, or without a passphrase, each once in
65,536, which would make it look like the main wallet or a checked one. Only 24-word
containers are taken for now; the same derivation on a same-length container would give
wallets of its length.

```rust
pub fn derive_wallet<E: Argon2Engine>(
    mhfe: &mut Mhfe<E>,
    container: &str,
    password: &Password,
    passphrase: &str,
    on_progress: ProgressCallback<'_>,
) -> crate::Outcome<RecoveredPhrase>
```

### Struct `HiddenWallets`

A session of hidden wallets on one 24-word container: each password opens its own wallet, none
twice. The main wallet's BIP39 passphrase is given once, every time, so that asking for it tells
nothing about the main wallet. Nothing is created or stored: the container and each password
give the same wallet every time.

```rust
pub struct HiddenWallets {
    /* private fields */
}
```

#### `HiddenWallets::KEEPS_SESSION_OPEN`

```rust
// impl HiddenWallets
pub const KEEPS_SESSION_OPEN: [&'static str; 9] = [
    "PASSWORD_ALREADY_USED",
    "HIDDEN_WALLET_PASSES_CHECK",
    "PASSWORDS_DIFFER",
    "PASSWORD_REPAIR_NOT_OFFERED",
    "EMPTY_PASSWORD",
    "PASSWORD_TOO_LONG",
    "INVALID_PASSWORD_UTF8",
    "CONTROL_CHARACTER_IN_PASSWORD",
    "UNASSIGNED_CHARACTER",
];
```

The error codes of [`Self::open`] after which a session stays open for another password: a
password used already, one whose wallet would pass a check, and a password refused before
any work. Any other error ends the session.

#### `HiddenWallets::new`

```rust
// impl HiddenWallets
pub fn new(container: &str, main_passphrase: &str) -> Result<Self, MhfeError>
```

A session on `container`, which must have 24 words, with the main wallet's passphrase,
empty for a wallet without one. Refused before any Argon2 work otherwise.

#### `HiddenWallets::was_used`

```rust
// impl HiddenWallets
pub fn was_used(&self, password: &Password) -> bool
```

Whether `password` opened a wallet of this session already, compared after normalization,
as the cipher takes it: "é" typed either way is one password.

#### `HiddenWallets::open`

```rust
// impl HiddenWallets
pub fn open<E: Argon2Engine>(
    &mut self,
    mhfe: &mut Mhfe<E>,
    password: Password,
    on_progress: ProgressCallback<'_>,
) -> crate::Outcome<RecoveredPhrase>
```

Opens the wallet of `password`, read as 24 words. A password used already is refused
before any Argon2 work (PASSWORD_ALREADY_USED); one whose wallet would pass a check is
refused after it (HIDDEN_WALLET_PASSES_CHECK, rule I29) and may be replaced by another.

### Function `decrypt`

Recovers the original phrase from a container. Its word count selects the suite: 24 words
are suite 3, and 12 to 21 words a same-length container, which gives a phrase of the same
length that nothing confirms.

```rust
pub fn decrypt<E: Argon2Engine>(
    mhfe: &mut Mhfe<E>,
    container: &str,
    password: &Password,
    length: PhraseLength,
    on_progress: ProgressCallback<'_>,
) -> crate::Outcome<Recovery>
```

### Function `decrypt_as`

[`decrypt`] for a suite the user selected: a container of the other suite's word count is
refused before any Argon2 work instead of being read with the other suite.

```rust
pub fn decrypt_as<E: Argon2Engine>(
    mhfe: &mut Mhfe<E>,
    container: &str,
    password: &Password,
    selected: Option<Suite>,
    length: PhraseLength,
    on_progress: ProgressCallback<'_>,
) -> crate::Outcome<Recovery>
```

### Function `encrypt`

Encrypts an original phrase and checks the result (creation steps 1 to 6), 24 rounds in
all. With [`Suite::TwentyFourWords`], the default, any original of 12 to 24 words becomes a
24-word container; with [`Suite::SameLength`], which only the user's own choice may select,
a 12- to 21-word original becomes a container of its own length.

`on_round` comes before each round. `on_unchecked` comes once with the container, after
round 12 and before the check of rounds 13 to 24: it may be shown to a person during the
check, clearly marked as not verified, while a program that receives it for further use
should wait for the check. `Break` from either stops the encryption there, and the container
then stays unchecked; an error refuses it.

```rust
pub fn encrypt<E: Argon2Engine>(
    mhfe: &mut Mhfe<E>,
    original: &str,
    password: &Password,
    suite: Suite,
    on_round: ProgressCallback<'_>,
    on_unchecked: &mut dyn FnMut(&Phrase) -> crate::Outcome,
) -> crate::Outcome<Phrase>
```

### Enum `PhraseLength`

How recovery of a 24-word container learns the length of the original phrase. A same-length
container keeps its original's length, which a stated length must equal.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhraseLength {
    /// Tests the 12-, 15-, 18- and 21-word layouts and falls back to 24 words.
    Detect,
    /// The length the user states. The layouts are tested all the same, and a built-in check that
    /// passes takes precedence over the stated length (the specification's recovery rules): a
    /// person can misremember a length, while a check passes by chance at most once in 2^32.
    Words(WordCount),
}
```

#### `PhraseLength::from_count`

```rust
// impl PhraseLength
pub fn from_count(count: usize) -> Result<Self, MhfeError>
```

The word count a front end passes as a number, 0 standing for detection, as the browser
package and `--words auto` take it.

### Type alias `ProgressCallback`

Called with the number of the round about to start and the number of rounds in the whole
operation: 12 for a recovery or a check, 24 for an encryption, which recovers its result once
more to check it. `Break` stops before that round, and an error refuses the operation there.

```rust
pub type ProgressCallback<'a> = &'a mut dyn FnMut(u32, u32) -> crate::Outcome;
```

### Struct `RecoveredPhrase`

One phrase produced by recovery, read-only: its text stays in the core's [`Phrase`], which no
caller can grow or replace (AUD-012-SEC002).

It is read through its methods:

```rust
fn length(recovered: &mhfe::RecoveredPhrase) -> usize {
    recovered.phrase().len()
}
```

and its phrase can be neither grown nor replaced:

```rust
fn grow(recovered: &mut mhfe::RecoveredPhrase) {
    recovered.phrase.push_str(" more");
}
```

```rust
pub struct RecoveredPhrase {
    /* private fields */
}
```

#### `RecoveredPhrase::words`

```rust
// impl RecoveredPhrase
pub fn words(&self) -> usize
```

The words of the phrase.

#### `RecoveredPhrase::verified`

```rust
// impl RecoveredPhrase
pub fn verified(&self) -> bool
```

Whether the phrase passed its check value. Never true for 24 words or for a same-length
container, which have none.

#### `RecoveredPhrase::phrase`

```rust
// impl RecoveredPhrase
pub fn phrase(&self) -> &str
```

The phrase, with every word written out.

#### `RecoveredPhrase::suite`

```rust
// impl RecoveredPhrase
pub fn suite(&self) -> Suite
```

The suite of the container it came from.

#### `RecoveredPhrase::status`

```rust
// impl RecoveredPhrase
pub fn status(&self, length: PhraseLength) -> RecoveryStatus
```

What the phrase is known to be, for a recovery that took `length`.

#### `RecoveredPhrase::passes_wallet_check`

```rust
// impl RecoveredPhrase
pub fn passes_wallet_check(&self, passphrase: &str) -> Result<Option<bool>, MhfeError>
```

Whether a 24-word reading passes the 16-bit wallet check of `MHFE-WALLET-CHECK-SEED-1`
with `passphrase`, the wallet's BIP39 passphrase or the empty one; `None` for another
length, where it does not apply. Every recovery evaluates it on each 24-word reading, as
the container does not show whether the phrase was made with the check (the
specification's recovery rules). A pass makes a right password very likely; a phrase made
without the check almost always fails it, so a failure means something only to an owner who knows the
wallet was made with it. One BIP39 seed: milliseconds.

#### `RecoveredPhrase::offers_wallet_check`

```rust
// impl RecoveredPhrase
pub fn offers_wallet_check(&self) -> bool
```

Whether this is a 24-word reading of a 24-word container, which the 16-bit wallet check
applies to: a front end asks for the wallet's BIP39 passphrase whenever one comes out.

#### `RecoveredPhrase::stated_words`

```rust
// impl RecoveredPhrase
pub fn stated_words(&self) -> Option<usize>
```

The length the person stated, where it is not this reading's: the built-in checks found
this length instead and took precedence, or, for the 24-word reading, another was stated.
A front end says so; the phrase is right only if the stated length was misremembered, so
a receiving address of the wallet should confirm it.

#### `RecoveredPhrase::other_lengths`

```rust
// impl RecoveredPhrase
pub fn other_lengths(&self) -> &[usize]
```

The other 12- to 21-word lengths whose built-in check passes too, by chance, about once in
2^32 phrases: a stated length or the person's choice took this reading among them.

### Enum `Recovery`

The result of recovery.

```rust
pub enum Recovery {
    /// One phrase: a short original that passed its check, or the 24-word reading, which
    /// cannot be verified. For a short original an unverified result usually means a wrong
    /// password, PIM, memory level or container. Its [`RecoveredPhrase::stated_words`] says when
    /// the check found another length than the one stated.
    Phrase(RecoveredPhrase),
    /// Several short lengths passed their check by accident, about once in four billion
    /// containers, or one did where 24 words were stated. Every candidate is listed, the checked
    /// ones first, followed by the unverified 24-word reading; the user picks the right one with
    /// public wallet data, such as a receiving address, or by stating a length that passes.
    Ambiguous(Vec<RecoveredPhrase>),
}
```

### Enum `RecoveryStatus`

What a recovered phrase is known to be.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryStatus {
    /// A 12- to 21-word phrase that passed its built-in check: the password and settings are
    /// right, though which wallet it is only a rehearsal against the wallet shows.
    Verified,
    /// From a same-length container, which has no built-in check.
    NoBuiltInCheck,
    /// Read as 24 words by automatic detection: for a shorter original the password or a setting
    /// is wrong.
    ReadAs24Detected,
    /// Read as 24 words, as the person stated.
    ReadAs24Chosen,
}
```

### Struct `WordCount`

The length of an original phrase: 12, 15, 18, 21 or 24 words, the BIP39 lengths MHFE takes.
It is made only by [`WordCount::new`], so it never holds any other number.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WordCount(usize);
```

#### `WordCount::new`

```rust
// impl WordCount
pub fn new(words: usize) -> Result<Self, MhfeError>
```

Refuses every other number with [`MhfeError::InvalidWordCount`].

#### `WordCount::get`

```rust
// impl WordCount
pub fn get(self) -> usize
```

The number of words.

#### `WordCount::entropy_bytes`

```rust
// impl WordCount
pub fn entropy_bytes(self) -> usize
```

The bytes of entropy a BIP39 phrase of this length carries: 16 for 12 words, 32 for 24.

### Constant `ENCRYPTION_ROUNDS`

Rounds of an encryption: twelve to encrypt and twelve to check the result. A deliberate copy of
`2 * ROUNDS` in the core's src/cipher.rs, which has no name for it: a change goes to both.

```rust
pub const ENCRYPTION_ROUNDS: u32 = 2 * ROUNDS;
```

### Function `check_phrase`

Checks an original phrase before anything is computed and returns its word count, so that
a tool can ask again at once instead of after a long operation.

```rust
pub fn check_phrase(input: &str) -> Result<usize, MhfeError>
```

### Function `read_phrase`

Checks an original phrase and returns it as read: every word written out in full and in lower
case, one space apart, so that an application can show the user what it understood.

```rust
pub fn read_phrase(input: &str) -> Result<Phrase, MhfeError>
```

### Constant `WORD_COUNTS`

Word counts of a BIP39 phrase.

```rust
pub const WORD_COUNTS: [usize; 5] = …;
```

### Function `check`

Runs a full recovery and compares it with `reference`. Returns whether it matches, and for
an address the path where it was found.

```rust
pub fn check<E: Argon2Engine>(
    mhfe: &mut Mhfe<E>,
    container: &str,
    password: &Password,
    reference: &Reference<'_>,
    on_progress: ProgressCallback<'_>,
) -> crate::Outcome<CheckOutcome>
```

### Function `recover_for_check`

Recovers `container` for a check against `reference` and any reference after it, such as
an address once detection found no length ([`RecoveredForCheck`]). A `reference` the
container cannot be checked with is refused first, before any Argon2 work.

```rust
pub fn recover_for_check<E: Argon2Engine>(
    mhfe: &mut Mhfe<E>,
    container: &str,
    password: &Password,
    reference: &Reference<'_>,
    on_progress: ProgressCallback<'_>,
) -> crate::Outcome<RecoveredForCheck>
```

### Function `recover_for_check_in_stages`

[`recover_for_check`], reporting its two stages: the twelve rounds of the recovery as
[`Stage::Recover`], then [`Stage::Compare`] once more at round 12 of 12, before the
recovery is compared, which for an address can take seconds.

```rust
pub fn recover_for_check_in_stages<E: Argon2Engine>(
    mhfe: &mut Mhfe<E>,
    container: &str,
    password: &Password,
    reference: &Reference<'_>,
    on_progress: StageCallback<'_>,
) -> crate::Outcome<RecoveredForCheck>
```

### Function `require_built_in_check_length`

Refuses, before a container is read, a built-in check at a length that has none in any container
(`INVALID_WORD_COUNT`): only a 12- to 21-word original carries one.

```rust
pub fn require_built_in_check_length(words: WordCount) -> Result<(), MhfeError>
```

### Struct `CheckEvidence`

What a check found, its reference's outcome first, and what the same recovery shows beside it:
a front end lists every check that passed.

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckEvidence {
    /// How the recovery compared with the reference.
    pub outcome: CheckOutcome,
    /// The length of a 12- to 21-word original seed phrase whose built-in check passes, the
    /// stated one where it passes; `None` for a 24-word one and for a same-length container,
    /// which have none.
    pub built_in_check: Option<usize>,
    /// The other 12- to 21-word lengths whose built-in check passes too, by chance, about once in
    /// 2^32 recoveries. A front end names every length that matches, as none tells them apart.
    pub other_lengths: Vec<usize>,
    /// Whether the 24-word reading passes the phrase + passphrase check of a phrase drawn to pass
    /// it (the 16-bit wallet check) with the reference's passphrase, or the empty one where it has
    /// none, where that reading comes out: no short length's check passes, several do, or the
    /// reference matched the 24-word reading. `None` for the built-in check, for a same-length
    /// container, and when exactly one short length passes and the reference did not match the
    /// 24-word reading. A phrase drawn without that check almost always fails it, so that only a
    /// pass says anything.
    pub wallet_check: Option<bool>,
    /// Whether an address or the fingerprint matched the wallet without a BIP39 passphrase,
    /// although one was given: the wallet with it is compared first, and when it does not match,
    /// the one without it. Such a match confirms the phrase, not the passphrase.
    pub without_passphrase: bool,
}
```

### Enum `CheckOutcome`

What a rehearsal found. A match on a receiving address names the path where the address was
found, which tells the person which account and address of the wallet it is; it is not part of
the phrase and is given only on a match.

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    /// The recovery matches the reference.
    Matches {
        /// Where the matching receiving address was found; `None` for any other reference.
        path: Option<DerivationPath>,
    },
    /// The recovery does not match the reference.
    DoesNotMatch,
    /// The recovery gives only a 24-word reading, which only a wallet reference can confirm: a
    /// wrong password gives one too (APP-6). A pass of its 16-bit check does not change that, and
    /// stands in [`CheckEvidence::wallet_check`].
    NotVerified,
}
```

#### `CheckOutcome::matches`

```rust
// impl CheckOutcome
pub fn matches(&self) -> bool
```

Whether the outcome is [`CheckOutcome::Matches`].

#### `CheckOutcome::path`

```rust
// impl CheckOutcome
pub fn path(&self) -> Option<&DerivationPath>
```

The path of a matched address; `None` for any other outcome.

#### `CheckOutcome::words`

```rust
// impl CheckOutcome
pub fn words(&self) -> &'static str
```

The result in the specification's words.

### Enum `Confirmation`

How a phrase recovered to be encrypted again is confirmed (the re-encryption guard).

```rust
#[derive(Clone, Copy)]
pub enum Confirmation<'a> {
    /// Its built-in check at the stated length: a 12- to 21-word original of a 24-word container
    /// only.
    BuiltInCheck,
    /// A receiving address or the fingerprint of the wallet, compared as the rehearsal check
    /// compares them.
    Wallet(&'a Reference<'a>),
    /// The owner compares the phrase with their backup and confirms it. The library cannot tell:
    /// the caller must show the phrase and go on only if the owner confirms it.
    Owner,
}
```

#### `Confirmation::wallet_reference`

```rust
// impl<'a> Confirmation<'a>
pub fn wallet_reference(&self) -> Option<&'a Reference<'a>>
```

The reference of the wallet that confirms the phrase: an address or the fingerprint. The
built-in check, the phrase's own checks given as a reference and the owner give none.

### Struct `RecoveredForCheck`

A container recovered for a check: its suite and state `X` in locked memory, which a front end
compares with one reference after another without the rounds again, such as an address once
detection found no length the built-in check passes. No part of the phrase comes out of it,
only whether a reference matches, and the state is wiped when it is dropped.

```rust
pub struct RecoveredForCheck {
    /* private fields */
}
```

#### `RecoveredForCheck::compare`

```rust
// impl RecoveredForCheck
pub fn compare(&self, reference: &Reference<'_>) -> Result<CheckEvidence, MhfeError>
```

Compares the recovery with `reference`, refusing one the container cannot be checked with,
as [`check`] refuses it, with what the recovery shows beside it ([`CheckEvidence`]).

### Struct `RecoveredForRekey`

A container recovered to be encrypted again: its facts and state `X` in locked memory, from
which a phrase comes out only once confirmed (the re-encryption guard). A confirmation that is
refused, such as the built-in check where several lengths pass, can be followed by another
without the rounds again (AUD-017-UI002). The state is wiped when it is dropped.

```rust
pub struct RecoveredForRekey {
    /* private fields */
}
```

#### `RecoveredForRekey::confirm`

```rust
// impl RecoveredForRekey
pub fn confirm(
    &self,
    length: PhraseLength,
    confirmation: Confirmation<'_>,
    before_compare: &mut dyn FnMut() -> crate::Outcome,
) -> crate::Outcome<RecoveredPhrase>
```

The phrase of `length`, a stated word count or [`PhraseLength::Detect`], once
`confirmation` confirms it. A 12- to 21-word original of a 24-word container passes its
built-in check at the length the owner states; a 24-word original, a detected length or a
same-length container, which the built-in check does not confirm, need a wallet reference
or the owner. A reference given is compared with every reading; `before_compare` is called
before it is. Several short lengths that pass by accident are refused with
[`MhfeError::AmbiguousLength`], as one phrase is sealed, and a stated length the built-in
check contradicts with [`MhfeError::LengthDiffers`].

#### `RecoveredForRekey::lengths_the_owner_can_confirm`

```rust
// impl RecoveredForRekey
pub fn lengths_the_owner_can_confirm(&self) -> Result<Vec<usize>, MhfeError>
```

The lengths the owner may state to compare one reading with their backup
([`Confirmation::Owner`]): the readings of a detection, less those the owner cannot tell
from another, such as 24 words beside a short length whose check passes.

#### `RecoveredForRekey::owner_can_confirm`

```rust
// impl RecoveredForRekey
pub fn owner_can_confirm(&self, length: PhraseLength) -> Result<bool, MhfeError>
```

Whether the owner can confirm the reading of `length` by comparing it with their backup:
false where the owner could not tell it from another reading.

### Enum `Reference`

What the recovered phrase is compared with.

```rust
#[derive(Clone, Copy)]
pub enum Reference<'a> {
    /// The built-in check value of a 12-, 15-, 18- or 21-word original in a 24-word container,
    /// `words` the length the person states. As in recovery, a check that passes at another short
    /// length takes precedence and matches, and [`CheckEvidence::built_in_check`] names that
    /// length. It confirms that the recovery is consistent, not that it gives the same wallet, and
    /// it says nothing about a BIP39 passphrase. A 24-word original and a same-length container
    /// have no such check and are refused.
    BuiltInCheck {
        /// The length the person states.
        words: WordCount,
    },
    /// A receiving address of the wallet, the strong check. The address is searched on the
    /// standard paths of its type within `limits`, or only at `path` when given, as the address of
    /// each coin it is read as ([`Address::parse_any`]).
    Address {
        /// The receiving address, read as one coin's or as every coin's whose form it has.
        addresses: &'a [Address],
        /// The wallet's BIP39 passphrase; empty for none.
        passphrase: &'a str,
        /// The one path to look at, in place of the standard paths.
        path: Option<&'a DerivationPath>,
        /// How many accounts and addresses of the standard paths are searched.
        limits: SearchLimits,
    },
    /// The BIP32 master key fingerprint: quick, but only 32 bits, so a weaker check.
    Fingerprint {
        /// The four bytes of the fingerprint.
        fingerprint: [u8; 4],
        /// The wallet's BIP39 passphrase; empty for none.
        passphrase: &'a str,
    },
    /// The wallet check of a 24-word phrase drawn to pass it (the
    /// draft profile MHFE-WALLET-CHECK-SEED-1, [`crate::wallet_check`]), with its BIP39
    /// `passphrase`, which may not be empty (`WALLET_CHECK_NEEDS_PASSPHRASE`). Only the 24-word
    /// reading of the recovery is compared, as the profile defines the check for it alone
    /// ([`crate::wallet_check::verify`]). It tells a right password and passphrase from
    /// wrong ones with 16 bits, not which wallet it is, so it never confirms a recovery to encrypt
    /// again.
    WalletCheck {
        /// The wallet's BIP39 passphrase, not empty.
        passphrase: &'a str,
    },
    /// The original seed phrase's own checks, its length detected (`detection`): the
    /// built-in check of whichever 12- to 21-word length passes it, or else, with a BIP39
    /// `passphrase`, which may not be empty, the phrase + passphrase check of the 24-word reading.
    /// Like those checks it tells a right password from a wrong one, not which wallet it is, and
    /// it finds a 24-word phrase only if that phrase was drawn with the check. A same-length
    /// container has neither and is refused.
    OwnChecks {
        /// The wallet's BIP39 passphrase for the phrase + passphrase check, not empty; `None`
        /// leaves that check out.
        passphrase: Option<&'a str>,
    },
}
```

#### `Reference::passphrase`

```rust
// impl<'a> Reference<'a>
pub fn passphrase(&self) -> Option<&str>
```

The BIP39 passphrase the recovery is compared with; none for the built-in check, which
says nothing about one.

#### `Reference::given_passphrase`

```rust
// impl<'a> Reference<'a>
pub fn given_passphrase(&self) -> Option<&str>
```

The BIP39 passphrase the recovery is compared with when one is given, not empty: what shows
that the wallet has one.

#### `Reference::own_checks`

```rust
// impl<'a> Reference<'a>
pub fn own_checks(passphrase: &'a str) -> Self
```

The phrase's own checks with the BIP39 passphrase of the original seed phrase as typed:
empty for none, which leaves the built-in check alone.

#### `Reference::identifies_wallet`

```rust
// impl<'a> Reference<'a>
pub fn identifies_wallet(&self) -> bool
```

Whether it identifies the wallet, a receiving address or the master key fingerprint,
rather than the phrase's own checks, which tell a right password from a wrong one but not
which wallet it is. Only such a reference confirms a phrase without a built-in check to
encrypt it again, and tells apart the candidates of a search, several of which may pass a
check of the phrase. A wallet check has 16 bits: too few to seal a phrase on its own.

### Enum `ReferenceTarget`

A reference as a front end reads it, owning what [`Reference`] borrows except the BIP39
passphrase, which the front end holds apart, in locked memory, and gives with it.

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReferenceTarget {
    /// A receiving address, searched on the standard paths of its type, or only at `path`.
    Address {
        /// The receiving address, read as one coin's or as every coin's whose form it has.
        addresses: Vec<Address>,
        /// The one path to look at, in place of the standard paths.
        path: Option<DerivationPath>,
    },
    /// The BIP32 master key fingerprint.
    Fingerprint([u8; 4]),
    /// The built-in check at a stated length, or with the length detected the phrase's own
    /// checks.
    Length(PhraseLength),
    /// The phrase + passphrase check.
    WalletCheck,
}
```

#### `ReferenceTarget::with`

```rust
// impl ReferenceTarget
pub fn with<'a>(&'a self, passphrase: &'a str) -> Reference<'a>
```

The reference to compare with, with `passphrase` the BIP39 passphrase it is compared
with: the wallet's for an address or a fingerprint, the original seed phrase's for its own
checks, empty for none.

### Function `estimated_seconds`

Expected native time of one operation, in seconds, as a range: about one to two minutes at the
defaults on a current computer, growing with the passes and the memory. At PIM 1023 this gives
roughly 17 to 34 hours.

```rust
pub fn estimated_seconds(work: WorkFactor) -> (u64, u64)
```

### Function `memory_bytes`

The memory of every Argon2 call of `work`, in bytes.

```rust
pub fn memory_bytes(work: WorkFactor) -> u64
```

### Function `memory_text`

A memory size as every front end writes it: whole tebibytes from 1 TiB on, as the highest
levels are, else gibibytes with one decimal unless whole: "2 GiB", "1.5 GiB", "3 TiB". Integers
only.

```rust
pub fn memory_text(bytes: u64) -> String
```

### Function `require_original`

Refuses an original of `words` words that `suite` has no container for: suite 4 has none for a
24-word phrase, which fills the whole state and leaves nothing to keep its length
(`SAME_LENGTH_NEEDS_SHORT_PHRASE`).

```rust
pub fn require_original(suite: Suite, words: usize) -> Result<(), MhfeError>
```

### Constant `ROUNDS`

Number of Feistel rounds, each with one Argon2id call. A deliberate copy of `ROUNDS` in the
core's src/suite.rs, which keeps it private, for the progress the front ends show: a change goes
to both.

```rust
pub const ROUNDS: u32 = 12;
```

## Module `mhfe::check_word`

The password check word, the optional profile MHFE-PASSWORD-CHECK-1 of the specification
(README, "Optional password check word"). Five words drawn from the EFF large wordlist get a
sixth computed from them; the six words are the password. The check word lets a program notice
and repair a typing error before any Argon2 work: one forgotten or unreadable word at a known
place, the check word included, is restored uniquely; one wrong word is noticed, but not where
it is.

The five drawn words carry about 64.6 bits; the check word adds none and is as secret as the
rest. A check word that fits shows only that the six words belong together, never that the
password opens a given container.

### Constant `PROFILE`

The profile's name in the specification.

```rust
pub const PROFILE: &str = "MHFE-PASSWORD-CHECK-1";
```

### Constant `DRAWN_WORDS`

The words drawn at random, before the check word.

```rust
pub const DRAWN_WORDS: usize = 5;
```

### Constant `UNREADABLE`

What a person types for a word they cannot read; any other word outside the list counts the
same, but this one says it on purpose.

```rust
pub const UNREADABLE: &str = "?";
```

### Enum `Reading`

What a password is under the profile.

```rust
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
```

### Enum `Correction`

How the written form of a password differs from the text typed.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Correction {
    /// Spaces before, after or between the words were removed.
    ExtraSpaces,
    /// Capital letters were made small.
    Capitals,
    /// Both: extra spaces removed and capitals made small.
    SpacesAndCapitals,
}
```

#### `Correction::text`

```rust
// impl Correction
pub fn text(self) -> &'static str
```

What the correction does, in the words the tools show.

### Struct `Repair`

One word of the reviewed password replaced so that the six fit.

```rust
#[derive(Clone, PartialEq, Eq)]
pub struct Repair {
    /* private fields */
}
```

#### `Repair::position`

```rust
// impl Repair
pub fn position(&self) -> usize
```

The place of the word, from 1; 6 is the check word.

#### `Repair::word`

```rust
// impl Repair
pub fn word(&self) -> &'static str
```

The word it becomes.

### Enum `ReviewChoice`

A choice for a reviewed password.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewChoice {
    /// The password exactly as typed.
    AsTyped,
    /// The written form, which fits; offered when the review has a correction and no repairs.
    Corrected,
    /// The repair at this place, from 1, applied to the reviewed text.
    Repair(usize),
}
```

### Struct `PasswordReview`

The review of a typed password under the profile. A password typed with extra spaces or
capitals is read in the profile's written form when that is of the profile's shape. Every
correction and repair is used only when chosen, and the password as typed is always a choice:
a container does not record whether its password has a check word.

```rust
pub struct PasswordReview {
    /* private fields */
}
```

#### `PasswordReview::of`

```rust
// impl PasswordReview
pub fn of(typed: &str) -> Self
```

Reviews `typed`. The text is copied once, locked, and wiped with the review.

#### `PasswordReview::reading`

```rust
// impl PasswordReview
pub fn reading(&self) -> Reading
```

The reading of the reviewed text: the written form when there is a correction.

#### `PasswordReview::correction`

```rust
// impl PasswordReview
pub fn correction(&self) -> Option<Correction>
```

How the reviewed text differs from the text typed, if it does.

#### `PasswordReview::repairs`

```rust
// impl PasswordReview
pub fn repairs(&self) -> &[Repair]
```

The repairs offered: one for a restorable word, six for a mismatch, else none.

#### `PasswordReview::typed_word`

```rust
// impl PasswordReview
pub fn typed_word(&self, position: usize) -> Option<&str>
```

The word as typed that the repair of this review at `position`, from 1, replaces: "?" or
another word outside the list for a restorable word; `None` where this review offers no
repair, as for a position from another review (AUD-051-API004).

#### `PasswordReview::repairs_first`

```rust
// impl PasswordReview
pub fn repairs_first(&self) -> bool
```

Whether the repairs, or the correction, should be offered before the password as typed.
A word typed as "?" asks for the repair, and a corrected password that fits is strong
evidence of the profile. Any other word may belong to a password made without a check
word, which is used as typed unless a repair is chosen.

#### `PasswordReview::offers_correction`

```rust
// impl PasswordReview
pub fn offers_correction(&self) -> bool
```

Whether [`ReviewChoice::Corrected`] is offered: a written form that fits as it is.

#### `PasswordReview::apply`

```rust
// impl PasswordReview
pub fn apply(&self, choice: ReviewChoice) -> Result<LockedText, MhfeError>
```

The password for `choice`, built at its final size and locked.

### Function `check_typed_twice`

Checks a new password as every front end does, in this order: the password's own rules first
([`Password::new`]), then that `repeat`, where it is typed twice, is exactly the same text
(`PASSWORDS_DIFFER`), compared before any review.

```rust
pub fn check_typed_twice(typed: &str, repeat: Option<&str>) -> Result<(), MhfeError>
```

### Function `require_same`

Refuses a repetition that is not exactly the password typed first (`PASSWORDS_DIFFER`): for a
front end that checks the first entry's rules before it asks for the repetition.

```rust
pub fn require_same(typed: &str, repeat: &str) -> Result<(), MhfeError>
```

### Function `chosen_password`

The password a person typed for a new container or wallet, after the review choice they made:
`choice` applies a correction or repair the review offered, and `None` keeps the text as typed.

```rust
pub fn chosen_password(typed: &str, choice: Option<ReviewChoice>) -> Result<LockedText, MhfeError>
```

### Function `typed_password`

The password a person typed, twice for a new one, checked as [`check_typed_twice`], then with
the review `choice` applied and the text that gives checked as a password again.

```rust
pub fn typed_password(
    typed: &str,
    repeat: Option<&str>,
    choice: Option<ReviewChoice>,
) -> Result<Password, MhfeError>
```

## Module `mhfe::eff`

The EFF large wordlist of 7,776 words, one for every roll of five dice, which the password
tools draw from: generated passwords, the password check word (MHFE-PASSWORD-CHECK-1) and the
strength estimate. The core holds the words, [`EFF_WORDS`]; the rest of what these tools read
of the list is here.

### Constant `LIST_SIZE`

Words in the list: 6^5, one for every roll of five dice.

```rust
pub const LIST_SIZE: usize = EFF_WORDS.len();
```

### Constant `MILLIBITS_PER_WORD`

log2(7776) = 12.925 bits per word, in thousandths, to state strengths without floats.

```rust
pub const MILLIBITS_PER_WORD: usize = 12_925;
```

### Constant `LONGEST_WORD`

The longest word of the list has nine letters.

```rust
pub const LONGEST_WORD: usize = 9;
```

### Function `index_of_rolls`

The word index that five dice digits select, read as a number in base 6 in the order of the
list; `None` unless the text is exactly five digits from 1 to 6, spaces around allowed.

```rust
pub fn index_of_rolls(rolls: &str) -> Option<usize>
```

## Module `mhfe::engine`

Argon2id as MHFE uses it: version 1.3, four lanes, a 16-byte salt, an empty secret and empty
associated data, and a 32-byte output. Only the memory and the number of passes change.

Native builds call mhfe-core's engine on RustCrypto's `argon2` ([`mhfe_core::NativeArgon2`]);
the WebAssembly build calls an Emscripten build of the vendored reference C code through
JavaScript.

### Constant `SALT_BYTES`

Length of the round salt `S_i`.

```rust
pub const SALT_BYTES: usize = 16;
```

### Constant `KEY_BYTES`

Length of the Argon2id output `K_i`.

```rust
pub const KEY_BYTES: usize = 32;
```

### Type alias `BrowserArgon2Check`

The startup part `argon2` of a page's Argon2 build.

```rust
#[cfg(all(feature = "browser-core", target_arch = "wasm32"))]
pub type BrowserArgon2Check<'a> = Argon2Check<PageArgon2<'a>>;
```

### Type alias `BrowserArgon2SizesCheck`

The full self-test's part `argon2-sizes` of a page's Argon2 build.

```rust
#[cfg(all(feature = "browser-core", target_arch = "wasm32"))]
pub type BrowserArgon2SizesCheck<'a> = Argon2SizesCheck<PageArgon2<'a>>;
```

### Type alias `NativeArgon2Check`

The startup part `argon2` of the native engine.

```rust
#[cfg(not(target_arch = "wasm32"))]
pub type NativeArgon2Check = Argon2Check<NativeAnswers>;
```

### Type alias `NativeArgon2SizesCheck`

The full self-test's part `argon2-sizes` of the native engine.

```rust
#[cfg(not(target_arch = "wasm32"))]
pub type NativeArgon2SizesCheck = Argon2SizesCheck<NativeAnswers>;
```

### Function `available_memory_bytes`

Free memory as the operating system reports it, or `None` where it gives no figure:
secret-protection-core's estimate, the least of the computer's free memory and the room left
under each limit the process is in, such as a container's control group on Linux or a job on
Windows.

```rust
#[cfg(not(target_arch = "wasm32"))]
pub fn available_memory_bytes() -> Option<u64>
```

### Function `check_can_run`

Checks, without allocating anything, that this build and computer can run `work`: the memory
level is supported and the memory is free.
A program calls it before asking for secrets and reserves the memory after the password is
encoded, the order the specification gives for creating a container.

```rust
#[cfg(not(target_arch = "wasm32"))]
pub fn check_can_run(work: WorkFactor) -> Result<(), MhfeError>
```

### Function `highest_available_level`

The highest memory level whose memory the computer reports as free, if it reports any.

```rust
#[cfg(not(target_arch = "wasm32"))]
pub fn highest_available_level() -> Option<u32>
```

### Function `reserve`

Checks that the computer can run `work`, reserves its memory once and starts the engine's
threads, four lanes and the four that start them; every round of the operation then reuses
them. A program enters mhfe-core's isolation first, which the threads inherit from the thread
that calls this. Errors: those of [`check_can_run`], then [`MhfeError::MemoryAllocation`] when
the system refuses the memory and [`MhfeError::Argon2`] when it refuses a thread.

```rust
#[cfg(not(target_arch = "wasm32"))]
pub fn reserve(work: WorkFactor) -> Result<NativeArgon2, MhfeError>
```

### Constant `HIGHEST_MEMORY_LEVEL`

The highest memory level this build supports: every level, since native builds are 64-bit.

```rust
#[cfg(not(target_arch = "wasm32"))]
pub const HIGHEST_MEMORY_LEVEL: u32 = WorkFactor::MAX_MEMORY_LEVEL;
```

## Module `mhfe::engine::browser`

Argon2id in the browser: the Emscripten build of the reference C code, which the worker
(web/core-worker.js) hands to the WebAssembly core as a JavaScript object.

### Constant `HIGHEST_BROWSER_MEMORY_LEVEL`

WebAssembly addresses at most 4 GiB, and the reference code limits a 32-bit build to 2 GiB of
Argon2 memory, so a browser supports memory level 0 only.

```rust
#[cfg(all(feature = "browser-core", target_arch = "wasm32"))]
pub const HIGHEST_BROWSER_MEMORY_LEVEL: u32 = 0;
```

### Struct `BrowserEngine`

The [`Argon2Engine`] of the browser package: every round through the page's Argon2 build.

```rust
#[cfg(all(feature = "browser-core", target_arch = "wasm32"))]
pub struct BrowserEngine {
    /* private fields */
}
```

Implements `Argon2Engine`.

#### `BrowserEngine::new`

```rust
// impl BrowserEngine
pub fn new(argon2: JsArgon2, work: WorkFactor) -> Result<Self, MhfeError>
```

Refuses memory levels a browser cannot provide before any memory is used.

#### `BrowserEngine::reserve`

```rust
// impl BrowserEngine
pub fn reserve(&self) -> Result<(), MhfeError>
```

Reserves the Argon2 work area now rather than at the first round: a session of several
operations then fails at once, before anything is asked, when the browser cannot give it.

#### `BrowserEngine::verify_known_answer`

```rust
// impl BrowserEngine
pub fn verify_known_answer(&self) -> Result<(), MhfeError>
```

Runs the known answer of the page's Argon2 build ([`BrowserArgon2Check::verify`]): an
operation calls it before its first round and after its last, so that a build that went
wrong in between, such as in the optimized code a browser makes of a long loop, is not
trusted with the result.

[`BrowserArgon2Check::verify`]: super::BrowserArgon2Check::verify

## Module `mhfe::memory`

Keeps the memory of a secret out of swap while it lives. An operating system may write any page
of a program to its swap space on disk, where it can outlast the program by years; a locked
page stays in memory. The buffer of a secret is the core's [`Secret`], whose pages hold nothing
else. Locking is best effort: a refusal leaves the secret as it was, and the browser build locks
nothing. Argon2's work area is locked only where the limit on locked memory holds all of it;
the program warns when swap is not encrypted.

### Struct `LockedText`

Text that is secret, or may be: a password, a phrase, a passphrase, or an answer read the same
way as they are. Its buffer is locked before the text is written into it and stays locked
until the text is wiped, also after it is handed to the code that asked for it
(AUD-007-SEC003).

```rust
pub struct LockedText {
    /* private fields */
}
```

Implements `fmt::Write`, `Deref`.

#### `LockedText::build`

```rust
// impl LockedText
pub fn build<E>(
    capacity: usize,
    fill: impl FnOnce(&mut Self) -> Result<(), E>,
) -> Result<Self, E>
```

A text that `fill` writes, with [`LockedText::push`] and [`LockedText::push_str`], into a
buffer of `capacity` bytes that is locked first. A `fill` that fails leaves it wiped.

#### `LockedText::copy_of`

```rust
// impl LockedText
pub fn copy_of(text: &str) -> Self
```

A copy of `text` in a buffer of its size, locked before the copy is written into it.

#### `LockedText::from_secret`

```rust
// impl LockedText
pub fn from_secret(line: Secret) -> Option<Self>
```

The text in `line`, which a front end read into it byte by byte, in the same buffer and
under the same lock; `None`, with the line wiped, when it is not UTF-8.

#### `LockedText::push_str`

```rust
// impl LockedText
pub fn push_str(&mut self, text: &str)
```

Adds `text` at the end. It must fit: the buffer never grows, so it leaves no copy behind.

#### `LockedText::push`

```rust
// impl LockedText
pub fn push(&mut self, character: char)
```

Adds `character` at the end, as [`LockedText::push_str`] does.

#### `LockedText::is_locked`

```rust
// impl LockedText
pub fn is_locked(&self) -> bool
```

Whether the operating system keeps the text out of swap.

#### `LockedText::capacity`

```rust
// impl LockedText
pub fn capacity(&self) -> usize
```

The size of the buffer, which never changes.

### Constant `TYPED_LINE_BYTES`

The buffer a front end reads one typed line into, a secret possibly, reserved and locked at
this size so that it never moves: 8 KiB. Every valid answer is far shorter: a password has at
most 1024 bytes after NFKD normalization and at most 4096 as typed, since NFKD never shortens a
character count and a character takes at most four bytes.

```rust
pub const TYPED_LINE_BYTES: usize = 8192;
```

### Struct `LockProbe`

The self-check `memory-locking`: whether this process can keep a secret out of swap, tried on
a buffer of the size a front end locks for each typed line ([`TYPED_LINE_BYTES`]), so that a
pass says that buffer is locked, not only a smaller one (AUD-016-SEC002). It only warns: a
refusal leaves secrets working but able to reach swap. Each buffer is locked as it is made, and
[`LockedText::is_locked`] tells whether that one was.

```rust
pub struct LockProbe {
    /* private fields */
}
```

Implements `Default`, `crate::self_check::ComponentCheck`.

#### `LockProbe::of`

```rust
// impl LockProbe
pub const fn of(bytes: usize) -> Self
```

The probe of a buffer of `bytes` bytes.

## Module `mhfe::new_password`

New passwords: random words from the EFF large wordlist, five words and their check word
(MHFE-PASSWORD-CHECK-1), or random characters. Words come from a [`RandomSource`] or from real
dice; characters only from a random source.

### Enum `NewPasswordError`

Why a new password is refused: each variant is the [`MhfeError`] of the same name, whose text
and code it has.

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewPasswordError {
    /// A generated password of this size is not offered.
    InvalidPasswordSize(String),
    /// Dice digits for a word are not five digits from 1 to 6; the value names the word.
    InvalidDiceRolls(usize),
    /// A request that the generator does not take; the text says which.
    InvalidRequest(String),
    /// The random source failed or gave bytes that cannot be random.
    RandomFailed(String),
    /// A fault of the program itself.
    Internal(String),
}
```

### Constant `DEFAULT_WORDS`

Words of a password by default: about 64.6 bits.

```rust
pub const DEFAULT_WORDS: usize = 5;
```

### Constant `RECOMMENDED_WORDS`

Fewer words are weak: four give about 51.7 bits.

```rust
pub const RECOMMENDED_WORDS: usize = 4;
```

### Constant `MOST_WORDS`

The most words a generated password may have.

```rust
pub const MOST_WORDS: usize = 32;
```

### Constant `CHARACTERS`

The characters of a character password: digits, capital and small letters without those
easily confused when read back from paper (0 and O, 1, l and I).

```rust
pub const CHARACTERS: &[u8; 57] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
```

### Constant `MILLIBITS_PER_CHARACTER`

log2(57) = 5.833 bits per character, in thousandths.

```rust
pub const MILLIBITS_PER_CHARACTER: usize = 5_833;
```

### Constant `MILLIBITS_PER_BIT`

The strengths here are counted in thousandths of a bit, so that they add up exactly.

```rust
pub const MILLIBITS_PER_BIT: u32 = 1_000;
```

### Constant `DEFAULT_CHARACTERS`

Sixteen characters by default: about 93.3 bits.

```rust
pub const DEFAULT_CHARACTERS: usize = 16;
```

### Constant `RECOMMENDED_CHARACTERS`

Fewer characters are weak: twelve give about 70.0 bits. The strength estimate counts a random
letter as 4.7 bits rather than 5.8, so twelve also pass there.

```rust
pub const RECOMMENDED_CHARACTERS: usize = 12;
```

### Constant `MOST_CHARACTERS`

The most characters a generated character password may have.

```rust
pub const MOST_CHARACTERS: usize = 64;
```

### Struct `PasswordRecipe`

A kind and size of password, checked when it is made.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordRecipe {
    /* private fields */
}
```

#### `PasswordRecipe::words`

```rust
// impl PasswordRecipe
pub fn words(count: usize) -> Result<Self, NewPasswordError>
```

`count` random words, 1 to 32.

#### `PasswordRecipe::check_word`

```rust
// impl PasswordRecipe
pub fn check_word() -> Self
```

Five random words and their check word.

#### `PasswordRecipe::characters`

```rust
// impl PasswordRecipe
pub fn characters(count: usize) -> Result<Self, NewPasswordError>
```

`count` random characters, 1 to 64.

#### `PasswordRecipe::drawn_words`

```rust
// impl PasswordRecipe
pub fn drawn_words(&self) -> usize
```

The words drawn at random or rolled, the check word not counted; 0 for characters.

#### `PasswordRecipe::has_check_word`

```rust
// impl PasswordRecipe
pub fn has_check_word(&self) -> bool
```

Whether the password ends with a check word (MHFE-PASSWORD-CHECK-1).

#### `PasswordRecipe::is_characters`

```rust
// impl PasswordRecipe
pub fn is_characters(&self) -> bool
```

Whether the password is made of random characters rather than words.

#### `PasswordRecipe::millibits`

```rust
// impl PasswordRecipe
pub fn millibits(&self) -> usize
```

The strength in thousandths of a bit; the check word adds none.

#### `PasswordRecipe::summary`

```rust
// impl PasswordRecipe
pub fn summary(&self) -> String
```

What the recipe makes, as a person reads it: "5 words from the EFF list, about 64.6 bits",
"5 words from the EFF list and a check word, about 64.6 bits" or "16 random characters,
about 93.3 bits".

#### `PasswordRecipe::is_weak`

```rust
// impl PasswordRecipe
pub fn is_weak(&self) -> bool
```

Whether the password is shorter than recommended.

#### `PasswordRecipe::make`

```rust
// impl PasswordRecipe
pub fn make(&self, source: &mut dyn RandomSource) -> Result<NewPassword, NewPasswordError>
```

Makes the password from a random source, which is probed first ([`check_source`]): a
source that fills nothing or repeats itself is refused before anything is drawn.

#### `PasswordRecipe::make_from_rolls`

```rust
// impl PasswordRecipe
pub fn make_from_rolls(&self, rolls: &str) -> Result<NewPassword, NewPasswordError>
```

Makes a word password from dice: `rolls` holds five digits from 1 to 6 per drawn word,
groups separated by spaces. Characters cannot come from dice.

#### `PasswordRecipe::make_from_indexes`

```rust
// impl PasswordRecipe
pub fn make_from_indexes(
    &self,
    next_index: &mut dyn FnMut(usize) -> Result<usize, NewPasswordError>,
) -> Result<NewPassword, NewPasswordError>
```

Makes a word password, asking `next_index` for the list index of each drawn word, from 1;
the command-line tool asks the person for dice digits there. A character recipe has no
words and is refused.

### Struct `NewPassword`

A password just made, held locked and wiped when dropped.

```rust
pub struct NewPassword {
    /* private fields */
}
```

#### `NewPassword::text`

```rust
// impl NewPassword
pub fn text(&self) -> &str
```

The password, as it is written down.

#### `NewPassword::recipe`

```rust
// impl NewPassword
pub fn recipe(&self) -> PasswordRecipe
```

The recipe the password was made from.

### Function `word_bits`

The strength of `count` dice words as [`bits_text`] writes it: "64.6" for five.

```rust
pub fn word_bits(count: usize) -> String
```

### Function `character_bits`

The strength of `count` random characters as [`bits_text`] writes it: "93.3" for sixteen.

```rust
pub fn character_bits(count: usize) -> String
```

### Function `bits_text`

"64.6" for 64,625 millibits: a strength in bits, rounded to one decimal.

```rust
pub fn bits_text(millibits: usize) -> String
```

### Function `word_index_of_rolls`

The list index of drawn word `number`, from 1, from its five dice digits as typed
(`INVALID_DICE_ROLLS` for that word unless they are five digits from 1 to 6).

```rust
pub fn word_index_of_rolls(number: usize, rolls: &str) -> Result<usize, NewPasswordError>
```

## Module `mhfe::operation`

Long operations and how they report their progress. A long operation runs one or more `Mhfe`
calls of twelve Argon2 rounds each. Before every round it reports the stage the round belongs
to and the round's number in the whole operation, so that a front end can show a bar for each
stage and stop the operation between any two rounds.

### Enum `Stage`

What a long operation is doing when it reports a round.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Recovering a phrase, or a hidden wallet, from a container: twelve rounds.
    Recover,
    /// Encrypting a phrase into a new container: twelve rounds.
    Encrypt,
    /// Checking a new container: twelve rounds that recover it again and compare the result with
    /// the original, before anything relies on it.
    Check,
    /// Comparing a recovered phrase with a reference of the wallet. It follows the rounds of a
    /// recovery and may take seconds: an address is searched for among thousands.
    Compare,
}
```

#### `Stage::name`

```rust
// impl Stage
pub fn name(self) -> &'static str
```

The stage's name in the browser API: "recover", "encrypt", "check" or "compare".

### Type alias `StageCallback`

Called before each round of a long operation with its stage, the number of the round about to
start in the whole operation and the number of rounds of the whole operation: 12 for a
recovery and 24 for an encryption with its check, while an operation of several such calls
counts all their rounds, such as 36 for a recovery followed by an encryption.
[`Stage::Compare`] follows the last round of a recovery and repeats that round's number.
`Break` stops the operation before that round or comparison, as a
[`ProgressCallback`](crate::ProgressCallback) does.

```rust
pub type StageCallback<'a> = &'a mut dyn FnMut(Stage, u32, u32) -> crate::Outcome;
```

### Enum `WalletPassphrase`

What is known of the wallet's BIP39 passphrase when a container is made. MHFE encrypts the
phrase alone, so a wallet with a passphrase still needs it, and [`Keep`] names it.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletPassphrase {
    /// The wallet has one, such as the passphrase a page typed for a phrase it drew.
    Present,
    /// The wallet has none.
    Absent,
    /// Not known, as where a front end does not ask: [`Keep`] then names any passphrase the
    /// wallet may have.
    Unknown,
}
```

Implements `From<bool>`, `From<Option<bool>>`.

### Struct `Keep`

What the owner keeps of a new container. Only what is needed to open it: its words and the
password, the BIP39 passphrase of a wallet that has one or may have one, the repair words if
made, a setting changed from its default, and the word count when automatic detection would
misread the phrase (AUD-003-DOC002). With the defaults and a wallet known to have no
passphrase, 24 words and the password are all.

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keep {
    /* private fields */
}
```

#### `Keep::new`

```rust
// impl Keep
pub fn new(
    work: WorkFactor,
    container_words: usize,
    passphrase: WalletPassphrase,
    repair_words: bool,
    word_count_to_note: Option<usize>,
) -> Self
```

The list for a container of `container_words` made at `work`, for a wallet with, without or
perhaps with a BIP39 `passphrase`; `word_count_to_note` is the original's length when
automatic detection would also accept another one.

#### `Keep::items`

```rust
// impl Keep
pub fn items(&self) -> &[KeepItem]
```

The things to keep, in the order they are shown.

### Enum `KeepItem`

One thing to keep, in the order [`Keep`] lists them.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepItem {
    /// The container's words, this many.
    ContainerWords(usize),
    /// The password that opens the container.
    Password,
    /// The wallet's BIP39 passphrase, which belongs to the wallet whether checked or not.
    Passphrase,
    /// Any BIP39 passphrase of the wallet, where it is not known whether it has one; in the place
    /// of [`KeepItem::Passphrase`].
    PassphraseIfAny,
    /// The repair words, kept apart from the container phrase.
    RepairWords,
    /// The PIM, where it is not the default 0.
    Pim(u32),
    /// The memory level, where it is not the default 0.
    MemoryLevel(u32),
    /// The original phrase's word count, to choose at recovery.
    WordCount(usize),
}
```

### Struct `Encryption`

An encryption with its check (creation steps 1 to 6 of the specification), and the repair words
of the new container phrase. Everything that can be refused is refused when it is made, before
any Argon2 work.

```rust
pub struct Encryption {
    /* private fields */
}
```

#### `Encryption::new`

```rust
// impl Encryption
pub fn new(
    original: &str,
    suite: Suite,
    repair_word_count: Option<usize>,
) -> Result<Self, MhfeError>
```

An encryption of `original` into a container of `suite`, with `repair_word_count` repair
words if given.

#### `Encryption::run`

```rust
// impl Encryption
pub fn run<E: Argon2Engine>(
    &self,
    mhfe: &mut Mhfe<E>,
    original: &str,
    password: &Password,
    progress: StageCallback,
    on_unverified: &mut dyn FnMut(&str) -> crate::Outcome,
) -> crate::Outcome<Sealed>
```

Encrypts `original` (rounds 1 to 12, [`Stage::Encrypt`]), makes the repair words, gives the
container to `on_unverified` so that a person can write it down while the check runs, and
checks it (rounds 13 to 24, [`Stage::Check`]). The repair words come out only with the
checked result: a card is given out only for a container whose check passed.

### Struct `Sealed`

A new container whose check has passed, with its repair words if made.

```rust
pub struct Sealed {
    /* private fields */
}
```

#### `Sealed::container`

```rust
// impl Sealed
pub fn container(&self) -> &str
```

The container's words.

#### `Sealed::suite`

```rust
// impl Sealed
pub fn suite(&self) -> Suite
```

The suite the container was made with.

#### `Sealed::container_words`

```rust
// impl Sealed
pub fn container_words(&self) -> usize
```

The number of the container's words.

#### `Sealed::repair_words`

```rust
// impl Sealed
pub fn repair_words(&self) -> Option<&str>
```

The repair words, given out only once the check has passed.

#### `Sealed::built_in_check`

```rust
// impl Sealed
pub fn built_in_check(&self) -> bool
```

Whether a recovery of this container checks the phrase on its own: a 12- to 21-word phrase
in a 24-word container carries a built-in check; a 24-word phrase and a same-length
container do not.

#### `Sealed::other_lengths`

```rust
// impl Sealed
pub fn other_lengths(&self) -> &[usize]
```

The other lengths that automatic detection would also accept, almost always none: when not,
the owner notes the word count and chooses it at recovery.

#### `Sealed::keep`

```rust
// impl Sealed
pub fn keep(&self, work: WorkFactor, passphrase: WalletPassphrase) -> Keep
```

What the owner keeps, for a container made at `work`, with what is known of the wallet's
BIP39 `passphrase`.

## Module `mhfe::password`

What mhfe-core leaves to its host of a password that arrives as bytes: reading them as text.
The encoding of the specification, `P_enc`, is [`Password`].

### Function `from_utf8`

Same as [`Password::new`] for a password that arrives as UTF-8 bytes, as from a browser. The
bytes are validated where they lie, so that no second buffer holds the password. Errors:
[`MhfeError::InvalidPasswordUtf8`], then those of [`Password::new`].

```rust
pub fn from_utf8(bytes: &[u8]) -> Result<Password, MhfeError>
```

## Module `mhfe::random`

Randomness from the host. The library draws nothing by itself: the command-line tool passes the
operating system's generator and the browser binding passes `crypto.getRandomValues`, both as
a [`RandomSource`]. Every draw goes through [`uniform_below`], so no index is biased.

### Function `check_spread`

Refuses a source whose bytes are not spread as random bytes are: 1,024 bytes with fewer than
200 different values, or one value more than 40 times. It catches a source stuck on a few
values, a counter or a narrow generator, before it is trusted. The bytes are wiped.

```rust
#[cfg(any(not(target_arch = "wasm32"), feature = "browser-passwords"))]
pub fn check_spread(source: &mut dyn RandomSource) -> Result<(), MhfeError>
```

### Struct `RandomSourceCheck`

The `random-source` check.

```rust
#[cfg(any(not(target_arch = "wasm32"), feature = "browser-passwords"))]
pub struct RandomSourceCheck<'a> {
    /* private fields */
}
```

Implements `ComponentCheck`.

#### `RandomSourceCheck::new`

```rust
// impl<'a> RandomSourceCheck<'a>
pub fn new(live: Option<&'a mut dyn RandomSource>) -> Self
```

The check of the source checks, and in the full self-test of `live`, the source the
program draws from: the operating system's generator, or the page's
`crypto.getRandomValues`.

### Trait `RandomSource`

Fills byte buffers with uniformly random bytes.

```rust
pub trait RandomSource {
    /// Fills `bytes` completely, or fails with [`MhfeError::RandomFailed`].
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), MhfeError>;
}
```

### Function `check_source`

Refuses a source that cannot be random: two probes of 32 bytes that are equal, or all zero.
It catches a host that fills a copy instead of the buffer, or a stub, before anything secret is
drawn from it; the probes are wiped.

```rust
pub fn check_source(source: &mut dyn RandomSource) -> Result<(), MhfeError>
```

### Function `uniform_below`

An unbiased number below `n`, which is from 2 to 65,536. It takes the fewest bytes that hold
`n` values and uses only the largest multiple of `n` they hold, drawing again above it: for
57 characters one byte, of which 228 values are used; for 7,776 words two bytes, of which
62,208 are used. Another `n` is refused (INVALID_REQUEST). At least half the values are used, so
a working source gives one within [`MOST_DRAWS`] draws but for a chance below 2^-64; a source
that does not is refused (RANDOM_FAILED).

```rust
pub fn uniform_below(source: &mut dyn RandomSource, n: usize) -> Result<usize, MhfeError>
```

### Constant `MOST_DRAWS`

The draws [`uniform_below`] makes at most for one number.

```rust
pub const MOST_DRAWS: usize = 64;
```

## Module `mhfe::rekey`

Rekey: a container recovered with the old password and settings and sealed again with new ones
(the specification's re-encryption rules). The guard of a rekey lives here, for every front
end: the length of the phrase, the confirmation that the recovered phrase is the wallet's (rule
I14), and a new password or settings that actually change the container.

### Struct `ConfirmedPhrase`

A phrase recovered for a rekey and confirmed, with whether its wallet has a BIP39 passphrase,
which the new container's keep list names. One confirmed by [`Confirmation::Owner`] awaits the
owner's explicit yes, given with [`ConfirmedPhrase::confirmed_by_owner`], and is not sealed
before it (the specification's re-encryption rules).

```rust
pub struct ConfirmedPhrase {
    /* private fields */
}
```

#### `ConfirmedPhrase::phrase`

```rust
// impl ConfirmedPhrase
pub fn phrase(&self) -> &RecoveredPhrase
```

The recovered phrase.

#### `ConfirmedPhrase::awaits_owner`

```rust
// impl ConfirmedPhrase
pub fn awaits_owner(&self) -> bool
```

Whether the phrase still waits for the owner, who compares it with their backup or enters
it into their wallet.

#### `ConfirmedPhrase::confirmed_by_owner`

```rust
// impl ConfirmedPhrase
pub fn confirmed_by_owner(self) -> Self
```

The phrase once the owner has answered yes, explicitly: only then may it be sealed.

#### `ConfirmedPhrase::wallet_has_passphrase`

```rust
// impl ConfirmedPhrase
pub fn wallet_has_passphrase(&self) -> bool
```

Whether the wallet has a BIP39 passphrase, always known after a rekey's recovery;
[`crate::operation::Sealed::keep`] takes it as a [`crate::operation::WalletPassphrase`].

### Struct `Rekey`

One rekey of one container.

```rust
pub struct Rekey {
    /* private fields */
}
```

#### `Rekey::new`

```rust
// impl Rekey
pub fn new(
    container: &str,
    length: PhraseLength,
    old_password: Password,
    old_work: WorkFactor,
) -> Result<Self, MhfeError>
```

A rekey of `container`, whose phrase has the given `length`: a stated word count, or
[`PhraseLength::Detect`] to detect it after the recovery (`detection`). A
same-length container has its own length only. Nothing is destroyed: the old container
keeps opening every wallet with its old passwords, so that a front end warns that funds at
the old addresses of the wallets other passwords open on it are moved before the old
container and its passwords are deleted. Everything is checked here, before any Argon2
work.

#### `Rekey::set_length`

```rust
// impl Rekey
pub fn set_length(&mut self, length: PhraseLength) -> Result<(), MhfeError>
```

States the length of the phrase, as the owner does after a recovery that found several
([`MhfeError::AmbiguousLength`], [`Rekey::owner_lengths_after`]): refused, as by
[`Rekey::new`], when the container cannot have it.

#### `Rekey::confirmation_needed`

```rust
// impl Rekey
pub fn confirmation_needed(&self) -> ConfirmationNeeded
```

How the recovered phrase must be confirmed: by its built-in check at a stated 12- to 21-word
length, or by the wallet or its owner, also for a detected length.

#### `Rekey::owner_lengths_after`

```rust
// impl Rekey
pub fn owner_lengths_after(
    &self,
    recovered: &RecoveredForRekey,
    refusal: &MhfeError,
) -> Result<Option<Vec<usize>>, MhfeError>
```

After `refusal`, a confirmation of this rekey refused on `recovered`: whether another may
follow on the same recovery, without its rounds again (AUD-017-UI002), and at which lengths
the owner may then compare the phrase shown with their backup. `None` for a refusal that
ends the rekey; otherwise those lengths, empty where only a receiving address or the
fingerprint tells the readings apart, and a front end offers the owner only when there are
some. After [`MhfeError::AmbiguousLength`] the owner states one of them
([`Rekey::set_length`]); after [`MhfeError::LengthDiffers`] it is the stated length, at
which the owner is shown the reading the built-in check found.

#### `Rekey::check_new`

```rust
// impl Rekey
pub fn check_new(
    &self,
    new_password: &Password,
    new_work: WorkFactor,
) -> Result<(), MhfeError>
```

Refuses a new password and settings that would give the old container again: with the same
settings the password must differ, compared after normalization, as the cipher takes it.

#### `Rekey::recover`

```rust
// impl Rekey
pub fn recover<E: Argon2Engine>(
    &self,
    mhfe: &mut Mhfe<E>,
    confirmation: Confirmation<'_>,
    wallet_has_passphrase: Option<bool>,
    progress: StageCallback<'_>,
) -> crate::Outcome<ConfirmedPhrase>
```

Recovers the phrase with the old password (rounds 1 to 12 of 36), confirmed as
`confirmation` says, under the length rules of recovery: [`Rekey::recover_state`], then
[`Rekey::confirm`]. A front end that asks again after a refused confirmation calls the two
itself, so that the rounds run once.

#### `Rekey::check_confirmation`

```rust
// impl Rekey
pub fn check_confirmation(
    &self,
    confirmation: &Confirmation<'_>,
    wallet_has_passphrase: Option<bool>,
) -> Result<bool, MhfeError>
```

Judges `confirmation` and the caller's statement whether the wallet has a BIP39 passphrase
before any Argon2 work, as [`Rekey::recover`] does: the confirmation first, as the recovery
would refuse it, then the statement, and returns the answer ([`Rekey::confirm`] says when a
statement is required or refused). A front end that confirms again on the same recovery
judges them with the first confirmation and keeps the answer for every confirmation that
follows, as the command-line tool asks it once.

#### `Rekey::recover_state`

```rust
// impl Rekey
pub fn recover_state<E: Argon2Engine>(
    &self,
    mhfe: &mut Mhfe<E>,
    confirmation: Confirmation<'_>,
    progress: StageCallback<'_>,
) -> crate::Outcome<RecoveredForRekey>
```

The recovery of a rekey (rounds 1 to 12 of 36): the old container's state, from which
[`Rekey::confirm`] takes the phrase once confirmed, as often as a confirmation is refused,
without the rounds again. `confirmation` is the first one the caller will give, refused
here before any Argon2 work if it cannot confirm a phrase of the rekey's length.

#### `Rekey::confirm`

```rust
// impl Rekey
pub fn confirm(
    &self,
    recovered: &RecoveredForRekey,
    confirmation: Confirmation<'_>,
    wallet_has_passphrase: Option<bool>,
    progress: StageCallback<'_>,
) -> crate::Outcome<ConfirmedPhrase>
```

The phrase of the rekey's length from `recovered`, once `confirmation` confirms it
([`RecoveredForRekey::confirm`]). The built-in check confirms a short phrase at the length
it finds only when that length was stated; else the rekey is refused with
[`MhfeError::LengthDiffers`], and a receiving address or the fingerprint must confirm it,
which tells every reading apart (AUD-015-FUN001). With the length detected the built-in
check alone is refused (AUD-017-FUN001). [`Confirmation::Owner`] returns the phrase for the
owner to compare with their backup, awaiting the owner ([`ConfirmedPhrase::awaits_owner`]):
it is sealed only after [`ConfirmedPhrase::confirmed_by_owner`], an explicit yes. The
caller says first when the check found another length than the one stated
([`crate::RecoveredPhrase::stated_words`]).

`wallet_has_passphrase` is what the caller states about the wallet's BIP39 passphrase. A
reference compared with a passphrase shows that the wallet has one, and a statement that
says otherwise is refused. Nothing else shows it, so there it must be stated: not the
built-in check, not the owner, and not a reference without a passphrase, which matches the
phrase's wallet without one even when the owner's funds are under a passphrase.

#### `Rekey::seal`

```rust
// impl Rekey
pub fn seal<E: Argon2Engine>(
    &self,
    mhfe: &mut Mhfe<E>,
    confirmed: &ConfirmedPhrase,
    new_password: &Password,
    repair_word_count: Option<usize>,
    progress: StageCallback<'_>,
    on_unverified: &mut dyn FnMut(&str) -> crate::Outcome,
) -> crate::Outcome<Sealed>
```

Seals the recovered and confirmed `phrase` with the new password at the settings of `mhfe`
(rounds 13 to 36), in a container of the old one's kind, with `repair_word_count` repair
words if given. The settings are the engine's own, so that the refusal of the old password
and settings judges what the encryption really uses. The old `Mhfe` should be dropped
before `mhfe` is made, so that both work areas are never reserved at once.

## Module `mhfe::repair`

Repair words for a container phrase: the optional profile MHFE-REPAIR-1 of the specification
(README, "Optional repair words"), outside suites 3 and 4.

A written container phrase can fade, rust, be scratched or be copied with a wrong word. A few
extra English BIP39 words, kept on a card apart from the container phrase, let any program
repair it without the password and without Argon2. [`mhfe_core::repair`] holds the code, byte
for byte; this module holds mhfe's refusals and what a container phrase as typed is.

The card holds nothing secret beyond what the container phrase holds: with the container phrase,
it adds nothing; on its own it gives k of the container phrase's word values in mixed form. But
a container is what a guesser of passwords needs, and the card repairs a damaged or partial copy
of the container phrase for whoever has both, as it does for the owner. It belongs apart from
the container phrase, so that one accident or one thief does not take both, and is guarded like
the container phrase.

### Enum `RepairError`

Why the repair module refuses: each variant is the [`MhfeError`] of the same name, whose text
and code it has.

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairError {
    /// A container phrase that cannot be read, such as one of the wrong word count.
    InvalidContainer(String),
    /// Repair words that are not 2, 4, 6 or 8 English BIP39 words.
    InvalidRepairWords(String),
    /// No repair within the bound of the repair words passes the BIP39 checksum.
    RepairNotPossible {
        /// The number of repair words given.
        repair_words: usize,
    },
    /// A refusal of the core's code that a front end cannot cause.
    Internal(String),
}
```

### Constant `RECOMMENDED_REPAIR_WORDS`

Four repair words repair four unreadable words or two wrong ones: enough for the usual damage
of a container phrase at a card of four words.

```rust
pub const RECOMMENDED_REPAIR_WORDS: usize = 4;
```

### Function `capacity`

What a card of `count` repair words repairs: as many unreadable words, or half as many wrong
ones.

```rust
pub fn capacity(count: usize) -> (usize, usize)
```

### Function `require_count`

Refuses a number of repair words that no card has (`INVALID_REPAIR_WORDS`): 2, 4, 6 or 8
([`Card::SIZES`]).

```rust
pub fn require_count(count: usize) -> Result<(), RepairError>
```

### Function `repair_words`

The `count` repair words of `container`, refusing a count as [`require_count`] does.

```rust
pub fn repair_words(container: &Phrase, count: usize) -> Result<Card, RepairError>
```

### Enum `ContainerReading`

What a container phrase as typed is, before anything is computed with it: a container as it
stands, or words that its repair words may repair. A front end that reads a container asks for
the card at once when the owner marked words with `?`, and offers it when the words have a
container's length but are not a container, which may be a typing mistake as well.

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContainerReading {
    /// A valid container: nothing to repair.
    Container,
    /// Words typed as `?`: the owner marked them as unreadable. `unreadable` lists every word that
    /// cannot be read, from 1, words outside the BIP39 list included.
    Marked {
        /// The places of the unreadable words, counted from 1.
        unreadable: Vec<usize>,
    },
    /// A container's length, but not a container: a word outside the BIP39 list or a BIP39
    /// checksum that fails, from a typing mistake or from a damaged or miscopied container phrase.
    NotAContainer,
    /// Not 12, 15, 18, 21 or 24 words, `?` included: nothing that repair words could repair.
    WrongLength(usize),
}
```

#### `ContainerReading::read`

```rust
// impl ContainerReading
pub fn read(written: &str) -> Self
```

Reads `written` as [`repair`] reads a container phrase: `?` for a word that cannot be read,
any spacing and letter case, and the first four letters of a word.

#### `ContainerReading::can_be_repaired`

```rust
// impl ContainerReading
pub fn can_be_repaired(&self) -> bool
```

Whether repair words may make a container of these words.

### Constant `UNREADABLE`

What stands for a word that cannot be read, on the container phrase and on the card.

```rust
pub const UNREADABLE: &str = "?";
```

### Constant `PROFILE`

The name of the profile, which the card carries; a reader of a card skips it.

```rust
pub const PROFILE: &str = "MHFE-REPAIR-1";
```

### Function `repair`

Repairs a container from its words as read from the container phrase and its repair words as
read from the card. A word that cannot be read is typed as `?`; a word that is not in the
English BIP39 list counts as unreadable too, and the first four letters of a word are enough, as
for a container. Fails when no repair within the code's bound gives a container that passes its
BIP39 checksum. Damage beyond the bound, or a card of another container phrase, usually fails
so, but can also give another container that passes the checksum: a repair does not show that
the card belongs to the container phrase or that the container is the original, which only a
rehearsal against the wallet does (AUD-008-DOC001).

```rust
pub fn repair(written: &str, card: &str) -> Result<Repaired, RepairError>
```

### Function `positions`

The positions of the repaired words, from 1, in order: those of the card with `on_card`, those
of the container phrase without.

```rust
pub fn positions(repaired: &Repaired, on_card: bool) -> Vec<usize>
```

### Function `card_text`

The words of a card as written: the profile's name and the numbers such as "1/4" before each
word are left out, so that a card can be typed as it is.

```rust
pub fn card_text(card: &str) -> String
```

## Module `mhfe::search`

The search for words missing from a container phrase when its repair words are lost. Every
word the BIP39 checksum allows in place of each missing one makes a candidate container, and
each candidate is compared with what the owner knows of a wallet:

- of the decoy wallet, the container itself typed into a wallet: its master key fingerprint,
  which MHFE shows under every container it makes, or one of its receiving addresses. Each
  candidate is compared as it is, without the password and without Argon2, so that even two
  missing words of 24 are found in a few minutes at most;
- of the owner's wallet, the original seed phrase: its fingerprint or an address. Each
  candidate is recovered with the password first, a full recovery with Argon2, one to two
  minutes at the default settings, so that only one missing word is searched: about 8
  candidates in 24 words, 128 in 12; two would take weeks.

The words typed are read as for a repair: `?` marks a missing word, and beside it so does a word
outside the BIP39 list; the first four letters of a word are enough. A candidate that matches
proves only what the reference proves: an address strongly, a fingerprint with 32 bits.

### Constant `MAX_MISSING_FOR_DECOY`

The most missing words a search with the decoy wallet looks for: two make about 16,384
candidates of 24 words, each compared in a few milliseconds.

```rust
pub const MAX_MISSING_FOR_DECOY: usize = 2;
```

### Constant `DECOY_SCAN_GAP`

How many receiving and change addresses of the first account a search with the decoy wallet
covers for two missing words, unless told otherwise: the gap of unused addresses a wallet
leaves before it stops looking (BIP44).

```rust
pub const DECOY_SCAN_GAP: u32 = 20;
```

### Type alias `CandidateProgress`

Hears how far a search that compares candidates has come: `(done, count)`; `Break` stops it.

```rust
pub type CandidateProgress<'a> = &'a mut dyn FnMut(usize, usize) -> crate::Outcome;
```

### Type alias `RecoveryProgress`

Hears every round of a search that recovers each candidate: `(candidate, count, round,
rounds)`; `Break` stops it.

```rust
pub type RecoveryProgress<'a> = &'a mut dyn FnMut(usize, usize, u32, u32) -> crate::Outcome;
```

### Constant `MAX_MISSING_FOR_WALLET`

The most missing words a search with the owner's wallet looks for: each candidate takes a full
recovery, so one word, about 8 candidates of 24 words, takes minutes and two would take weeks.

```rust
pub const MAX_MISSING_FOR_WALLET: usize = 1;
```

### Struct `ContainerSearch`

A container phrase with missing words and every candidate container the BIP39 checksum allows.

```rust
pub struct ContainerSearch {
    /* private fields */
}
```

#### `ContainerSearch::new`

```rust
// impl ContainerSearch
pub fn new(written: &str) -> Result<Self, MhfeError>
```

Reads `written` as a repair reads it and lists the candidates. Words must be marked
missing (`INVALID_REQUEST` otherwise), at most [`MAX_MISSING_FOR_DECOY`] of them
(`TOO_MANY_MISSING_WORDS`).

#### `ContainerSearch::missing`

```rust
// impl ContainerSearch
pub fn missing(&self) -> Vec<usize>
```

The positions of the missing words, from 1.

#### `ContainerSearch::count`

```rust
// impl ContainerSearch
pub fn count(&self) -> usize
```

How many candidate containers pass the BIP39 checksum.

#### `ContainerSearch::decoy_address_limits`

```rust
// impl ContainerSearch
pub fn decoy_address_limits(&self, scan_gap: u32) -> Result<SearchLimits, MhfeError>
```

Where [`ContainerSearch::search_decoy`] looks for an address without a path. The usual
2,000 addresses take under a second a candidate, hours for the 16,384 of two missing
words, so that for two it looks in the first account only, among its first `scan_gap`
receiving and as many change addresses: [`DECOY_SCAN_GAP`] by default, the gap of unused
addresses a wallet leaves, more for an address further on, at a cost that grows with it.
One missing word keeps the usual search. A front end states the scope before the work.

#### `ContainerSearch::search_decoy`

```rust
// impl ContainerSearch
pub fn search_decoy(
    &self,
    reference: &Reference<'_>,
    scan_gap: u32,
    on_progress: CandidateProgress<'_>,
) -> crate::Outcome<Option<Found>>
```

Compares every candidate, as the decoy wallet, with `reference`: an address, searched
within [`ContainerSearch::decoy_address_limits`] of `scan_gap` unless its path is given,
or a fingerprint, with the passphrase it names: none for the container typed into a
wallet as it is, the usual case, or the one the person says is used with the container
phrase. Natively the candidates are shared among the processor's cores, and the first
match stops them all; a WebAssembly build compares them in turn. `on_progress(done,
count)` hears how far the comparison has come and stops the search with `Break`.

#### `ContainerSearch::search_wallet`

```rust
// impl ContainerSearch
pub fn search_wallet<E: Argon2Engine>(
    &self,
    mhfe: &mut Mhfe<E>,
    password: &Password,
    reference: &Reference<'_>,
    on_progress: RecoveryProgress<'_>,
) -> crate::Outcome<Option<Found>>
```

Recovers every candidate with `password`, a full recovery each, until one matches
`reference` as [`crate::check`] compares it: an address or a fingerprint of the wallet, or
the original seed phrase's own checks ([`ContainerSearch::search_own_checks`]). Only
[`MAX_MISSING_FOR_WALLET`] missing word is searched (`TOO_MANY_MISSING_WORDS`), and a
reference that cannot tell the candidates apart is refused, both before any work.
`on_progress(candidate, count, round, rounds)` hears of every round and stops the search
with `Break`.

#### `ContainerSearch::offers_wallet_search`

```rust
// impl ContainerSearch
pub fn offers_wallet_search(&self) -> bool
```

Whether the original seed phrase's wallet can tell the candidates apart: with one missing
word, as each candidate costs a full recovery.

#### `ContainerSearch::offers_own_checks`

```rust
// impl ContainerSearch
pub fn offers_own_checks(&self) -> bool
```

Whether the original seed phrase's own checks can, as its wallet can, in a container that
carries them: a 24-word one, with the built-in check of a shorter original seed phrase or
a phrase drawn with the phrase + passphrase check.

#### `ContainerSearch::search_own_checks`

```rust
// impl ContainerSearch
pub fn search_own_checks<E: Argon2Engine>(
    &self,
    mhfe: &mut Mhfe<E>,
    password: &Password,
    passphrase: Option<&str>,
    on_progress: RecoveryProgress<'_>,
) -> crate::Outcome<Option<Found>>
```

Recovers every candidate with `password` and takes the one whose recovery passes a check
of the original seed phrase itself, with no fingerprint or address: the built-in check of
a 12- to 21-word original seed phrase, and with its BIP39 `passphrase` also the phrase +
passphrase check of a 24-word one drawn to pass it (16 bits, so a wrong
candidate passes about once in 65,536). A 24-word original seed phrase without that check
has neither, so that none of its candidates passes. A same-length container has no check
of its own (`NO_BUILT_IN_CHECK`), and an empty passphrase none to compare
(`WALLET_CHECK_NEEDS_PASSPHRASE`). One missing word only (`TOO_MANY_MISSING_WORDS`).
`on_progress` as for [`ContainerSearch::search_wallet`].

### Struct `Found`

A candidate that matched the reference.

```rust
pub struct Found {
    /// The container phrase, every word in full, one space apart.
    pub container: Zeroizing<String>,
    /// Each missing word as found, with its position from 1.
    pub words: Vec<(usize, &'static str)>,
    /// What the comparison found: for an address, the path where it was found.
    pub outcome: CheckOutcome,
}
```

## Module `mhfe::self_check`

Self-checks: every part of the program compared with its known answers, so that a broken build,
a faulty processor or memory, or a damaged table shows before anything secret is asked.

Each part brings its own check ([`ComponentCheck`]) in a `known_answers` module next to its
code, built only with that part; [`sets`] gathers them for each front end. A check compares
exact output with published test vectors, or with values from an independent implementation
that first reproduced a published vector, and gives each verifier a case it must refuse.

Two tiers: [`Tier::Startup`] runs at every start in about 0.3 s, without Argon2 at full size
and without live randomness; [`Tier::Full`] adds the slower cases for a self-test the person
asks for. MHFE's own published vectors at their full cost take minutes and gigabytes and stay
in [`crate::self_test`].

This module knows no feature, and only its tests hold vectors: it only runs checks and collects
their outcomes. It measures no time, since a clock is not available everywhere the library runs.

### Enum `Tier`

How much a self-check runs.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// The quick known answers of every start: about 0.3 s in all, before any secret is asked.
    Startup,
    /// Every startup case and the slower ones, for the self-test a person runs on request.
    Full,
}
```

#### `Tier::name`

```rust
// impl Tier
pub fn name(self) -> &'static str
```

The name the browser API uses: "startup" or "full".

#### `Tier::from_name`

```rust
// impl Tier
pub fn from_name(name: &str) -> Result<Self, MhfeError>
```

The tier of a name the browser API uses; another name is [`MhfeError::InvalidRequest`].

### Enum `ComponentOutcome`

What a check found. A detail never holds a secret, a coin's name, a vector's text or the text
of an [`MhfeError`]: it names a case by its number and what differed.

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ComponentOutcome {
    /// Every case gave its known answer.
    Passed,
    /// The part works, but a protection around it is weaker than it should be.
    Warning(String),
    /// The part cannot be checked here, for the reason given; it is not a failure.
    NotAvailable(String),
    /// The part was not checked in this run, for the reason given.
    NotRun(String),
    /// A case gave another answer, or the part could not compute it: do not use the program.
    Failed(String),
}
```

Implements `From<Result<(), String>>`.

#### `ComponentOutcome::name`

```rust
// impl ComponentOutcome
pub fn name(&self) -> &'static str
```

The name the browser API uses: "passed", "warning", "notAvailable", "notRun" or "failed".

#### `ComponentOutcome::detail`

```rust
// impl ComponentOutcome
pub fn detail(&self) -> Option<&str>
```

The reason or the case that differed; none for a pass.

#### `ComponentOutcome::is_failure`

```rust
// impl ComponentOutcome
pub fn is_failure(&self) -> bool
```

Whether the program must not be used: only [`ComponentOutcome::Failed`].

### Trait `ComponentCheck`

The self-check of one part of the program.

```rust
pub trait ComponentCheck {
    /// A stable identifier, such as "repair-words", for scripts and the browser API.
    fn id(&self) -> &'static str;
    /// The name a person reads, such as "Repair words (MHFE-REPAIR-1)". It names no coin.
    fn label(&self) -> &'static str;
    /// Whether the check belongs to `tier`; a check of the full self-test only says no to
    /// [`Tier::Startup`].
    fn runs_at(&self, tier: Tier) -> bool { … }
    /// Runs the cases of `tier` and tells what they gave.
    fn run(&mut self, tier: Tier) -> ComponentOutcome;
}
```

### Struct `ComponentResult`

The outcome of one part.

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentResult {
    /* private fields */
}
```

#### `ComponentResult::id`

```rust
// impl ComponentResult
pub fn id(&self) -> &'static str
```

The part's fixed identifier.

#### `ComponentResult::label`

```rust
// impl ComponentResult
pub fn label(&self) -> &'static str
```

The part's name, as a person reads it.

#### `ComponentResult::outcome`

```rust
// impl ComponentResult
pub fn outcome(&self) -> &ComponentOutcome
```

How the part's check ended.

### Struct `SelfCheckReport`

The outcomes of one run, in the order the checks ran.

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfCheckReport {
    /* private fields */
}
```

#### `SelfCheckReport::tier`

```rust
// impl SelfCheckReport
pub fn tier(&self) -> Tier
```

The tier that was run.

#### `SelfCheckReport::results`

```rust
// impl SelfCheckReport
pub fn results(&self) -> &[ComponentResult]
```

The outcome of each part, in the order the checks ran.

#### `SelfCheckReport::passed`

```rust
// impl SelfCheckReport
pub fn passed(&self) -> bool
```

Whether no part failed. A warning, a part not available here and a part not run do not
fail the run.

#### `SelfCheckReport::first_failure`

```rust
// impl SelfCheckReport
pub fn first_failure(&self) -> Option<&ComponentResult>
```

The first part that failed, if any.

### Function `failure_message`

The message of a part that failed, as every front end says it: what failed (such as "the
self-test failed"), the part's label and the detail, and the advice to stop. A detail that ends
a sentence of its own, as a browser's error text may, keeps one period (AUD-015-UI005).

```rust
pub fn failure_message(what: &str, label: &str, detail: &str) -> String
```

### Type alias `StartCallback`

Called with the identifier and the label of each check just before it runs, so that a front
end can name the part if the program stops inside it.

```rust
pub type StartCallback<'a> = &'a mut dyn FnMut(&'static str, &'static str);
```

### Type alias `ResultCallback`

Called with the outcome of each check as soon as it is known.

```rust
pub type ResultCallback<'a> = &'a mut dyn FnMut(&ComponentResult);
```

### Struct `SelfCheck`

A set of checks, each part once, run in the order they were added.

```rust
#[derive(Default)]
pub struct SelfCheck<'a> {
    /* private fields */
}
```

#### `SelfCheck::new`

```rust
// impl<'a> SelfCheck<'a>
pub fn new() -> Self
```

An empty set.

#### `SelfCheck::with`

```rust
// impl<'a> SelfCheck<'a>
pub fn with(mut self, check: impl ComponentCheck + 'a) -> Self
```

Adds `check`, unless a check with its identifier is in the set already.

#### `SelfCheck::merge`

```rust
// impl<'a> SelfCheck<'a>
pub fn merge(mut self, other: SelfCheck<'a>) -> Self
```

Adds the checks of `other` that this set does not have yet, in their order.

#### `SelfCheck::skip`

```rust
// impl<'a> SelfCheck<'a>
pub fn skip(mut self, ids: &[&str]) -> Self
```

Leaves out the checks with these identifiers, such as parts that another module of the
same page has checked already.

#### `SelfCheck::ids`

```rust
// impl<'a> SelfCheck<'a>
pub fn ids(&self) -> Vec<&'static str>
```

The identifiers of the checks, in their order.

#### `SelfCheck::contains`

```rust
// impl<'a> SelfCheck<'a>
pub fn contains(&self, id: &str) -> bool
```

Whether the set has a check with the identifier `id`.

#### `SelfCheck::len`

```rust
// impl<'a> SelfCheck<'a>
pub fn len(&self) -> usize
```

The number of checks in the set.

#### `SelfCheck::is_empty`

```rust
// impl<'a> SelfCheck<'a>
pub fn is_empty(&self) -> bool
```

Whether the set has no checks.

#### `SelfCheck::run`

```rust
// impl<'a> SelfCheck<'a>
pub fn run(
    &mut self,
    tier: Tier,
    on_start: StartCallback<'_>,
    on_result: ResultCallback<'_>,
) -> SelfCheckReport
```

Runs every check that belongs to `tier`, in order, and reports each one as it starts and
as it ends. A check that does not belong to the tier is left out of the report.

#### `SelfCheck::run_quietly`

```rust
// impl<'a> SelfCheck<'a>
pub fn run_quietly(&mut self, tier: Tier) -> SelfCheckReport
```

[`SelfCheck::run`] without reports along the way.

## Module `mhfe::self_check::sets`

The sets of checks each front end runs. A set holds the checks of the parts its front end
computes, and each is built only with its feature: a browser module's WebAssembly carries the
checks and vectors of its own parts and no others, but for suite 3's validation file
(src/validation_fixtures.rs).

- [`hashes`]: the cipher's hashes alone.
- [`core()`]: everything the encryption, recovery, rehearsal, rekey and hidden-wallet operations
  compute, with Argon2 added by the caller: [`crate::engine::NativeArgon2Check`] natively, the
  page's `BrowserArgon2Check` in a browser, or none for a quick check without Argon2.
- [`repair`]: the repair words and the BIP39 word list they are written in.
- [`passwords`]: the password encoding, the check word, the generator, the word hints and the
  random source.
- [`wallet`]: the word list, the wallet hashes, seeds, keys and addresses, the address search
  an address check states, the wallet check and the word hints.
- [`native`]: everything the command-line tool computes.

The parts of several sets are checked once when the sets are merged ([`SelfCheck::merge`]).

### Struct `NotChecked`

A part that this run leaves out, with the reason, so that the report still names it.

```rust
pub struct NotChecked {
    /* private fields */
}
```

Implements `ComponentCheck`.

#### `NotChecked::new`

```rust
// impl NotChecked
pub fn new(id: &'static str, label: &'static str, reason: &'static str) -> Self
```

A part `id`, named `label`, that this run leaves out for `reason`: reported as not run.

### Function `core`

The parts of encryption, recovery, the rehearsal check, rekey and hidden wallets. `argon2` is
the check of the Argon2 engine the operations will use; without one, the report lists Argon2
as not run.

```rust
#[cfg(any(not(target_arch = "wasm32"), feature = "browser-core"))]
pub fn core<'a>(argon2: Option<Box<dyn ComponentCheck + 'a>>) -> SelfCheck<'a>
```

### Function `hashes`

The hashes of the cipher alone, SHA-256, HMAC-SHA-256 and BLAKE2b-256: for a program that only
hashes, such as one that checks a page's SHA-256 before serving it.

```rust
#[cfg(any(not(target_arch = "wasm32"), feature = "browser-core"))]
pub fn hashes<'a>() -> SelfCheck<'a>
```

### Function `repair`

The parts of the repair words: MHFE-REPAIR-1, the BIP39 word list, and the hashes, seed and
BIP32 key that the master key fingerprint of each repaired container rests on.

```rust
#[cfg(any(not(target_arch = "wasm32"), feature = "browser-repair"))]
pub fn repair<'a>() -> SelfCheck<'a>
```

### Function `passwords`

The parts of the password tools. `random` is the source new passwords are drawn from, which
the full self-test tries; the startup checks use scripted sources only.

```rust
#[cfg(any(not(target_arch = "wasm32"), feature = "browser-passwords"))]
pub fn passwords<'a>(random: Option<&'a mut dyn RandomSource>) -> SelfCheck<'a>
```

### Function `wallet`

The parts of the wallet tools, which draw nothing at random.

```rust
#[cfg(any(not(target_arch = "wasm32"), feature = "browser-wallet"))]
pub fn wallet() -> SelfCheck<'static>
```

### Function `native`

Everything the command-line tool computes: the core with the native Argon2 engine and its
check at 64 and 256 MiB for the full self-test, the password and wallet tools with `random`,
the operating system's generator, for the full self-test, and the memory lock. The tool adds
the checks of its own process: core dumps, isolation and hidden input.

```rust
#[cfg(not(target_arch = "wasm32"))]
pub fn native<'a>(random: Option<&'a mut dyn RandomSource>) -> SelfCheck<'a>
```

## Module `mhfe::self_test`

The self-test: two published test vectors at their full cost on this computer, an encryption
of suite 3 and a recovery of suite 4. A program that passes gives the published results for these
two vectors, here and now; a build or computer fault that the round trip of an encryption cannot see,
because it would encrypt and decrypt the same wrong way, shows here. The vectors are public, so
no secret is involved. It takes minutes, so a front end runs it only when the person asks.

A witness watches every Argon2id call, without changing its cost or its key, and compares it
with the round the published vectors record at that place. A failure names the first round that
left the published path and how: Argon2id was given another input than the vector records, so
the fault lies before Argon2id, or it was given the recorded input and returned another key, so
the fault lies in Argon2id at full size. See [`SelfTestFault`].

### Struct `SelfTest`

The two published vectors and how to run them.

```rust
#[cfg(any(not(target_arch = "wasm32"), feature = "browser-core"))]
pub struct SelfTest {
    /* private fields */
}
```

#### `SelfTest::published`

```rust
// impl SelfTest
pub fn published() -> Result<Self, MhfeError>
```

The vectors built into the program. Both use the default settings, PIM 0 and memory level
0, at 2 GiB: [`WorkFactor::default`].

#### `SelfTest::suite_3_vector`

```rust
// impl SelfTest
pub fn suite_3_vector(&self) -> &str
```

The name of the built-in suite 3 vector.

#### `SelfTest::suite_4_vector`

```rust
// impl SelfTest
pub fn suite_4_vector(&self) -> &str
```

The name of the built-in suite 4 vector.

#### `SelfTest::run`

```rust
// impl SelfTest
pub fn run<E: Argon2Engine>(
    &self,
    work: WorkFactor,
    engine: &mut E,
    progress: StageCallback<'_>,
) -> crate::Outcome<SelfTestResult>
```

Encrypts the suite 3 vector (rounds 1 to 12 of 24, [`Stage::Encrypt`]) and recovers the
suite 4 vector (rounds 13 to 24, [`Stage::Recover`]) on `engine` at `work`, which must be
the default settings, and compares both results with the published ones.

### Enum `SelfTestFault`

Where a self-test that did not pass first left the published path. The round is counted over
the whole self-test: 1 to 12 the suite 3 encryption, 13 to 24 the suite 4 recovery.

```rust
#[cfg(any(not(target_arch = "wasm32"), feature = "browser-core"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelfTestFault {
    /// Argon2id was given another input, password or salt, than the published vector records for
    /// this round. Argon2id had not run on it yet, so the fault lies before it: in this round's
    /// salt, or in the state the round started from, which the round before made with its mask
    /// and state update, or which the packing of the phrase or container and the encoding of the
    /// password made for the first round of an operation.
    Argon2Input {
        /// The round, 1 to 24.
        round: u32,
    },
    /// Argon2id was given the input the published vector records for this round and returned
    /// another key: the fault lies in Argon2id.
    Argon2Key {
        /// The round, 1 to 24.
        round: u32,
    },
    /// Every round gave Argon2id its published input and got its published key, yet a result
    /// differs: the fault lies after the last Argon2id call of an operation, in its last mask and
    /// state update or in writing the container or the phrase.
    AfterArgon2,
}
```

Implements `fmt::Display`.

#### `SelfTestFault::round`

```rust
// impl SelfTestFault
pub fn round(self) -> Option<u32>
```

The round, 1 to 24, where the fault showed; `None` for [`SelfTestFault::AfterArgon2`].

#### `SelfTestFault::id`

```rust
// impl SelfTestFault
pub fn id(self) -> &'static str
```

A fixed name for the kind of fault, for a front end that passes it on as data:
"argon2-input", "argon2-key" or "after-argon2".

### Struct `SelfTestResult`

Whether each vector came out as published, and where a self-test that did not pass left the
published path.

```rust
#[cfg(any(not(target_arch = "wasm32"), feature = "browser-core"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelfTestResult {
    /* private fields */
}
```

#### `SelfTestResult::fault`

```rust
// impl SelfTestResult
pub fn fault(self) -> Option<SelfTestFault>
```

Where the self-test first left the published path: `None` when it passed. A round where
Argon2id was given another input than the published one points to the rest of the cipher
before it; a round where the published input gave another key points to Argon2id; when
every input and key was as published, the fault is after the last Argon2id call.

#### `SelfTestResult::first_wrong_round`

```rust
// impl SelfTestResult
pub fn first_wrong_round(self) -> Option<u32>
```

The round of [`SelfTestResult::fault`], 1 to 12 the suite 3 encryption and 13 to 24 the
suite 4 recovery, whether Argon2id's input or its key differed there; `None` when the
self-test passed or when the fault is after the last Argon2id call. Only
[`SelfTestResult::fault`] tells a fault in Argon2id from one before it.

#### `SelfTestResult::suite_3_as_published`

```rust
// impl SelfTestResult
pub fn suite_3_as_published(self) -> bool
```

Whether the suite 3 encryption gave the published container.

#### `SelfTestResult::suite_4_as_published`

```rust
// impl SelfTestResult
pub fn suite_4_as_published(self) -> bool
```

Whether the suite 4 recovery gave the published phrase.

#### `SelfTestResult::passed`

```rust
// impl SelfTestResult
pub fn passed(self) -> bool
```

Whether both vectors gave their published results.

## Module `mhfe::strength`

A rough strength estimate of a password the owner typed, made without any dependency. The
password is read as the parts people build passwords from: dictionary words, common passwords,
years, repeats, runs and keyboard rows, each counting what an attacker who tries such parts must
guess, and the remaining characters by their kind. It catches the common weak passwords. It
overrates one made of words it does not know, such as names or words of other languages, which
the README says. The password is read in place: no copy of it is made.

### Constant `WEAK_BELOW_BITS`

About 50 bits, a little under four different dice words (51.7 bits), the least the README
recommends: a weaker password gets a warning before it protects a phrase.

```rust
pub const WEAK_BELOW_BITS: f64 = 50.0;
```

### Struct `Strength`

The estimated strength of a password, in bits.

```rust
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Strength {
    /* private fields */
}
```

#### `Strength::of`

```rust
// impl Strength
pub fn of(password: &str) -> Self
```

Estimates `password`. A password of different EFF dice words counts 12.9 bits a word, as if
drawn at random; any other is read part by part.

#### `Strength::bits`

```rust
// impl Strength
pub fn bits(self) -> f64
```

The estimate in bits.

#### `Strength::is_weak`

```rust
// impl Strength
pub fn is_weak(self) -> bool
```

Whether the password deserves a warning before it protects a phrase.

## Module `mhfe::wallet`

Public wallet data for rehearsing a recovery without showing the phrase: the BIP32 master
key fingerprint and the single-key receiving addresses of twelve coins on their standard
paths: Bitcoin on BIP44 (legacy), BIP49 (nested SegWit), BIP84 (native SegWit) and BIP86
(Taproot), Litecoin likewise without Taproot, BIP44 for the others ([`Coin`]), and Dash
Platform payment addresses on DIP17.

Private keys exist only inside this module, and every binding that holds one, as bytes or as a
scalar, is wiped when dropped; only public values and yes-or-no answers come out. Copies that
the compiler or the curve library makes on the way, in registers or on the stack, are outside
this control.

```rust
use mhfe::wallet::{find_address, master_fingerprint, Address, Coin, SearchLimits};

// The public test phrase of BIP84, without a BIP39 passphrase.
let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
              abandon about";
let address = Address::parse(Coin::Bitcoin, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")?;
let found = find_address(phrase, "", &address, None, SearchLimits::default())?;
assert_eq!(found.map(|path| path.to_string()).as_deref(), Some("m/84'/0'/0'/0/0"));
assert_eq!(master_fingerprint(phrase, "")?, [0x73, 0xc5, 0xda, 0x0a]);
```

### Enum `WalletError`

Why the wallet module refuses: each variant is the [`MhfeError`] of the same name, whose text
and code it has.

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletError {
    /// The seed phrase is not a valid English BIP39 phrase.
    InvalidPhrase(String),
    /// An address cannot be used.
    InvalidAddress(String),
    /// A derivation path cannot be used; the text says why.
    InvalidDerivationPath(String),
    /// A master key fingerprint cannot be used; the text says why.
    InvalidFingerprint(String),
    /// The coin of an address is not one the check knows.
    InvalidCoin(String),
    /// A fault of the program itself.
    Internal(String),
}
```

Implements `From<mhfe_core::Error>`.

### Constant `HARDENED`

Indexes from 2^31 up are hardened (BIP32).

```rust
pub const HARDENED: u32 = 1 << 31;
```

### Enum `Coin`

A coin whose single-key receiving addresses the rehearsal can look for. All of them use
secp256k1 keys on BIP44-style paths `m/purpose'/coin'/account'/chain/index`, or for Dash
Platform on DIP17 paths; they differ only in how a public key becomes an address.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coin {
    /// Bitcoin: "1...", "3...", "bc1q..." and "bc1p..." addresses.
    Bitcoin,
    /// Ethereum and every EVM network, which share its addresses.
    Ethereum,
    /// XRP: "r..." addresses.
    Xrp,
    /// Tron: "T..." addresses.
    Tron,
    /// Zcash transparent addresses; shielded ones are out of reach without its own cryptography.
    Zcash,
    /// Dogecoin: "D..." addresses.
    Dogecoin,
    /// Bitcoin Cash: "bitcoincash:q..." and "1..." addresses.
    BitcoinCash,
    /// Litecoin: "L...", "M...", "3..." and "ltc1q..." addresses.
    Litecoin,
    /// Ethereum Classic: "0x..." addresses.
    EthereumClassic,
    /// Cosmos: "cosmos1..." addresses.
    Cosmos,
    /// Injective: "inj1..." addresses.
    Injective,
    /// Dash and Dash Platform: "X..." and "dash1k..." addresses.
    Dash,
}
```

Implements `FromStr`.

#### `Coin::ALL`

```rust
// impl Coin
pub const ALL: [Self; 12] = [
    Self::Bitcoin,
    Self::BitcoinCash,
    Self::Cosmos,
    Self::Dash,
    Self::Dogecoin,
    Self::Ethereum,
    Self::EthereumClassic,
    Self::Injective,
    Self::Litecoin,
    Self::Tron,
    Self::Xrp,
    Self::Zcash,
];
```

Every coin, in the alphabetical order of their names, which is the order the program
offers them in.

#### `Coin::name`

```rust
// impl Coin
pub fn name(self) -> &'static str
```

The name a person knows it by.

#### `Coin::id`

```rust
// impl Coin
pub fn id(self) -> &'static str
```

The identifier of the command line and the browser package, such as "bitcoin-cash".

#### `Coin::address_forms`

```rust
// impl Coin
pub fn address_forms(self) -> &'static str
```

How the supported addresses begin, such as "1…, 3…, bc1q… or bc1p…".

### Enum `AddressType`

How an address commits to a public key.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressType {
    /// HASH160 of the compressed public key: legacy addresses ("1...", "L...", "D...", "X...",
    /// "t1...", a Bitcoin Cash "q..."), XRP and Cosmos. BIP44.
    P2pkh,
    /// Nested SegWit, "3..." or "M...": HASH160 of the P2WPKH script. BIP49.
    P2shP2wpkh,
    /// Native SegWit, "bc1q..." or "ltc1q...": HASH160 of the compressed public key. BIP84.
    P2wpkh,
    /// Taproot, "bc1p...": the tweaked output key. BIP86.
    P2tr,
    /// The last 20 bytes of Keccak-256 of the uncompressed public key: Ethereum and EVM
    /// networks, Ethereum Classic, Tron and Injective. BIP44 paths.
    Keccak,
    /// A Dash Platform payment address, "dash1k...": HASH160 of the compressed public key,
    /// written in Bech32m after the type byte 0xb0 (DIP18). DIP17 paths.
    DashPlatform,
}
```

#### `AddressType::name`

```rust
// impl AddressType
pub fn name(self) -> &'static str
```

The name of a Bitcoin or Litecoin address of this type.

#### `AddressType::purpose`

```rust
// impl AddressType
pub fn purpose(self) -> u32
```

The first step of its standard paths: 44, 49, 84 or 86, as in the BIP of the same number,
or 9 for Dash's feature paths (DIP9).

### Struct `Address`

A receiving address the user knows, reduced to what identifies it: the coin, whether it is a
Bitcoin test network address, the type and the 20-byte key or script hash (32-byte output key
for Taproot). It is made only by parsing an address, and its parts cannot be changed afterwards,
so it always describes a real address.

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    /* private fields */
}
```

#### `Address::parse`

```rust
// impl Address
pub fn parse(coin: Coin, text: &str) -> Result<Self, WalletError>
```

Reads `text` as a single-key receiving address of `coin`. A P2SH address is read as nested
SegWit, which cannot be told from another script. Zcash shielded addresses and those of
other coins are refused.

#### `Address::parse_any`

```rust
// impl Address
pub fn parse_any(text: &str) -> Result<Vec<Self>, WalletError>
```

Reads `text` as the single-key receiving address of every coin whose form it has, in the
order of [`Coin::ALL`]: one coin for most addresses, two where coins share a form, "1…"
(Bitcoin and Bitcoin Cash), "3…" (Bitcoin and Litecoin) and "0x…" (Ethereum and Ethereum
Classic), so that a check searches the paths of both. An address of no coin is refused
with the reason of a coin whose form it has, or else as an address of none.

#### `Address::parse_with`

```rust
// impl Address
pub fn parse_with(coin: &str, text: &str) -> Result<Vec<Self>, WalletError>
```

Reads `text` as the address of the coin with the id `coin`, or of every coin whose form it
has where `coin` is empty ([`Address::parse_any`]), as the browser package names it.

#### `Address::coin`

```rust
// impl Address
pub fn coin(&self) -> Coin
```

The coin the address belongs to.

#### `Address::address_type`

```rust
// impl Address
pub fn address_type(&self) -> AddressType
```

The kind of address, which sets the paths it is searched on.

#### `Address::type_description`

```rust
// impl Address
pub fn type_description(&self) -> Option<String>
```

Its type, for a person, where its coin has several: "nested SegWit (BIP49)", "testnet,
Taproot (BIP86)", "Platform payment (DIP17)" or, for Zcash, "transparent". `None` for a
coin with one kind of address.

#### `Address::search_roots`

```rust
// impl Address
pub fn search_roots(&self) -> Vec<Vec<u32>>
```

The roots of the paths searched for it, every step hardened: `[44, 5]` for `m/44'/5'`, or
`[9, 5, 17]` for Dash Platform. Under a root come the account, `root/account'`, its two
chains and their addresses. Coins with two coin types have a root for each.

#### `Address::hardened_chains`

```rust
// impl Address
pub fn hardened_chains(&self) -> bool
```

Whether the two chains under an account are hardened: DIP17 hardens its key classes,
`0'` for receiving and `1'` for change, where BIP44 has `0` and `1`.

### Struct `DerivationPath`

A BIP32 derivation path such as `m/84'/0'/0'/0/5`. Hardened steps end with `'` or `h`.

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivationPath(Vec<u32>);
```

Implements `FromStr`, `fmt::Display`.

### Struct `SearchLimits`

How far the address search goes: accounts `0..accounts`, both chains, indexes `0..indexes`.
Each count is at least 1 and at most 2^31: BIP32 has 2^31 hardened account numbers and 2^31
ordinary address indexes, and a higher number would silently name a different path.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SearchLimits {
    /* private fields */
}
```

Implements `Default`.

#### `SearchLimits::MOST`

```rust
// impl SearchLimits
pub const MOST: u32 = HARDENED;
```

The most accounts or addresses of each chain a search covers: BIP32 has 2^31 ordinary
indexes below the hardened ones.

#### `SearchLimits::new`

```rust
// impl SearchLimits
pub fn new(accounts: u32, indexes: u32) -> Result<Self, WalletError>
```

Limits for the first `accounts` accounts and the first `indexes` addresses of each chain.

#### `SearchLimits::first_account`

```rust
// impl SearchLimits
pub fn first_account(gap: u32) -> Result<Self, WalletError>
```

The first account's first `gap` receiving and as many change addresses: where the decoy
search of two missing words looks for an address ([`crate::search::DECOY_SCAN_GAP`] by
default).

#### `SearchLimits::accounts`

```rust
// impl SearchLimits
pub fn accounts(self) -> u32
```

The number of accounts searched, from account 0.

#### `SearchLimits::indexes`

```rust
// impl SearchLimits
pub fn indexes(self) -> u32
```

The number of addresses searched on each chain of each account, from index 0.

### Struct `AddressSearch`

What an address check searches, stated before the work so that a wrong address type or path
can still be changed: the address type, and the path pattern with the number of addresses, or
the one path given.

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressSearch {
    /* private fields */
}
```

#### `AddressSearch::new`

```rust
// impl AddressSearch
pub fn new(addresses: &[Address], path: Option<&DerivationPath>, limits: SearchLimits) -> Self
```

The search for `addresses`, an address read as the coins whose form it has
([`Address::parse_any`]) or as one, on `path`, or on the standard paths of each within
`limits`, counted as [`find_addresses_until`] searches them: a root once for each address,
however many coins read it so. Dash Platform's roots, a step longer and with hardened
chains, are described apart from the others.

#### `AddressSearch::describe`

```rust
// impl AddressSearch
pub fn describe(coin: &str, address: &str, path: &str) -> Result<Self, WalletError>
```

What an address check of the text `address` would search with the default limits, stated
before it runs: `coin` is the id of one of [`Coin::ALL`], or empty for every coin whose form
the address has ([`Address::parse_any`]), and `path` is empty for the standard paths of the
address's type, or the one path to look at. It refuses an unknown coin (INVALID_COIN), an
address that is not one of the coin's (INVALID_ADDRESS) and a path that is not a valid one
(INVALID_DERIVATION_PATH). The browser package's `describeAddress` gives this, and the
self-check `address-search` compares it with known answers.

#### `AddressSearch::describe_within`

```rust
// impl AddressSearch
pub fn describe_within(
    coin: &str,
    address: &str,
    path: &str,
    limits: SearchLimits,
) -> Result<Self, WalletError>
```

[`AddressSearch::describe`] for a search within `limits`, such as the decoy search of two
missing words of a container phrase ([`crate::search::ContainerSearch::decoy_address_limits`]).

#### `AddressSearch::coins`

```rust
// impl AddressSearch
pub fn coins(&self) -> &[&'static str]
```

The ids of the coins searched ([`Coin::id`]), one for an address of one coin's form.

#### `AddressSearch::type_description`

```rust
// impl AddressSearch
pub fn type_description(&self) -> Option<&str>
```

The address type, such as "native SegWit (BIP84)", when the coin has several.

#### `AddressSearch::pattern`

```rust
// impl AddressSearch
pub fn pattern(&self) -> &str
```

The path pattern searched, such as "m/84'/0'/0'-9'/0-1/0-99", or the one path given.

#### `AddressSearch::addresses`

```rust
// impl AddressSearch
pub fn addresses(&self) -> u128
```

How many addresses the search derives at most.

#### `AddressSearch::only_path`

```rust
// impl AddressSearch
pub fn only_path(&self) -> bool
```

Whether only the one path given is searched.

### Function `parse_fingerprint`

Reads a master key fingerprint written as eight hexadecimal digits, as wallets show it.

```rust
pub fn parse_fingerprint(text: &str) -> Result<[u8; 4], WalletError>
```

### Function `fingerprint_text`

A master key fingerprint as wallets show it and [`parse_fingerprint`] reads it: eight lower
case hexadecimal digits.

```rust
pub fn fingerprint_text(fingerprint: [u8; 4]) -> String
```

### Function `master_fingerprint_text`

[`master_fingerprint`] as [`fingerprint_text`] writes it.

```rust
pub fn master_fingerprint_text(phrase: &str, passphrase: &str) -> Result<String, WalletError>
```

### Function `master_fingerprint`

The first four bytes of HASH160 of the master public key (BIP32), for `phrase` and the
BIP39 `passphrase` (empty when the wallet uses none). The phrase is read as every phrase input
of this library reads it: any spacing and letter case, and four letters of a word are enough.

```rust
pub fn master_fingerprint(phrase: &str, passphrase: &str) -> Result<[u8; 4], WalletError>
```

### Function `find_address`

Looks for `address` on the standard paths of its type, within `limits`, or only at `path` when
one is given. Returns the path where it was found. The phrase is read as for
[`master_fingerprint`].

```rust
pub fn find_address(
    phrase: &str,
    passphrase: &str,
    address: &Address,
    path: Option<&DerivationPath>,
    limits: SearchLimits,
) -> Result<Option<DerivationPath>, WalletError>
```

### Function `find_address_until`

[`find_address`] that asks `stopped` before each address it derives and ends with `Break` once
it says so: a search over many addresses takes seconds, and a cancel must not wait for it
(AUD-016-API001).

```rust
pub fn find_address_until(
    phrase: &str,
    passphrase: &str,
    address: &Address,
    path: Option<&DerivationPath>,
    limits: SearchLimits,
    stopped: &dyn Fn() -> bool,
) -> Result<ControlFlow<(), Option<DerivationPath>>, WalletError>
```

### Function `find_addresses_until`

[`find_address_until`] for an address read as every coin whose form it has
([`Address::parse_any`]), in their order. A root that an earlier coin searched already for the
same address, its type and program alike, such as `44'/60'` of Ethereum for Ethereum Classic, is
not searched again, so that the work stays within [`AddressSearch::addresses`].

```rust
pub fn find_addresses_until(
    phrase: &str,
    passphrase: &str,
    addresses: &[Address],
    path: Option<&DerivationPath>,
    limits: SearchLimits,
    stopped: &dyn Fn() -> bool,
) -> Result<ControlFlow<(), Option<DerivationPath>>, WalletError>
```

## Module `mhfe::wallet_check`

The wallet check of a 24-word seed phrase: the DRAFT profile MHFE-WALLET-CHECK-SEED-1, which
the specification defines as an optional source profile ("Optional source profile: a recovery
check for new 24-word phrases"). It is still experimental. MHFE checks a recovered phrase
against it; it draws no new phrase.

The check itself, on the BIP39 seed of the phrase and a passphrase, is the core's:
[`mhfe_core::wallet_check`] gives it byte for byte.

The check is defined for a 24-word phrase, whose entropy has 256 bits, and this library offers
it only with a BIP39 passphrase that is not empty, as the specification allows: one rule for
every front end, owned by [`require_passphrase`] and [`verify`]. A recovery is checked against
it only as 24 words and with a passphrase ([`verify`], and the rehearsal's
`Reference::WalletCheck`), never as a shorter reading. Without a passphrase the seed would be a
function of the phrase alone, and anyone who saw the phrase could test the check.
[`phrase_passes`] computes the criterion itself for any passphrase, the empty one included: a
recovery reports a pass without a passphrase for a phrase that another program made in that
form, and a hidden wallet may pass neither form.

A pass is statistical evidence, not proof. A random phrase with a given passphrase passes once
in about 65,536, so a wrong MHFE password or passphrase slips through at that rate, and a
passphrase that passes with a given phrase is found after about 65,536 tries by anyone who
searches for one. With a passphrase that is not empty, a guess of the MHFE password can be
tested only together with a guess of the passphrase. A phrase drawn to pass keeps about 240 of
its 256 bits of entropy for a given passphrase. The specification's deniability results assume
a uniformly random phrase; they do not by themselves cover a phrase drawn to pass the check.
The check never identifies the wallet: only an address or the fingerprint does that.

### Constant `WALLET_CHECK_BITS`

The bits the check fixes: 16, so that a wrong password passes once in 65,536, at a cost of 16 of
the 256 bits of a 24-word phrase drawn to pass it. A deliberate copy of `CHECK_BITS` in the
core's src/wallet_check.rs, which keeps it private, for what the front ends say of the check: a
change goes to both.

```rust
pub const WALLET_CHECK_BITS: u32 = 16;
```

### Constant `WALLET_CHECK_ODDS`

One in this many wrong passwords passes the check: 2^[`WALLET_CHECK_BITS`], 65,536.

```rust
pub const WALLET_CHECK_ODDS: u64 = 1 << WALLET_CHECK_BITS;
```

### Function `phrase_passes`

Whether a seed phrase passes the criterion of the wallet check with `passphrase`, which may be
empty here. The profile defines it for 24 words alone, so a phrase of another length does not
pass. A program that checks a recovery uses [`verify`], which holds the profile's rule.

```rust
pub fn phrase_passes(text: &str, passphrase: &str) -> Result<bool, MhfeError>
```

### Function `require_passphrase`

The rule of the passphrase, for every front end: the wallet check is offered only with a BIP39
passphrase that is not empty (`WALLET_CHECK_NEEDS_PASSPHRASE` otherwise). A front end can ask
this before anything else, as the rehearsal does before any Argon2 work.

```rust
pub fn require_passphrase(passphrase: &str) -> Result<(), MhfeError>
```

### Function `verify`

Whether a recovered 24-word phrase passes the wallet check with the passphrase the owner gives.
An empty passphrase is refused ([`require_passphrase`]), and so is a phrase of another length.

```rust
pub fn verify(text: &str, passphrase: &str) -> Result<bool, MhfeError>
```

## Module `mhfe::word_hints`

Hints for a word being typed from one of the two word lists people type in MHFE: the English
BIP39 list of seed phrases, container phrases and repair words, and the EFF large
wordlist of passwords made of words.

From [`LIST_FROM_LETTERS`] letters on, a hint lists the words that begin with them; after one
letter, how many words do. Both lists are public, so a hint tells nothing that a person who sees
the screen could not look up; a front end shows one only where the typed text itself is shown. Tab completes a word as far as the words that begin with it agree.

### Constant `LIST_FROM_LETTERS`

Letters typed before the words that begin with them are listed; fewer give how many there are.

```rust
pub const LIST_FROM_LETTERS: usize = 2;
```

### Enum `WordList`

A word list that a field is typed from.

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordList {
    /// The English BIP39 list: seed phrases, container phrases, repair words.
    Bip39,
    /// The EFF large wordlist: passwords of words.
    Eff,
}
```

#### `WordList::name`

```rust
// impl WordList
pub fn name(self) -> &'static str
```

The name a person reads: "BIP39" or "EFF".

#### `WordList::from_name`

```rust
// impl WordList
pub fn from_name(name: &str) -> Result<Self, MhfeError>
```

The list a page names: "bip39" or "eff"; any other name is `INVALID_REQUEST`.

#### `WordList::hint`

```rust
// impl WordList
pub fn hint(self, line: &str) -> Hint
```

The hint for `line` as typed so far: about its last word, after its last space.

#### `WordList::completion`

```rust
// impl WordList
pub fn completion(self, line: &str) -> Completion
```

What Tab adds to the last word of `line`: see [`Completion`].

### Enum `Hint`

What a front end shows below a word being typed.

```rust
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Hint {
    /// Nothing: no word is being typed, or the list has it whole and no longer word begins with it.
    Nothing,
    /// One letter typed: how many words of the list begin with it.
    Count(usize),
    /// [`LIST_FROM_LETTERS`] letters or more: the words that begin with them, in list order.
    Words(&'static [&'static str]),
    /// No word of the list begins with what is typed.
    NoWord,
}
```

Implements `std::fmt::Debug`.

### Struct `Completion`

What Tab adds to the word being typed.

```rust
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Completion {
    /// The letters every word that begins with the typed ones has next; empty when they differ.
    pub letters: &'static str,
    /// Whether one word is left, so that the word ends and a space follows.
    pub word_ends: bool,
}
```

## WebAssembly exports

The items that `src/wasm_api.rs` and its modules export to JavaScript, by their JavaScript names, each with its Rust declaration and its `wasm_bindgen` attributes. The browser package's classes call them; a page uses the classes below.

### Function `packageVersion`

The release version of the package, the same in every module: the one identity a page checks.

```rust
#[wasm_bindgen(js_name = packageVersion)]
pub fn package_version() -> String
```

### Function `suiteParameters`

The fixed suite values and the limits of the browser build.

```rust
#[wasm_bindgen(js_name = suiteParameters)]
pub fn suite_parameters() -> Result<String, JsError>
```

### Function `describePhrase`

Reads an original phrase, its UTF-8 bytes as the person may have typed it, and returns JSON
`{ phrase, words, otherLengths, containers: [{ sameLength, words, wrongWordPassesOneIn,
otherLengths }] }`, the phrase with every word written out, for showing back, and the
containers it can be encrypted into with the consequence of each; `otherLengths` at the top is
the 24-word container's. The bytes are wiped afterwards.

```rust
#[wasm_bindgen(js_name = describePhrase)]
pub fn describe_phrase(phrase_utf8: Vec<u8>) -> Result<js_sys::JsString, JsError>
```

### Function `describeContainer`

Reads a container and returns JSON `{ container, words, suiteId, phraseLengths,
builtInCheckLengths, confirmationFor, hiddenWallets, offersWalletCheck, containerFingerprint }`.

```rust
#[wasm_bindgen(js_name = describeContainer)]
pub fn describe_container(container: &str) -> Result<String, JsError>
```

### Function `encrypt`

Encrypts the phrase, its UTF-8 bytes `phrase_utf8`, and returns JSON `{ container, suiteId,
containerFingerprint, builtInCheck, otherLengths, repairWords, repairProfile, keep: [{ item,
... }] }` once its check has passed: a 24-word container, or with `same_length`, which only the
user's own choice may set, a container as long as the 12- to 21-word phrase.

The password is typed twice: `repeat_utf8` must be the same text (PASSWORDS_DIFFER), and
`choice` with `position` applies a correction or repair of its check word review ("" keeps it
as typed). `repair_word_count` is 0 for none, or 2, 4, 6 or 8. `wallet_has_passphrase` is
whether the wallet has a BIP39 passphrase, where the page knows it: true adds it to what to
keep, since MHFE encrypts only the phrase, and false leaves it out. Undefined or null, not
known, adds `{ item: "passphraseIfAny" }` in its place; anything else is INVALID_REQUEST.

After the first twelve rounds `on_unverified({ container, containerFingerprint })` receives
the container, so that a page can show it, marked as not yet verified, while the check runs.
The repair words come only with the result, after the check has passed.

```rust
#[wasm_bindgen]
pub fn encrypt(
    phrase_utf8: Vec<u8>,
    password_utf8: Vec<u8>,
    repeat_utf8: Vec<u8>,
    choice: &str,
    position: f64,
    pim: f64,
    memory_level: f64,
    same_length: bool,
    repair_word_count: f64,
    wallet_has_passphrase: JsValue,
    argon2: JsArgon2,
    on_round: &js_sys::Function,
    on_unverified: &js_sys::Function,
) -> Result<String, JsError>
```

### Function `decrypt`

Recovers the phrase; the container's word count selects the suite. `words` is 0 for automatic
detection, otherwise the chosen length, which a same-length container takes only as its own.
`passphrase_utf8` is the wallet's BIP39 passphrase, empty for none, for the 16-bit wallet
check, which every recovery evaluates on each 24-word reading; it is wiped afterwards. Returns
JSON `{ kind, candidates: [{ words, verified, status, phrase, suiteId,
fingerprintWithoutPassphrase, walletCheck, statedWords, otherLengths }] }`. A stated length
does not replace detection: a built-in check that passes takes precedence, and
`statedWords` then names the length stated; 24 stated words beside a check that passes
give "ambiguous", the checked reading first.

```rust
#[wasm_bindgen]
pub fn decrypt(
    container: &str,
    password_utf8: Vec<u8>,
    choice: &str,
    position: f64,
    pim: f64,
    memory_level: f64,
    words: f64,
    passphrase_utf8: Vec<u8>,
    argon2: JsArgon2,
    on_round: &js_sys::Function,
) -> Result<js_sys::JsString, JsError>
```

### Struct `CheckSession`

A rehearsal check in one worker: the recovery once, then a comparison with the page's
reference and, when detection found no length, with the one the page gives next, without the
rounds again ([`RecoveredForCheck`]). Only whether each matches comes out; freed or dropped,
it wipes the recovered state.

```rust
#[wasm_bindgen]
pub struct CheckSession
```

#### `CheckSession.new`

```rust
// impl CheckSession
#[wasm_bindgen]
#[wasm_bindgen(constructor)]
pub fn new(
    container: &str,
    password_utf8: Vec<u8>,
    choice: &str,
    position: f64,
    pim: f64,
    memory_level: f64,
    reference_kind: &str,
    reference: &str,
    coin: &str,
    path: &str,
    passphrase_utf8: Vec<u8>,
    argon2: JsArgon2,
    on_round: &js_sys::Function,
) -> Result<CheckSession, JsError>
```

Recovers `container` for a check against the reference, which is refused first, before
any round, when the container cannot be checked with it. The rounds are reported as
"recover", then once "compare". `reference_kind` is "address", "fingerprint", "words" or
"walletCheck" (the phrase and passphrase check of a 24-word container); see
[`reference_target`].

#### `CheckSession.compare`

```rust
// impl CheckSession
#[wasm_bindgen]
pub fn compare(
    &self,
    reference_kind: &str,
    reference: &str,
    coin: &str,
    path: &str,
    passphrase_utf8: Vec<u8>,
) -> Result<String, JsError>
```

Compares the recovery with a reference given as for [`CheckSession::new`], as JSON
`{"matches": bool, "outcome": string, "path": string | null, "withoutPassphrase": bool,
"evidence": {...}}`:
only whether it matches comes out, for a matched address the path where it was found, and
whether it matched the wallet without the BIP39 passphrase given.

### Function `searchCandidates`

The candidates of a container phrase with words typed as "?", before a search: JSON
`{ missing, candidates, offersWalletSearch, offersOwnChecks }`, the missing words' positions
from 1, how many candidate containers pass the BIP39 checksum, and which searches with the
password the library offers for them, as the command-line tool asks it. More than two missing
words are refused (`TOO_MANY_MISSING_WORDS`), and words with none marked (`INVALID_REQUEST`).

```rust
#[wasm_bindgen(js_name = searchCandidates)]
pub fn search_candidates(written: &str) -> Result<String, JsError>
```

### Function `searchDecoy`

The search for words typed as "?" with the decoy wallet, the container itself as a wallet:
every candidate is compared with an address (`reference_kind` "address", `coin`, `path`) or a
fingerprint ("fingerprint") with `passphrase_utf8`, the BIP39 passphrase used with the
container phrase, empty for none, without the password and without Argon2.
Up to two missing words; for two, an address is searched among the first `scan_gap`
receiving and as many change addresses of the first account, 20 being the usual gap of a
wallet. `on_candidates(done, count)` hears of the progress.
Returns JSON `{ found, container, containerFingerprint, words: [{ position, word }], path,
candidates }`.

```rust
#[wasm_bindgen(js_name = searchDecoy)]
pub fn search_decoy(
    written: &str,
    reference_kind: &str,
    reference: &str,
    coin: &str,
    path: &str,
    passphrase_utf8: Vec<u8>,
    scan_gap: f64,
    on_candidates: &js_sys::Function,
) -> Result<String, JsError>
```

### Function `searchWallet`

The search for one word typed as "?" with the owner's wallet: every candidate is recovered
with the password at the settings given, a full recovery each, and compared with an address
or a fingerprint, or with the original seed phrase's own checks: "builtInCheck" (empty
reference), the built-in check of a 12- to 21-word one, and "walletCheck", which adds with its
BIP39 passphrase the phrase + passphrase check of a 24-word one drawn to pass it.
`on_candidates(candidate, count)` hears of each candidate as it starts, `on_round` of its
rounds. Returns JSON as [`search_decoy`].

```rust
#[wasm_bindgen(js_name = searchWallet)]
pub fn search_wallet(
    // A deliberate copy of the arguments of CheckSession::new: a WebAssembly binding takes
    // every input as an argument of its own, the secrets as bytes that the binding wipes.
    written: &str,
    password_utf8: Vec<u8>,
    choice: &str,
    position: f64,
    pim: f64,
    memory_level: f64,
    reference_kind: &str,
    reference: &str,
    coin: &str,
    path: &str,
    passphrase_utf8: Vec<u8>,
    argon2: JsArgon2,
    on_candidates: &js_sys::Function,
    on_round: &js_sys::Function,
) -> Result<String, JsError>
```

### Struct `RekeySession`

A rekey in one worker: made, given the new password and settings, recovered and confirmed
(again on the same recovery after a refusal that allows it, and by the owner's answer where the
owner confirms), then sealed. A call out of this order is refused with INVALID_REQUEST, and any
other failure ends the rekey.

```rust
#[wasm_bindgen]
pub struct RekeySession
```

#### `RekeySession.new`

```rust
// impl RekeySession
#[wasm_bindgen]
#[wasm_bindgen(constructor)]
pub fn new(
    container: &str,
    words: f64,
    password_utf8: Vec<u8>,
    choice: &str,
    position: f64,
    pim: f64,
    memory_level: f64,
    argon2: JsArgon2,
) -> Result<RekeySession, JsError>
```

A rekey of `container` with the old password and settings. `words` is the phrase's word
count, 0 to detect it (a same-length container's own length). A page tells every user
first that wallets other passwords open on the old container do not move to the new one,
so the old container, its passwords and settings are kept until their funds are moved.

#### `RekeySession.setNew`

```rust
// impl RekeySession
#[wasm_bindgen]
#[wasm_bindgen(js_name = setNew)]
pub fn set_new(
    &mut self,
    password_utf8: Vec<u8>,
    repeat_utf8: Vec<u8>,
    choice: &str,
    position: f64,
    pim: f64,
    memory_level: f64,
    repair_word_count: f64,
) -> Result<(), JsError>
```

The new password, typed twice, with its review choice, and the new settings and repair
words. Refused before any Argon2 work when they would give the old container again.

#### `RekeySession.recover`

```rust
// impl RekeySession
#[wasm_bindgen]
pub fn recover(
    &mut self,
    kind: &str,
    reference: &str,
    coin: &str,
    path: &str,
    passphrase_utf8: Vec<u8>,
    wallet_has_passphrase: JsValue,
    on_round: &js_sys::Function,
) -> Result<js_sys::JsString, JsError>
```

Recovers the phrase with the old password (rounds 1 to 12 of 36), confirmed by `kind`:
"builtInCheck", "owner", or a wallet reference as for `check` ("address" or
"fingerprint"); `passphrase` belongs only to a reference (INVALID_REQUEST with the others).
`wallet_has_passphrase` states whether the wallet has a BIP39 passphrase, for the new
container's keep list: true, false, or undefined or null for none given; anything else is
INVALID_REQUEST. Only a reference with a non-empty passphrase shows the answer, and there
false is refused; everywhere else it is required (see [`Rekey::recover`]). The answer holds
for every confirmation of the rekey. These refusals, and REFERENCE_REQUIRED for a
confirmation that cannot confirm a phrase of the rekey's length, come before the engine is
made, so before any Argon2 work. Returns JSON
`{ ownerCheck, walletCheck }`: for "owner", the phrase to compare, and the rekey then waits
for `ownerAnswer`; `walletCheck` the 16-bit wallet check of a 24-word reading with the
reference's passphrase or the empty one, null for other lengths. A refusal after the
rounds that allows another confirmation (AMBIGUOUS_LENGTH, LENGTH_DIFFERS) keeps the
recovery for `confirmAgain`; `ownerLengths` then says whether the owner may give it.

#### `RekeySession.ownerLengths`

```rust
// impl RekeySession
#[wasm_bindgen]
#[wasm_bindgen(js_name = ownerLengths)]
pub fn owner_lengths(&self) -> Result<String, JsError>
```

After a refused confirmation that allows another (the rekey waits for `confirmAgain`), the
lengths at which the owner may compare the phrase with their backup, as JSON: empty where
only an address or the fingerprint confirms it. After AMBIGUOUS_LENGTH the owner states one
of them; after LENGTH_DIFFERS it is the stated length, at which the owner is shown the
reading the built-in check found. null when no confirmation may follow.

#### `RekeySession.confirmAgain`

```rust
// impl RekeySession
#[wasm_bindgen]
#[wasm_bindgen(js_name = confirmAgain)]
pub fn confirm_again(
    &mut self,
    kind: &str,
    reference: &str,
    coin: &str,
    path: &str,
    passphrase_utf8: Vec<u8>,
    words: f64,
    on_round: &js_sys::Function,
) -> Result<js_sys::JsString, JsError>
```

Confirms the phrase again on the same recovery, without its rounds, after a refusal that
allows it (AUD-017-UI002): `kind`, `reference`, `coin`, `path` and `passphrase` as for
`recover`, with its answer whether the wallet has a BIP39 passphrase. `words` is the length
the owner compares, one of `ownerLengths` (INVALID_REQUEST otherwise), and 0 with every
other kind. Returns what `recover` returns; a refusal that allows another keeps the
recovery again, and any other failure ends the rekey.

#### `RekeySession.ownerAnswer`

```rust
// impl RekeySession
#[wasm_bindgen]
#[wasm_bindgen(js_name = ownerAnswer)]
pub fn owner_answer(&mut self, confirmed: JsValue) -> Result<(), JsError>
```

The owner's answer after comparing the shown phrase with their backup: anything but yes
ends the rekey (NOT_CONFIRMED_BY_OWNER) and drops the phrase.

#### `RekeySession.seal`

```rust
// impl RekeySession
#[wasm_bindgen]
pub fn seal(
    &mut self,
    on_round: &js_sys::Function,
    on_unverified: &js_sys::Function,
) -> Result<String, JsError>
```

Seals the confirmed phrase with the new password and settings (rounds 13 to 36) and returns
the result as `encrypt` does. `on_unverified` gets the container before its check.

### Struct `HiddenWalletSession`

A session of hidden wallets in one worker: one container, the main wallet's passphrase, and a
wallet for each new password. Nothing is listed or counted. The session ends on `close` or when
its worker is terminated.

```rust
#[wasm_bindgen]
pub struct HiddenWalletSession
```

#### `HiddenWalletSession.new`

```rust
// impl HiddenWalletSession
#[wasm_bindgen]
#[wasm_bindgen(constructor)]
pub fn new(
    container: &str,
    pim: f64,
    memory_level: f64,
    main_passphrase_utf8: Vec<u8>,
    argon2: JsArgon2,
) -> Result<HiddenWalletSession, JsError>
```

A session on a 24-word container, refused otherwise before any work, with the main
wallet's BIP39 passphrase, empty for a wallet without one. The page's Argon2 build gives its
known answer first, and the work area is reserved here, so SELF_CHECK_FAILED and
MEMORY_ALLOCATION_FAILED come now rather than at the first wallet.

#### `HiddenWalletSession.open`

```rust
// impl HiddenWalletSession
#[wasm_bindgen]
pub fn open(
    &mut self,
    password_utf8: Vec<u8>,
    repeat_utf8: Vec<u8>,
    choice: &str,
    position: f64,
    on_round: &js_sys::Function,
) -> Result<js_sys::JsString, JsError>
```

Opens the wallet of a new password, typed twice, with its review choice: twelve rounds,
reported as "recover". A password used already in this session is refused before any work
(PASSWORD_ALREADY_USED); one whose wallet would pass a check after it
(HIDDEN_WALLET_PASSES_CHECK); the session stays open after both. The page's Argon2 build
gives its known answer before and after the rounds (SELF_CHECK_FAILED otherwise). Returns
JSON `{ phrase, words, fingerprintWithoutPassphrase }`.

### Function `selfTest`

The self-test with the two published vectors at their full cost, PIM 0 and memory level 0: an
encryption of suite 3 ("encrypt", rounds 1 to 12 of 24) and a recovery of suite 4 ("recover",
rounds 13 to 24). It takes minutes; a page runs it only when the person asks. Returns JSON
`{ passed, suite3: { vector, asPublished }, suite4: { vector, asPublished }, firstWrongRound,
fault: { kind, round, message } | null }`.

```rust
#[wasm_bindgen(js_name = selfTest)]
pub fn self_test(argon2: JsArgon2, on_round: &js_sys::Function) -> Result<String, JsError>
```

### Function `selfCheckCore`

The self-check of the core module's parts at `tier`, "startup" or "full": the cipher's hashes
and rounds, the formats, the container facts and what to keep, passwords, the word list, the
repair words, the check word, the wallet's hashes, seeds, keys and addresses, the wallet check,
hidden wallets, rekey and the rehearsal check, each with a case it must refuse. With `argon2`,
the worker's Argon2 build, it also runs Argon2's known answer through it; without, Argon2 is
listed as not run. `skip_ids` leaves out parts that another module of the page has passed
already. Returns JSON as described at [`run_self_check`].

```rust
#[wasm_bindgen(js_name = selfCheckCore)]
pub fn self_check_core(
    tier: &str,
    skip_ids: Vec<String>,
    argon2: Option<JsArgon2>,
    on_start: &js_sys::Function,
    on_result: &js_sys::Function,
) -> Result<String, JsError>
```

### Function `selfCheckArgon2`

The self-check of one of the page's Argon2 builds alone at `tier`: its known answer at 1 MiB,
and in the full tier at 64 and 256 MiB too, where a browser that cannot give the memory makes
that part not available rather than failed. A page runs it for each build in turn, never two at
once. `skip_ids` leaves out parts checked already. Returns JSON as described at
[`run_self_check`].

```rust
#[wasm_bindgen(js_name = selfCheckArgon2)]
pub fn self_check_argon2(
    tier: &str,
    skip_ids: Vec<String>,
    argon2: JsArgon2,
    on_start: &js_sys::Function,
    on_result: &js_sys::Function,
) -> Result<String, JsError>
```

### Function `passwordParameters`

The fixed values of the passwords module.

```rust
#[wasm_bindgen(js_name = passwordParameters)]
pub fn password_parameters() -> Result<String, JsError>
```

### Function `reviewPassword`

Reviews a typed password under the check word profile, before any Argon2 work. When
`repeated`, `repeat_utf8` is the password typed a second time, and the two entries must be the
same, an empty repetition included (PASSWORDS_DIFFER), as they are compared before any
review. Returns JSON `{ profile, reading, correction, correctionText, offersCorrection,
repairsFirst, repairs: [{ position, word, typed }] }`; `reading` is
"notThisShape", "fits", "restorable" or "mismatch". It holds words of the password.

```rust
#[wasm_bindgen(js_name = reviewPassword)]
pub fn review_password(
    password_utf8: Vec<u8>,
    repeat_utf8: Vec<u8>,
    repeated: bool,
) -> Result<js_sys::JsString, JsError>
```

### Function `passwordStrength`

The rough strength estimate of a password or passphrase, after the review choice the person
made (`choice` and `position` as for the long operations), so that it is of the final text.
Returns JSON `{ bits, weak }`.

```rust
#[wasm_bindgen(js_name = passwordStrength)]
pub fn password_strength(
    password_utf8: Vec<u8>,
    choice: &str,
    position: f64,
) -> Result<String, JsError>
```

### Function `makePassword`

Makes a password. `kind` is "words", "checkWord" or "characters"; `count` the words or
characters, by default as many as the command-line tool makes: 5 words or 16 characters.
"checkWord" always makes five words and their check word and takes no count (INVALID_REQUEST),
as `mhfe password` refuses `--check-word` with `--words`, rather than give another size than
the one asked for. With `rolls_utf8` not empty, the words come from real dice, five digits from
1 to 6 per word; otherwise from `random`, which the recipe probes first and refuses when it
cannot be random (RANDOM_FAILED). Returns JSON `{ password, bits, weak, checkWord }`, `bits` a
number as `passwordStrength` gives it.

```rust
#[wasm_bindgen(js_name = makePassword)]
pub fn make_password(
    kind: &str,
    count: Option<f64>,
    rolls_utf8: Vec<u8>,
    mut random: JsRandom,
) -> Result<js_sys::JsString, JsError>
```

### Function `selfCheckPasswords`

The self-check of the passwords module at `tier`, "startup" or "full": the Unicode tables of
passwords, the check word, the generator and the random source, each with a case it must
refuse. The startup tier tries the source checks on scripted sources only; the full tier also
tries `random`, the page's `crypto.getRandomValues`. `skip_ids` leaves out parts that another
module of the page has passed already. Returns JSON as described at [`run_self_check`].

```rust
#[wasm_bindgen(js_name = selfCheckPasswords)]
pub fn self_check_passwords(
    tier: &str,
    skip_ids: Vec<String>,
    mut random: JsRandom,
    on_start: &js_sys::Function,
    on_result: &js_sys::Function,
) -> Result<String, JsError>
```

### Function `repairParameters`

The fixed values of the repair module.

```rust
#[wasm_bindgen(js_name = repairParameters)]
pub fn repair_parameters() -> Result<String, JsError>
```

### Function `repairWords`

The repair words of a container, as JSON `{ profile, words, repairsUnreadable, repairsWrong }`.

```rust
#[wasm_bindgen(js_name = repairWords)]
pub fn repair_words(container: &str, count: f64) -> Result<String, JsError>
```

### Function `repairContainer`

Repairs a container from its container phrase and card words as read, `?` for a word that cannot
be read. Returns JSON `{ container, containerFingerprint, unchanged, containerWords, cardWords,
changes: [{ onCard, position, read, word }] }`. A repair is never silent, and it does not show
that the card belongs to the container phrase, which only a rehearsal against the wallet does.

```rust
#[wasm_bindgen(js_name = repairContainer)]
pub fn repair_container(written: &str, card: &str) -> Result<String, JsError>
```

### Function `inspectContainer`

What a container phrase as typed is, before it is decrypted, checked or repaired, as JSON
`{ reading, wordCount, unreadable }`: "container" as it stands; "marked", words typed as "?"
with `unreadable` every word that cannot be read, from 1, for which a page asks for the repair
words at once; "notAContainer", a container's length but not a container, for which it offers
them; "wrongLength", a length no container has.

```rust
#[wasm_bindgen(js_name = inspectContainer)]
pub fn inspect_container(written: &str) -> Result<String, JsError>
```

### Function `selfCheckRepair`

The self-check of the repair module at `tier`, "startup" or "full": the BIP39 word list and
the repair words, each with a case it must refuse. `skip_ids` leaves out parts that another
module of the page has passed already. Returns JSON as described at [`run_self_check`].

```rust
#[wasm_bindgen(js_name = selfCheckRepair)]
pub fn self_check_repair(
    tier: &str,
    skip_ids: Vec<String>,
    on_start: &js_sys::Function,
    on_result: &js_sys::Function,
) -> Result<String, JsError>
```

### Function `walletParameters`

The fixed values of the wallet module, with every coin an address check knows.

```rust
#[wasm_bindgen(js_name = walletParameters)]
pub fn wallet_parameters() -> Result<String, JsError>
```

### Function `walletCheck`

Whether a recovered 24-word phrase, its UTF-8 bytes, passes the wallet check with the owner's
BIP39 passphrase, which must not be empty (WALLET_CHECK_NEEDS_PASSPHRASE). One BIP39 seed:
quick. Both secrets are wiped afterwards.

```rust
#[wasm_bindgen(js_name = walletCheck)]
pub fn wallet_check(phrase_utf8: Vec<u8>, passphrase_utf8: Vec<u8>) -> Result<bool, JsError>
```

### Function `walletFingerprint`

The master key fingerprint of a phrase, its UTF-8 bytes, with a BIP39 passphrase, which may be
empty, as eight hex digits. It does not reveal the phrase. Both secrets are wiped afterwards.

```rust
#[wasm_bindgen(js_name = walletFingerprint)]
pub fn wallet_fingerprint(
    phrase_utf8: Vec<u8>,
    passphrase_utf8: Vec<u8>,
) -> Result<String, JsError>
```

### Function `describeAddress`

What an address check would search, to show before it runs: JSON `{ coins, type, search,
addresses, onlyPath }`. `coin` is one of the ids of `walletParameters().coins` (INVALID_COIN
otherwise), or empty for every coin whose form the address has; `path` is empty for the
standard paths. `scan_gap` 0 states the usual search, and any other the first account's first
`scan_gap` receiving and change addresses, as the decoy search of two missing words looks for
an address. The library states it ([`AddressSearch::describe`]), the same call the self-check
part "address-search" compares with its known answers. Coins are given by their ids, which
`walletParameters().coins` names: a page for one coin carries no other coin's name.

```rust
#[wasm_bindgen(js_name = describeAddress)]
pub fn describe_address(
    address: &str,
    coin: &str,
    path: &str,
    scan_gap: f64,
) -> Result<String, JsError>
```

### Function `selfCheckWallet`

The self-check of the wallet module at `tier`, "startup" or "full": the BIP39 word list, the
wallet hashes, seeds, keys and address encodings, what an address check searches (the
statement of [`describe_address`]), the wallet check and the word hints, each with a case it
must refuse. `skip_ids` leaves out parts that another module of the page has passed already.
Returns JSON as described at [`run_self_check`]; no part names a coin.

```rust
#[wasm_bindgen(js_name = selfCheckWallet)]
pub fn self_check_wallet(
    tier: &str,
    skip_ids: Vec<String>,
    on_start: &js_sys::Function,
    on_result: &js_sys::Function,
) -> Result<String, JsError>
```

### Function `wordHints`

The hint for `typed_utf8`, a line typed so far from `list`, "bip39" or "eff" (INVALID_REQUEST
otherwise), as JSON `{ hint, count, words, completion: { letters, wordEnds } }`: "nothing" when
no word is being typed or it is whole with no longer word after it; "count" after one letter,
with how many words begin with it; "words" from two letters, with the words that begin with them
and their count; "noWord" when none does. `completion` is what Tab adds: the letters every such
word has next, and whether one word is left, which then ends with a space. The line may be part
of a password or a seed phrase: it is wiped after use, and so is the result's buffer, which
tells its last letters.

```rust
#[wasm_bindgen(js_name = wordHints)]
pub fn word_hints(list: &str, typed_utf8: Vec<u8>) -> Result<js_sys::JsString, JsError>
```

## Browser package: `web/client.d.ts`

### Constant `FAST_MODE`

Four Argon2 lanes in parallel; needs a cross-origin isolated page, such as `mhfe serve` gives.

```ts
export const FAST_MODE: "fast";
```

### Constant `STANDARD_MODE`

One lane after another; works everywhere, including a page opened as a file.

```ts
export const STANDARD_MODE: "standard";
```

### Type `MhfeMode`

The way a client runs Argon2: FAST_MODE or STANDARD_MODE.

```ts
export type MhfeMode = typeof FAST_MODE | typeof STANDARD_MODE;
```

### Type `WordCount`

The word counts of a BIP39 seed phrase and of a container.

```ts
export type WordCount = 12 | 15 | 18 | 21 | 24;
```

### Type `RepairWordCount`

The repair words a new container can get: none, or 2, 4, 6 or 8.

```ts
export type RepairWordCount = 0 | 2 | 4 | 6 | 8;
```

### Interface `MhfeSources`

runtime/worker.js and runtime/mhfe.wasm, with the core's two Argon2 builds.

```ts
export interface MhfeSources extends MhfePackageParts {
  /** Text of core/argon2-mt.js, the threaded Argon2 build. */
  argon2Threaded: string;
  /** Text of core/argon2-st.js, the single-threaded Argon2 build. */
  argon2SingleThreaded: string;
}
```

### Interface `MhfeProgress`

Where the rounds of an operation are, as `onProgress` receives it.

```ts
export interface MhfeProgress {
  /**
   * "encrypt" and "check" for an encryption, "recover" for a recovery or a hidden wallet,
   * "compare" once after a recovery's rounds, before it is compared with the wallet.
   */
  stage: "encrypt" | "check" | "recover" | "compare";
  /** The round that starts, from 1 to `rounds`; a "compare" report repeats the last round. */
  round: number;
  /** 12 for a recovery, 24 for an encryption with its check or the self-test, 36 for a rekey. */
  rounds: 12 | 24 | 36;
}
```

### Interface `MhfeSettings`

The password and settings that every operation on a container takes.

```ts
export interface MhfeSettings {
  /**
   * Password: ordinary single-line text or its UTF-8 bytes. Unpaired surrogates, control characters
   * (such as NUL, TAB and line breaks), U+2028 and U+2029 are refused.
   */
  password: MhfeSecret;
  /** The choice of the check word review of the password; default "asTyped". */
  passwordRepair?: MhfePasswordRepair;
  /** Pass multiplier, 0 to 1023. Default 0. */
  pim?: number;
  /** Memory level; a browser supports only 0 (2 GiB). Default 0. */
  memoryLevel?: number;
  /**
   * Called as each round starts. If it throws, or is async and its promise rejects while the
   * operation runs, the operation stops and rejects with CALLBACK_FAILED. It is not awaited.
   */
  onProgress?: (progress: MhfeProgress) => void | Promise<void>;
}
```

### Interface `MhfeParameters`

The fixed values of the suites and the limits of the browser build, from parameters().

```ts
export interface MhfeParameters {
  /** The package's release version, the same in every module. */
  version: string;
  /** The identifier of the 24-word suite, MHFE-BIP39-256-EXPERIMENTAL-3. */
  suiteId: string;
  /** The identifier of the same-length suite, MHFE-BIP39-LP-EXPERIMENTAL-4. */
  sameLengthSuiteId: string;
  /** The rounds of one encryption or one recovery: 12. */
  rounds: number;
  /** The highest PIM: 1023. */
  maxPim: number;
  /** The highest memory level of the specification: 21 (3 TiB). */
  maxMemoryLevel: number;
  /** The highest memory level a browser supports: 0 (2 GiB). */
  highestBrowserMemoryLevel: 0;
  /** The word counts of a seed phrase: 12, 15, 18, 21 and 24. */
  wordCounts: WordCount[];
  /** The phrase lengths that a 24-word container gives a built-in check: 12 to 21 words. */
  builtInCheckWordCounts: (12 | 15 | 18 | 21)[];
  /** The sizes of a card of repair words: 2, 4, 6 and 8. */
  repairWordCounts: (2 | 4 | 6 | 8)[];
  /** The card size suggested: 4 words, which repair four unreadable words or two wrong ones. */
  recommendedRepairWords: number;
  /** For each card size `count`, how many unreadable words or how many wrong ones it repairs. */
  repairCapacities: { count: number; unreadable: number; wrong: number }[];
  /** The error codes after which a session of hidden wallets stays open for another password. */
  hiddenWalletRefusals: MhfeErrorCode[];
  /** Addresses of each chain searchDecoy() searches for two missing words by default. */
  decoyScanGap: number;
  /** The parts of a self-check report that run Argon2: at 1 MiB, then at 64 and 256 MiB. */
  argon2Parts: string[];
}
```

### Interface `MhfePhraseFacts`

What readPhrase() tells of a seed phrase, before any password is asked.

```ts
export interface MhfePhraseFacts {
  /** The phrase with every word written out, for showing back to the user. */
  phrase: string;
  /** Its word count. */
  words: WordCount;
  /**
   * Almost always empty. When it is not, automatic detection would not give this phrase on its
   * own after recovery: tell the user to note the word count and choose it then.
   */
  otherLengths: WordCount[];
  /**
   * The containers the phrase can be encrypted into, 24 words first, with what each means;
   * `otherLengths` of each is the field above for that container, empty for a same-length one,
   * whose length is its own.
   */
  containers: {
    sameLength: boolean;
    words: WordCount;
    wrongWordPassesOneIn: number;
    otherLengths: WordCount[];
  }[];
}
```

### Interface `MhfeContainerFacts`

What readContainer() tells of a container phrase, before any password is asked.

```ts
export interface MhfeContainerFacts {
  /** The container with every word written out, for showing back to the user. */
  container: string;
  /** Its word count. */
  words: WordCount;
  /** The suite that its word count selects. */
  suiteId: string;
  /** The lengths its phrase can have: all five for 24 words, its own for a same-length one. */
  phraseLengths: WordCount[];
  /**
   * The phrase lengths whose recovery from it has a built-in check: 12 to 21 words for a 24-word
   * container, none for a same-length one.
   */
  builtInCheckLengths: (12 | 15 | 18 | 21)[];
  /**
   * For each phrase length, and "0" for the length detected, what confirms a recovery to encrypt
   * again: the built-in check, for a stated 12- to 21-word length of a 24-word container, or the
   * wallet or its owner, for every other length and for a detected one.
   */
  confirmationFor: Partial<Record<`${0 | WordCount}`, "builtInCheck" | "walletOrOwner">>;
  /** Whether hidden wallets open on it: 24-word containers only. */
  hiddenWallets: boolean;
  /** Whether the phrase and passphrase check is offered: 24-word containers only. */
  offersWalletCheck: boolean;
  /** The master key fingerprint of the container's own words: not the wallet's. */
  containerFingerprint: string;
}
```

### Type `MhfeKeepItem`

One thing the owner keeps, in the order the result lists them.

```ts
export type MhfeKeepItem =
  | { item: "containerWords"; words: WordCount }
  | { item: "password" }
  | { item: "passphrase" }
  /** Any BIP39 passphrase of the wallet, where it is not known whether it has one. */
  | { item: "passphraseIfAny" }
  | { item: "repairWords" }
  | { item: "pim"; value: number }
  | { item: "memoryLevel"; value: number }
  | { item: "wordCount"; words: WordCount };
```

### Interface `MhfeSealed`

A new container whose check has passed.

```ts
export interface MhfeSealed {
  /** The container phrase, every word in full. */
  container: string;
  /** The suite of the container. */
  suiteId: string;
  /** The master key fingerprint of the container's own words: not the wallet's. */
  containerFingerprint: string;
  /** Whether a recovery checks the phrase on its own: a 12- to 21-word phrase in 24 words. */
  builtInCheck: boolean;
  /**
   * As readPhrase() gives it: almost always empty; when it is not, detection would not give this
   * phrase on its own, and the owner notes its word count.
   */
  otherLengths: WordCount[];
  /** The repair words, made only once the check has passed; null without them. */
  repairWords: string | null;
  /** The profile of the repair words, MHFE-REPAIR-1; null without them. */
  repairProfile: "MHFE-REPAIR-1" | null;
  /**
   * What the owner keeps to recover the phrase, in this order: the container phrase and the
   * password, then where needed the passphrase, the repair words, the PIM, the memory level and the
   * word count.
   */
  keep: MhfeKeepItem[];
}
```

### Interface `MhfeCandidate`

One seed phrase that a recovery read from the container.

```ts
export interface MhfeCandidate {
  /** Its word count. */
  words: WordCount;
  /**
   * True when a 12- to 21-word phrase from a 24-word container passed its built-in check. Never
   * true for 24 words or for a same-length container, which have no check.
   */
  verified: boolean;
  /**
   * "verified": a 12- to 21-word phrase that passed its built-in check. "noBuiltInCheck": from a
   * same-length container, which has none. "readAs24": read as 24 words by detection, so for a
   * shorter original the password or a setting is wrong. "readAs24Chosen": read as 24 words, as
   * stated.
   */
  status: "verified" | "noBuiltInCheck" | "readAs24" | "readAs24Chosen";
  /** The recovered seed phrase, every word in full. */
  phrase: string;
  /** The suite of the container, which its word count selected. */
  suiteId: string;
  /** The master key fingerprint if the wallet has no BIP39 passphrase. */
  fingerprintWithoutPassphrase: string;
  /**
   * Whether a 24-word reading passes the 16-bit wallet check with the passphrase given to
   * decrypt(), or with none; null for every other length. Every recovery evaluates it: the
   * container does not show whether the phrase was made with the check.
   */
  walletCheck: boolean | null;
  /**
   * The length stated, where the built-in checks gave this reading another, which takes
   * precedence: a page says so. Null when the reading has the stated length or none was stated.
   */
  statedWords: WordCount | null;
  /** The other 12- to 21-word lengths whose built-in check passes too, by chance. */
  otherLengths: WordCount[];
}
```

### Interface `MhfeRecovery`

What decrypt() recovered.

```ts
export interface MhfeRecovery {
  /**
   * "ambiguous" when several lengths passed their check, or one did beside 24 stated words:
   * show every candidate, the checked ones first.
   */
  kind: "phrase" | "ambiguous";
  /** The phrases read, the checked ones first. */
  candidates: MhfeCandidate[];
}
```

### Type `MhfeCoin`

The coin of an address reference. "ethereum" covers every EVM network, such as BNB Smart Chain,
Polygon, Avalanche C-Chain, Arbitrum, Optimism and Base. Without one the address is searched as
every coin whose form it has: "1…" as Bitcoin and Bitcoin Cash, "3…" as Bitcoin and Litecoin,
"0x…" as Ethereum and Ethereum Classic, any other as its one coin.

```ts
export type MhfeCoin =
  | "bitcoin"
  | "ethereum"
  | "xrp"
  | "tron"
  | "zcash"
  | "dogecoin"
  | "bitcoin-cash"
  | "litecoin"
  | "ethereum-classic"
  | "cosmos"
  | "injective"
  | "dash";
```

### Interface `MhfeSearchProgress`

How far a search for missing words has come; `round` and `rounds` with the owner's wallet.

```ts
export interface MhfeSearchProgress {
  /** Always "search". */
  stage: "search";
  /** How many candidates have been compared. */
  candidate: number;
  /** How many candidates there are. */
  candidates: number;
  /** With the owner's wallet: the round of the current candidate's recovery that starts. */
  round?: number;
  /** With the owner's wallet: the rounds of each candidate's recovery. */
  rounds?: number;
}
```

### Interface `MhfeSearchResult`

The result of a search for missing words.

```ts
export interface MhfeSearchResult {
  /** Whether a candidate matched the reference. */
  found: boolean;
  /** The container phrase found, every word in full; null when no candidate matched. */
  container: string | null;
  /** The master key fingerprint of the container's own words; null when none matched. */
  containerFingerprint: string | null;
  /** Each missing word as found, with its position from 1. */
  words: { position: number; word: string }[];
  /** Where a matched address was found; null otherwise. */
  path: string | null;
  /** How many candidates there were. */
  candidates: number;
}
```

### Type `MhfeReference`

Exactly one kind of reference; an object with several is refused with a TypeError.

```ts
export type MhfeReference =
  /**
   * A single-key receiving address of the wallet, the strong check, searched on the standard paths
   * of its coin, or of every coin whose form it has when no `coin` is given, or only at `path`.
   */
  | {
      address: string;
      coin?: MhfeCoin;
      path?: string;
      fingerprint?: never;
      words?: never;
      walletCheck?: never;
    }
  /** The BIP32 master key fingerprint, eight hex digits: quick but weaker. */
  | {
      fingerprint: string;
      address?: never;
      coin?: never;
      path?: never;
      words?: never;
      walletCheck?: never;
    }
  /**
   * The built-in check of a 12- to 21-word original in a 24-word container: confirms the
   * password, not the wallet. A same-length container has none (NO_BUILT_IN_CHECK). 0 detects
   * the length, and with a check's `passphrase` finds a 24-word phrase drawn with the phrase +
   * passphrase check too.
   */
  | {
      words: 0 | 12 | 15 | 18 | 21;
      address?: never;
      coin?: never;
      path?: never;
      fingerprint?: never;
      walletCheck?: never;
    }
  /** The phrase and passphrase check of a 24-word container, with its BIP39 passphrase. */
  | {
      walletCheck: true;
      address?: never;
      coin?: never;
      path?: never;
      fingerprint?: never;
      words?: never;
    };
```

### Type `MhfeNoLengthAnswer`

The page's answer when a check's detection found no length: a length, or for 24 words the wallet.

```ts
export type MhfeNoLengthAnswer =
  | { words: 12 | 15 | 18 | 21 }
  | (Extract<MhfeReference, { address: string } | { fingerprint: string }> & {
      passphrase?: MhfeSecret;
    });
```

### Type `MhfeConfirmation`

How a rekey confirms the recovered phrase; readContainer().confirmationFor says which applies.

```ts
export type MhfeConfirmation =
  /**
   * Its built-in check, alone: no other kind may be given with it, and only with a 12- to 21-word
   * length stated; with the length detected it rejects with REFERENCE_REQUIRED. A stated length
   * that the check contradicts rejects with LENGTH_DIFFERS: confirm again with an address, the
   * fingerprint or the owner, on the same recovery with `onConfirmAgain`. Several lengths that
   * pass by accident reject it with AMBIGUOUS_LENGTH.
   */
  | { builtInCheck: true; address?: never; fingerprint?: never; owner?: never }
  | {
      /**
       * Shows the phrase to its owner to compare with the written backup; true goes on. With 24
       * words stated, one 12- to 21-word length whose check passes rejects it with
       * LENGTH_DIFFERS: the owner cannot tell the two readings apart, and an address or the
       * fingerprint confirms one. Several lengths that pass by accident reject it with
       * AMBIGUOUS_LENGTH unless the length stated is one of them: state the length of the reading
       * to compare.
       */
      owner: (check: {
        phrase: string;
        words: WordCount;
        /**
         * The length the user stated, present only where the built-in check found `words`
         * instead: say so before the owner compares.
         */
        statedWords?: WordCount;
        fingerprintWithoutPassphrase: string;
      }) => boolean | Promise<boolean>;
      builtInCheck?: never;
      address?: never;
      fingerprint?: never;
    }
  /** The wallet check (16 bits) never confirms a phrase to encrypt again. */
  | Exclude<MhfeReference, { words: number } | { walletCheck: true }>;
```

### Type `MhfeRekeyConfirmation`

A rekey's confirmation, with the user's answer whether the wallet has a BIP39 passphrase, which
the new container's keep list names.

```ts
export type MhfeRekeyConfirmation =
  | {
      /** The built-in check and the owner show nothing of a passphrase: the answer is required. */
      confirmation: Extract<MhfeConfirmation, { builtInCheck: true } | { owner: unknown }>;
      walletHasPassphrase: boolean;
      passphrase?: never;
    }
  | {
      /** An address or a fingerprint compared with the wallet's BIP39 passphrase. */
      confirmation: Exclude<MhfeConfirmation, { builtInCheck: true } | { owner: unknown }>;
      /** Non-empty: it shows that the wallet has one, and false is refused (INVALID_REQUEST). */
      passphrase: MhfeSecret;
      walletHasPassphrase?: boolean;
    }
  | {
      /**
       * An address or a fingerprint without a passphrase matches the phrase's wallet without
       * one, which says nothing about funds under a passphrase: it confirms only a wallet
       * stated to have none, and true is refused (INVALID_REQUEST).
       */
      confirmation: Exclude<MhfeConfirmation, { builtInCheck: true } | { owner: unknown }>;
      passphrase?: "" | undefined;
      walletHasPassphrase: false;
    };
```

### Type `MhfeConfirmAgainAnswer`

The page's answer when a rekey's confirmation is refused with AMBIGUOUS_LENGTH or
LENGTH_DIFFERS: another confirmation, judged on the same recovery without the rounds again.

```ts
export type MhfeConfirmAgainAnswer =
  | (Exclude<MhfeConfirmation, { builtInCheck: true } | { owner: unknown }> & {
      passphrase?: MhfeSecret;
      words?: never;
    })
  | (Extract<MhfeConfirmation, { owner: unknown }> & {
      /** One of `ownerLengths`; may be left out when there is only one. */
      words?: WordCount;
      passphrase?: never;
    });
```

### Interface `MhfeHiddenWallet`

A hidden wallet that open() recovered.

```ts
export interface MhfeHiddenWallet {
  /** Its seed phrase, every word in full. */
  phrase: string;
  /** Always 24: hidden wallets open on 24-word containers only. */
  words: 24;
  /** The master key fingerprint of the phrase without a BIP39 passphrase. */
  fingerprintWithoutPassphrase: string;
}
```

### Interface `MhfeHiddenWallets`

An open session of hidden wallets; nothing in it is listed or counted.

```ts
export interface MhfeHiddenWallets {
  /** Opens the wallet of a new password, typed twice; refusals leave the session open. */
  open(options: {
    password: MhfeSecret;
    passwordRepeat: MhfeSecret;
    passwordRepair?: MhfePasswordRepair;
    onProgress?: (progress: MhfeProgress) => void | Promise<void>;
  }): Promise<MhfeHiddenWallet | MhfeCancelled>;
  /**
   * Ends the session: the Rust code overwrites every password and the passphrase in it. During an
   * `open` it stops the worker at once instead, which frees the memory without overwriting it.
   * Every call returns the same promise, settled once the session has ended.
   */
  close(): Promise<void>;
}
```

### Interface `MhfeSelfTestFault`

Where a self-test that did not pass first left the published path. Its rounds are counted over
the whole self-test: 1 to 12 the suite 3 encryption, 13 to 24 the suite 4 recovery.

```ts
export interface MhfeSelfTestFault {
  /**
   * "argon2-input": Argon2id was given an input, password or salt, that the published vector does
   * not have at that round, so the fault lies before Argon2id: in the round's password or salt or
   * in the state the round started from. "argon2-key": the published input gave another key, so
   * the fault lies in Argon2id. "after-argon2": every Argon2id input and key was as published, so
   * the fault lies after an operation's last Argon2id call.
   */
  kind: "argon2-input" | "argon2-key" | "after-argon2";
  /** The round, 1 to 24; null for "after-argon2". */
  round: number | null;
  /**
   * The sentence a page shows as it is, such as "first wrong round 4 of 24: Argon2id returned
   * another key for the published input, so the fault is in Argon2id".
   */
  message: string;
}
```

### Interface `MhfeSelfTest`

What selfTest() found on the published vectors of both suites.

```ts
export interface MhfeSelfTest {
  /** Whether both vectors came out as published. */
  passed: boolean;
  /** The suite 3 vector, encrypted, and whether the container came out as published. */
  suite3: { vector: string; asPublished: boolean };
  /** The suite 4 vector, recovered, and whether the phrase came out as published. */
  suite4: { vector: string; asPublished: boolean };
  /**
   * The round of `fault`: where Argon2id's input or its key first differed from the published
   * one, 1 to 12 the suite 3 encryption and 13 to 24 the suite 4 recovery. Null when the test
   * passed or when the fault lies after the last Argon2id call. Only `fault` tells a fault in
   * Argon2id from one before it.
   */
  firstWrongRound: number | null;
  /** Null when the test passed. */
  fault: MhfeSelfTestFault | null;
}
```

### Class `MhfeClient`

Every operation returns a promise and reports every error by rejecting it, the checks of its
arguments included: none throws when it is called. mode(), maxSupportedMemLevel() and cancel()
are synchronous. Only the constructor throws, for missing parts. One long operation or session
runs at a time (BUSY otherwise); parameters, readPhrase and readContainer never wait.

```ts
export class MhfeClient {
```

#### `MhfeClient.constructor`

```ts
constructor(sources: MhfeSources);
```

Takes the package parts and the text of both Argon2 builds; it throws when one is missing.

#### `MhfeClient.mode`

```ts
mode(): MhfeMode;
```

"fast" on a cross-origin isolated page, otherwise "standard".

#### `MhfeClient.maxSupportedMemLevel`

```ts
maxSupportedMemLevel(): 0;
```

0: the highest memory level the build supports. Free memory is not measured.

#### `MhfeClient.startupCheck`

```ts
startupCheck(options?: { argon2?: boolean }): Promise<MhfeSelfCheckReport>;
```

The quick self-check of the core, made once per page for each choice and awaited by every
operation but parameters() and selfTest() before its first call (without Argon2 when none ran
yet). `argon2` (default true) also runs Argon2's known answer at 1 MiB through this mode's
build, which loads it; false leaves Argon2 out, listed as not run, for a quick check at a
page's start: every operation runs that known answer itself before its first round and after
its last. A failed part closes the client for good: every such operation then rejects with
SELF_CHECK_FAILED, the report attached. Not the rehearsal check, which is check().

An Argon2 build that does not start gave no wrong answer: Argon2 is "notAvailable", the detail
naming the cause, the client stays open, such a report is not kept (the next call checks
again), and an operation gets its own error. When only the threaded build of the fast mode
does not start, the check runs the single-threaded build of the standard mode instead, and
Argon2 is a "warning" whose detail says so.

#### `MhfeClient.fullCheck`

```ts
fullCheck(options?: {
  onProgress?: (progress: MhfeSelfCheckProgress) => void | Promise<void>;
}): Promise<MhfeSelfCheckReport>;
```

The full self-check, run anew each time, in seconds and with 256 MiB: every part with its
slower cases, and Argon2 at 64 and 256 MiB with the single-threaded build, then the threaded
one on a cross-origin isolated page (not run otherwise), never both at once. The published
vectors are listed as not run (selfTest()), the parts a browser cannot check as not available.
An Argon2 build that does not start makes its parts not available, as startupCheck() says.

#### `MhfeClient.parameters`

```ts
parameters(): Promise<MhfeParameters>;
```

The fixed values of the suites and the limits of the browser build; it never waits.

#### `MhfeClient.readPhrase`

```ts
readPhrase(phrase: string): Promise<MhfePhraseFacts>;
```

The phrase reaches the worker as UTF-8 bytes, which the worker and the WebAssembly wipe after
use, as in encrypt(); a phrase with an unpaired surrogate is refused (INVALID_PASSWORD_TEXT).

#### `MhfeClient.readContainer`

```ts
readContainer(container: string): Promise<MhfeContainerFacts>;
```

What a container phrase is, without a password: its words, its suite, the lengths its phrase
can have and what confirms each. It never waits.

#### `MhfeClient.encrypt`

```ts
encrypt(
  options: MhfeSettings & {
    phrase: string;
    passwordRepeat: MhfeSecret;
    /**
     * A container as long as the 12- to 21-word phrase instead of 24 words. Set it only on the
     * user's own choice, after showing its consequences: nothing detects a wrong password, the
     * container shows the phrase's length, and a word copied wrongly passes the shorter
     * checksum more often. Default false.
     */
    sameLength?: boolean;
    /**
     * Repair words of the new container phrase, made only once the check has passed. Default 0.
     */
    repairWordCount?: RepairWordCount;
    /**
     * Whether the wallet has a BIP39 passphrase, only where the page knows it, such as for a
     * phrase it drew itself: true adds it to what to keep, since MHFE encrypts only the phrase,
     * and false leaves it out. Left out or null, `keep` names any passphrase of the wallet
     * ("passphraseIfAny") instead.
     */
    walletHasPassphrase?: boolean | null;
    onUnverified?: (result: {
      container: string;
      containerFingerprint: string;
    }) => void | Promise<void>;
  },
): Promise<MhfeSealed | MhfeCancelled>;
```

Needs the password twice; after the password's own rules, a difference is refused with the
code PASSWORDS_DIFFER, and a password or repetition that is neither a string nor a Uint8Array
with a TypeError. Resolves
with the container only after it has been decrypted again and checked, or to MhfeCancelled
after cancel(); a failed check rejects with VERIFICATION_FAILED. `onUnverified` receives the
container before the check, for showing it marked as not yet verified; the page must then
report how the check ended. If `onUnverified` fails like `onProgress` can, the operation stops
and rejects with CALLBACK_FAILED.

#### `MhfeClient.decrypt`

```ts
decrypt(
  options: MhfeSettings & {
    container: string;
    words?: 0 | WordCount;
    /** The wallet's BIP39 passphrase for the 16-bit wallet check, "" (the default) for none. */
    passphrase?: MhfeSecret;
  },
): Promise<MhfeRecovery | MhfeCancelled>;
```

The container's word count selects the suite. `words` chooses the length of a 24-word
container's original; a same-length container takes only its own length.

#### `MhfeClient.check`

```ts
check(
  options: MhfeSettings & {
    container: string;
    reference: MhfeReference;
    passphrase?: MhfeSecret;
    /**
     * With `{ words: 0 }`: called when detection found no length and the 24-word reading did not
     * pass the 16-bit wallet check; the length or a wallet reference for 24 words, compared on
     * the same recovery, or null.
     */
    onNoLength?: () =>
      MhfeNoLengthAnswer | null | undefined | Promise<MhfeNoLengthAnswer | null | undefined>;
  },
): Promise<{
  matches: boolean;
  /**
   * "not verified" when only a 24-word reading came out and no address or fingerprint confirmed
   * it, which a wrong password gives too; `matches` is false then.
   */
  outcome: "matches" | "does not match" | "not verified";
  /** Where a matched address was found, such as "m/84'/0'/0'/0/5"; null otherwise. */
  path: string | null;
  /**
   * With a `passphrase`, an address or fingerprint is compared with the wallet with it, then with
   * the wallet without it: true when only the second matched, which confirms the phrase but not
   * the passphrase. Say so beside the match.
   */
  withoutPassphrase: boolean;
  /**
   * The original seed phrase's own checks, from the same recovery, to list with the match.
   * `builtInCheck` is the length of a 12- to 21-word one whose built-in check passes, the
   * stated one where it passes; with `{ words }` a check that passes at another length takes
   * precedence and matches, and this names that length. `otherLengths` are the other lengths
   * whose built-in check passes too, by chance: list every one, as nothing tells them apart.
   * `walletCheck` is whether the 24-word reading passes the 16-bit phrase + passphrase check
   * with the passphrase given, or with none if none was given; null for `{ words }` with a
   * length stated, for a same-length container, and when exactly one shorter length passes its
   * check and the reference did not match the 24-word reading. A phrase drawn without that
   * check almost always fails it, so that only a pass says anything.
   */
  evidence: { builtInCheck: number | null; otherLengths: WordCount[]; walletCheck: boolean | null };
} | MhfeCancelled>;
```

Rehearses a recovery against the wallet without showing the phrase: it recovers the container
and compares what it reads with `reference`. Resolves with whether it matches, where, and the
phrase's own checks from the same recovery, or to MhfeCancelled after cancel().

#### `MhfeClient.searchCandidates`

```ts
searchCandidates(options: { container: string }): Promise<{
  missing: number[];
  candidates: number;
  /** Whether searchWallet() with an address or fingerprint is offered: one missing word. */
  offersWalletSearch: boolean;
  /** Whether searchWallet() with the phrase's own checks is offered too. */
  offersOwnChecks: boolean;
}>;
```

The candidates of a container phrase with words typed as "?"; see client.js.

#### `MhfeClient.searchDecoy`

```ts
searchDecoy(options: {
  container: string;
  reference: Extract<MhfeReference, { address: string } | { fingerprint: string }>;
  passphrase?: MhfeSecret;
  /** First-account receiving and change addresses searched for two missing words; default
   * parameters().decoyScanGap. */
  scanGap?: number;
  onProgress?: (progress: MhfeSearchProgress) => void | Promise<void>;
}): Promise<MhfeSearchResult | MhfeCancelled>;
```

Searches for up to two missing words with the decoy wallet, without a password.

#### `MhfeClient.searchWallet`

```ts
searchWallet(
  options: Omit<MhfeSettings, "onProgress"> & {
    container: string;
    reference:
      | Extract<
          MhfeReference,
          { address: string } | { fingerprint: string } | { walletCheck: true }
        >
      | { builtInCheck: true };
    passphrase?: MhfeSecret;
    onProgress?: (progress: MhfeSearchProgress) => void | Promise<void>;
  },
): Promise<MhfeSearchResult | MhfeCancelled>;
```

Searches for one missing word with the owner's wallet, recovering every candidate.

#### `MhfeClient.rekey`

```ts
rekey(
  options: MhfeSettings & {
    container: string;
    words?: 0 | WordCount;
    newPassword: MhfeSecret;
    newPasswordRepeat: MhfeSecret;
    newPasswordRepair?: MhfePasswordRepair;
    newPim?: number;
    newMemoryLevel?: number;
    repairWordCount?: RepairWordCount;
    onUnverified?: (result: {
      container: string;
      containerFingerprint: string;
    }) => void | Promise<void>;
    /**
     * Called after AMBIGUOUS_LENGTH or LENGTH_DIFFERS, once the recovery's rounds are done:
     * another confirmation, judged on the same recovery, or null, which rejects with the
     * refusal. `ownerLengths` are the lengths at which the owner may compare the phrase with
     * their backup, empty where only an address or the fingerprint confirms it.
     */
    onConfirmAgain?: (refusal: {
      error: MhfeError;
      ownerLengths: WordCount[];
    }) =>
      | MhfeConfirmAgainAnswer
      | null
      | undefined
      | Promise<MhfeConfirmAgainAnswer | null | undefined>;
  } & MhfeRekeyConfirmation,
): Promise<
  | (MhfeSealed & {
      /**
       * The 16-bit wallet check of the recovered 24-word reading, with the reference's
       * passphrase or none; null for other lengths. It never confirms a rekey.
       */
      walletCheck: boolean | null;
    })
  | MhfeCancelled
>;
```

Encrypts a container again with a new password or settings; see client.js.

#### `MhfeClient.openHiddenWallets`

```ts
openHiddenWallets(options: {
  container: string;
  pim?: number;
  memoryLevel?: number;
  /** The main wallet's BIP39 passphrase, asked every time; empty for a wallet without one. */
  mainPassphrase: MhfeSecret;
}): Promise<MhfeHiddenWallets | MhfeCancelled>;
```

Opens a session of hidden wallets on a 24-word container, with the main wallet's BIP39
passphrase; the session's open() then recovers the wallet of each password.

#### `MhfeClient.selfTest`

```ts
selfTest(options?: {
  onProgress?: (progress: MhfeProgress) => void | Promise<void>;
}): Promise<MhfeSelfTest | MhfeCancelled>;
```

The published vectors at full cost: minutes and 2 GiB. Start it only when the person asks; it
does not wait for the startup check.

#### `MhfeClient.cancel`

```ts
cancel(): void;
```

Stops the running operation or session: its promise resolves at once to CANCELLED,
`{ cancelled: true }`, and its worker is terminated, as soon as it has loaded the WebAssembly
if it is still loading it.

## Browser package: `web/passwords.d.ts`

### Type `MhfePasswordsSources`

runtime/worker.js and runtime/mhfe.wasm.

```ts
export type MhfePasswordsSources = MhfePackageParts;
```

### Interface `MhfePasswordReview`

What review() finds of a password under the check word profile, before any Argon2 work.

```ts
export interface MhfePasswordReview {
  /** The check word profile, MHFE-PASSWORD-CHECK-1. */
  profile: "MHFE-PASSWORD-CHECK-1";
  /**
   * "notThisShape": not six words of the list with at most one gap, so the profile does not apply.
   * "fits": the six words fit together. "restorable": one word was left out or is not in the list,
   * and the check word restores it. "mismatch": all six words are in the list but do not fit; one
   * is wrong, at a place that cannot be told.
   */
  reading: "notThisShape" | "fits" | "restorable" | "mismatch";
  /** How the reviewed written form differs from the text typed; null when it does not. */
  correction: "extraSpaces" | "capitals" | "spacesAndCapitals" | null;
  /**
   * What the correction does, as the tools show it, such as "extra spaces removed"; null without
   * one.
   */
  correctionText: string | null;
  /** Whether "corrected" is a choice: a written form that fits as it is. */
  offersCorrection: boolean;
  /** Whether the repairs or the correction come before "as typed" among the answers. */
  repairsFirst: boolean;
  /** One for a restorable word, six for a mismatch; `typed` is null for a restored word. */
  repairs: { position: number; word: string; typed: string | null }[];
}
```

### Interface `MhfePasswordsParameters`

The module's fixed values, from parameters().

```ts
export interface MhfePasswordsParameters {
  /** The package's release version, the same in every module. */
  version: string;
  /** The check word profile, MHFE-PASSWORD-CHECK-1. */
  checkWordProfile: "MHFE-PASSWORD-CHECK-1";
  /** The words of a password by default: 5, about 64.6 bits. */
  defaultWords: number;
  /** The fewest words that are not weak: 4, about 51.7 bits. */
  recommendedWords: number;
  /** The most words a made password may have: 32. */
  mostWords: number;
  /** The characters of a password by default: 16, about 93.3 bits. */
  defaultCharacters: number;
  /** The fewest characters that are not weak: 12, about 70 bits. */
  recommendedCharacters: number;
  /** The most characters a made password may have: 64. */
  mostCharacters: number;
  /** The strength, in bits, below which a password is weak and gets a warning: 50. */
  weakBelowBits: number;
}
```

### Class `MhfePasswords`

Every method returns a promise and reports every error by rejecting it.

```ts
export class MhfePasswords extends MhfeModuleClass<MhfePasswordsParameters> {
```

#### `MhfePasswords.constructor`

```ts
constructor(sources: MhfePasswordsSources);
```

Takes the package parts; it throws when one is missing.

#### `MhfePasswords.review`

```ts
review(options: {
  password: MhfeSecret;
  passwordRepeat?: MhfeSecret;
}): Promise<MhfePasswordReview>;
```

With `passwordRepeat`, a new password typed twice: a difference, an empty repetition included,
is PASSWORDS_DIFFER.

#### `MhfePasswords.wordHints`

```ts
wordHints(options: { typed: MhfeSecret }): Promise<MhfeWordHint>;
```

The hint below a password being typed, from the EFF list; "noWord" is not shown there.

#### `MhfePasswords.strength`

```ts
strength(options: {
  password: MhfeSecret;
  passwordRepair?: MhfePasswordRepair;
}): Promise<{ bits: number; weak: boolean }>;
```

The rough strength estimate of a password, of the text that the review choice `passwordRepair`
gives: its bits, and whether it is below parameters().weakBelowBits.

#### `MhfePasswords.make`

```ts
make(
  options?:
    | { kind?: "words" | "characters"; count?: number; dice?: MhfeSecret }
    | { kind: "checkWord"; count?: never; dice?: MhfeSecret },
): Promise<{ password: string; bits: number; weak: boolean; checkWord: boolean }>;
```

`count`: words (1 to 32, by default 5) or characters (1 to 64, by default 16). "checkWord"
always gives five words and their check word and takes no `count`: one given is
INVALID_REQUEST, as `mhfe password` refuses `--check-word` with `--words`. `dice`: five digits from 1 to 6 per
word, separated by spaces; empty for the browser's randomness.

## Browser package: `web/repair.d.ts`

### Type `MhfeRepairSources`

runtime/worker.js and runtime/mhfe.wasm.

```ts
export type MhfeRepairSources = MhfePackageParts;
```

### Interface `MhfeRepairCard`

A card of repair words, from repairWords().

```ts
export interface MhfeRepairCard {
  /** The repair profile, MHFE-REPAIR-1. */
  profile: "MHFE-REPAIR-1";
  /** The repair words, one space apart. */
  words: string;
  /** Unreadable words the card repairs. */
  repairsUnreadable: number;
  /** Wrong words the card repairs: half as many. */
  repairsWrong: number;
}
```

### Interface `MhfeRepaired`

A container phrase that repairContainer() repaired with its card.

```ts
export interface MhfeRepaired {
  /** The repaired container, every word in full. */
  container: string;
  /** The master key fingerprint of the repaired container's own words: not the wallet's. */
  containerFingerprint: string;
  /** True when nothing needed a repair. */
  unchanged: boolean;
  /** Positions of the container phrase's words that were repaired, from 1. */
  containerWords: number[];
  /** Positions of the card's words that were wrong or unreadable, from 1. */
  cardWords: number[];
  /**
   * Every repaired word with what was read there, container phrase first: a repair is never
   * silent.
   */
  changes: { onCard: boolean; position: number; read: string | null; word: string }[];
}
```

### Interface `MhfeContainerReading`

What inspectContainer() reads in a container phrase as typed.

```ts
export interface MhfeContainerReading {
  /**
   * "container": valid as it stands. "marked": words typed as "?"; ask for the repair words at
   * once. "notAContainer": a container's length but not a container; offer to type it again or
   * to repair it. "wrongLength": a length no container has.
   */
  reading: "container" | "marked" | "notAContainer" | "wrongLength";
  /** Words typed, "?" included. */
  wordCount: number;
  /** For "marked": every word that cannot be read, from 1, words outside the list included. */
  unreadable: number[];
}
```

### Interface `MhfeRepairParameters`

The module's fixed values, from parameters().

```ts
export interface MhfeRepairParameters {
  /** The package's release version, the same in every module. */
  version: string;
  /** The repair profile, MHFE-REPAIR-1. */
  profile: "MHFE-REPAIR-1";
  /** The sizes of a card: 2, 4, 6 and 8 words. */
  repairWordCounts: (2 | 4 | 6 | 8)[];
  /** The card size suggested: 4 words, which repair four unreadable words or two wrong ones. */
  recommendedRepairWords: number;
  /** For each card size `count`, how many unreadable words or how many wrong ones it repairs. */
  repairCapacities: { count: number; unreadable: number; wrong: number }[];
}
```

### Class `MhfeRepair`

Every method returns a promise and reports every error by rejecting it.

```ts
export class MhfeRepair extends MhfeModuleClass<MhfeRepairParameters> {
```

#### `MhfeRepair.constructor`

```ts
constructor(sources: MhfeRepairSources);
```

Takes the package parts; it throws when one is missing.

#### `MhfeRepair.repairWords`

```ts
repairWords(options: { container: string; count: 2 | 4 | 6 | 8 }): Promise<MhfeRepairCard>;
```

Makes the card of `count` repair words for a container phrase.

#### `MhfeRepair.repairContainer`

```ts
repairContainer(options: { container: string; card: string }): Promise<MhfeRepaired>;
```

"?" stands for a word that cannot be read.

#### `MhfeRepair.inspectContainer`

```ts
inspectContainer(options: { container: string }): Promise<MhfeContainerReading>;
```

What a container phrase as typed is, before it is used; "?" stands for an unreadable word.

## Browser package: `web/runtime.d.ts`

### Type `MhfeErrorCode`

Every code an MhfeError carries: those of the Rust library (docs/API.md) and those of the
browser classes.

```ts
export type MhfeErrorCode =
  /** The original phrase is not a valid English BIP39 phrase. */
  | "INVALID_PHRASE"
  /** The container is not a valid English BIP39 phrase, or not one of the selected suite. */
  | "INVALID_CONTAINER"
  /**
   * A length other than 12, 15, 18, 21 or 24, or a length without the check asked for: a built-in
   * check of a 24-word phrase, or a wallet check of a phrase that is not 24 words.
   */
  | "INVALID_WORD_COUNT"
  /** A same-length container was asked for a 24-word original. */
  | "SAME_LENGTH_NEEDS_SHORT_PHRASE"
  /** The chosen length does not fit the container's word count. */
  | "LENGTH_CHOICE_NOT_APPLICABLE"
  /** The built-in check was asked for a same-length container. */
  | "NO_BUILT_IN_CHECK"
  /** The wallet check was asked for a same-length container. */
  | "NO_WALLET_CHECK"
  /** Hidden wallets were asked of a same-length container, which opens none. */
  | "NO_HIDDEN_WALLETS"
  /**
   * The built-in check alone was given where it does not confirm a recovery to encrypt again (a
   * 24-word original, a same-length container or a detected length): give an address, the
   * fingerprint or the owner.
   */
  | "REFERENCE_REQUIRED"
  /** The phrase recovered to encrypt again does not match the address or fingerprint. */
  | "REFERENCE_MISMATCH"
  /**
   * A hidden wallet's phrase passes a check: the built-in check of a shorter phrase, or by chance
   * (once in 65,536) the 16-bit wallet check.
   */
  | "HIDDEN_WALLET_PASSES_CHECK"
  /** Repair words that are not 2, 4, 6 or 8 English BIP39 words. */
  | "INVALID_REPAIR_WORDS"
  /** No repair within the repair words' bound passes the BIP39 checksum. */
  | "REPAIR_NOT_POSSIBLE"
  | "TOO_MANY_MISSING_WORDS"
  /**
   * Several lengths pass the built-in check, by rare chance: an address or the fingerprint tells
   * the readings apart, and a rekey needs one of them, or the owner with one of those lengths
   * stated.
   */
  | "AMBIGUOUS_LENGTH"
  /**
   * A rekey's built-in check finds another length than the one stated, which takes precedence:
   * rekey again confirmed by a receiving address or the master key fingerprint, or, for a stated
   * 12- to 21-word length, by the owner. With 24 words stated beside a shorter length that passes,
   * only an address or the fingerprint confirms one.
   */
  | "LENGTH_DIFFERS"
  /** PIM outside 0 to 1023. */
  | "INVALID_PIM"
  /** Memory level outside 0 to 21. */
  | "INVALID_MEMORY_LEVEL"
  /** The password is empty. */
  | "EMPTY_PASSWORD"
  /** More than 1024 bytes after normalization. */
  | "PASSWORD_TOO_LONG"
  /** The password bytes are not UTF-8. */
  | "INVALID_PASSWORD_UTF8"
  /** The password has a control character, U+2028 or U+2029. */
  | "CONTROL_CHARACTER_IN_PASSWORD"
  /** The password has a code point unassigned in Unicode 18.0.0. */
  | "UNASSIGNED_CHARACTER"
  /** No built-in check passes where a short length was stated or needed. */
  | "VERIFIER_MISMATCH"
  /** The container would equal the original. */
  | "FIXED_POINT"
  /** The new container did not decrypt to the original; discarded. */
  | "VERIFICATION_FAILED"
  /**
   * A part of the self-check gave another answer than its known one: the class stays closed for
   * good, and the error's `report` names the part. Also an Argon2 build that does not give its
   * known answer before or after an operation's rounds, whose result is then dropped.
   */
  | "SELF_CHECK_FAILED"
  /**
   * Files of different builds of the package: a class, runtime.js, worker.js, mhfe.wasm and the
   * Argon2 builds must come from one. Also a message of the worker that the page does not know or
   * cannot read, which ends the operation and stops the worker. Not kept: the next call checks
   * again.
   */
  | "PACKAGE_MISMATCH"
  /** The check's address cannot be used. */
  | "INVALID_ADDRESS"
  /** The check's path is malformed. */
  | "INVALID_DERIVATION_PATH"
  /** The fingerprint is not eight hexadecimal digits. */
  | "INVALID_FINGERPRINT"
  /** Less free memory than the level needs, also within a cgroup. */
  | "NOT_ENOUGH_MEMORY"
  /** The operating system refused the memory. */
  | "MEMORY_ALLOCATION_FAILED"
  /** The build cannot address that much memory (browser: > 0). */
  | "MEMORY_LEVEL_NOT_SUPPORTED_HERE"
  /** The Argon2 code reported an error. */
  | "ARGON2_FAILED"
  /** The BIP39 passphrase bytes are not UTF-8. */
  | "INVALID_PASSPHRASE"
  /** A choice the API does not know, or a step out of its order. */
  | "INVALID_REQUEST"
  /** An address's coin is not one the check knows. */
  | "INVALID_COIN"
  /** A generated password of more words or characters than allowed, or none. */
  | "INVALID_PASSWORD_SIZE"
  /** Dice digits for a word are not five digits from 1 to 6. */
  | "INVALID_DICE_ROLLS"
  /** A check word choice the review did not offer. */
  | "PASSWORD_REPAIR_NOT_OFFERED"
  /** A new password and its repetition differ. */
  | "PASSWORDS_DIFFER"
  /** The wallet check was asked for without a BIP39 passphrase. */
  | "WALLET_CHECK_NEEDS_PASSPHRASE"
  /** The random source failed or gave bytes that cannot be random. */
  | "RANDOM_FAILED"
  /** A hidden wallet's password was used already in this session. */
  | "PASSWORD_ALREADY_USED"
  /** A rekey that would give the old container again. */
  | "NEW_PASSWORD_SAME_AS_OLD"
  /** The owner said the recovered phrase is not theirs. */
  | "NOT_CONFIRMED_BY_OWNER"
  /** Anything else. */
  | "INTERNAL_ERROR"
  /**
   * A secret given as a string, such as a password, a passphrase or a phrase, has an unpaired
   * surrogate.
   */
  | "INVALID_PASSWORD_TEXT"
  /**
   * A secret has more than 8192 bytes as UTF-8, more than any answer the command-line tool reads:
   * a string of more than 8192 UTF-16 units is refused before it is copied.
   */
  | "SECRET_TOO_LONG"
  /** Another long operation runs, or a hidden wallet is being opened. */
  | "BUSY"
  /** A session of hidden wallets was used after it closed. */
  | "SESSION_CLOSED"
  /** The worker did not start within a minute, or stopped unexpectedly. */
  | "WORKER_FAILED"
  /** A callback of the page threw or rejected; its error is the `cause`. */
  | "CALLBACK_FAILED";
```

### Class `MhfeError`

The errors every module class of the mhfe browser package rejects with.

```ts
export class MhfeError extends Error {
```

#### `MhfeError.code`

```ts
readonly code: MhfeErrorCode;
```

What went wrong, one of MhfeErrorCode, for a page to act on.

#### `MhfeError.cause`

```ts
readonly cause?: unknown;
```

For CALLBACK_FAILED, the error that the page's callback threw or its promise rejected with.

#### `MhfeError.report`

```ts
readonly report?: MhfeSelfCheckReport;
```

For SELF_CHECK_FAILED from a class whose self-check failed: its report, to show.

#### `MhfeError.constructor`

```ts
constructor(
  code: MhfeErrorCode,
  message: string,
  options?: { cause?: unknown; report?: MhfeSelfCheckReport },
);
```

`message` is an English sentence that a page can show as it is.

### Constant `BUILD_ID`

The build of the package's files: the first 16 hex digits of the SHA-256 of a list of the
SHA-256 of every file a page loads (mhfe.wasm, runtime.js, worker.js, each class file and both
Argon2 builds) before any was stamped, the same in modules.json, each of these files and the
WebAssembly's custom section "mhfe-build". Two builds that differ in any of these files differ
in it, so that their parts are never used together (PACKAGE_MISMATCH).

```ts
export const BUILD_ID: string;
```

### Type `MhfeSelfCheckTier`

"startup": the quick check before a class's first operation; "full": the self-test's.

```ts
export type MhfeSelfCheckTier = "startup" | "full";
```

### Type `MhfeComponentOutcome`

"passed": every case gave its known answer. "warning": it works, with a limit the detail names,
such as the single-threaded Argon2 build checked because the threaded one did not start.
"notAvailable": it cannot be checked here, for the reason given, such as an Argon2 build that
did not start. "notRun": not checked in this run, for the reason given. "failed": do not use the
program on this computer. A startup report with a "warning" or a "notAvailable" part is not
kept: the next call checks again.

```ts
export type MhfeComponentOutcome = "passed" | "warning" | "notAvailable" | "notRun" | "failed";
```

### Interface `MhfeComponentResult`

One part of a self-check.

```ts
export interface MhfeComponentResult {
  /** A stable identifier, such as "repair-words". */
  id: string;
  /** The name a person reads, such as "Repair words (MHFE-REPAIR-1)". It names no coin. */
  label: string;
  /** How the part came out. */
  outcome: MhfeComponentOutcome;
  /**
   * For any outcome but "passed": the reason, or the case that differed by its place, such as
   * "card 2 of 7 gives other words". Never a secret, a coin or a vector's text.
   */
  detail?: string;
}
```

### Interface `MhfeSelfCheckReport`

The report of a class's startupCheck() or fullCheck().

```ts
export interface MhfeSelfCheckReport {
  /** Whether no part failed; warnings and parts not available or not run do not fail it. */
  passed: boolean;
  /** Which check made the report. */
  tier: MhfeSelfCheckTier;
  /** The package's release version, from the WebAssembly; null when no worker could run. */
  version: string | null;
  /** BUILD_ID of the files that ran. */
  buildId: string;
  /** The page's own parts first, then the class's, in their order. */
  components: MhfeComponentResult[];
}
```

### Type `MhfeSelfCheckProgress`

A part a worker runs in a self-check, as it starts (`running: true`) and as it ends.

```ts
export type MhfeSelfCheckProgress =
  { id: string; label: string; running: true } | (MhfeComponentResult & { running: false });
```

### Interface `MhfeCancelled`

What a long operation resolves to when cancel() stopped it: a cancel is no error.

```ts
export interface MhfeCancelled {
  /** Always true. */
  readonly cancelled: true;
}
```

### Constant `CANCELLED`

What a long operation resolves to when cancel() stopped it: `{ cancelled: true }`.

```ts
export const CANCELLED: MhfeCancelled;
```

### Type `MhfeSecret`

A secret as text or as its UTF-8 bytes; a caller's own array is copied, never emptied. One that
a method lets the caller leave out is empty only when left out: null is a TypeError.

```ts
export type MhfeSecret = string | Uint8Array;
```

### Interface `MhfeWordHint`

The hint below a line of words being typed: see MhfeWallet.wordHints().

```ts
export interface MhfeWordHint {
  /** "count" after one letter of the last word, "words" from two, "noWord" when none begins so. */
  hint: "nothing" | "count" | "words" | "noWord";
  /** How many words of the list begin with the letters typed. */
  count: number;
  /** For "words": those words, in list order. */
  words: string[];
  /** What Tab adds: the letters all those words share next, and a space when one word is left. */
  completion: { letters: string; wordEnds: boolean };
}
```

### Type `MhfePasswordRepair`

The choice made after a check word review (MhfePasswords.review): the password as typed (the
default), its written form, or the repair at a word, from 1.

```ts
export type MhfePasswordRepair = "asTyped" | "corrected" | { repair: number };
```

### Interface `MhfePackageParts`

The package files every module class takes.

```ts
export interface MhfePackageParts {
  /** Text of runtime/worker.js. */
  workerSource: string;
  /**
   * runtime/mhfe.wasm as bytes or as a compiled module. A page that uses several module
   * classes compiles it once, with WebAssembly.compile, and passes the module to each.
   */
  wasm: Uint8Array | WebAssembly.Module;
}
```

### Class `MhfeModuleClass`

What MhfeRepair, MhfePasswords and MhfeWallet have in common. Every method returns a promise and
reports every error by rejecting it.

```ts
export class MhfeModuleClass<Parameters> {
```

#### `MhfeModuleClass.startupCheck`

```ts
startupCheck(): Promise<MhfeSelfCheckReport>;
```

The quick self-check, made once per page and awaited by every other method of the class but
parameters(), fullCheck() and cancel() before its first call: known answers of each part the
class computes, each with a case it must refuse. A failed part closes the class for good: every
such method then rejects with SELF_CHECK_FAILED, the report attached. A page awaits it before
it enables any field and shows the report on failure.

#### `MhfeModuleClass.fullCheck`

```ts
fullCheck(options?: {
  onProgress?: (progress: MhfeSelfCheckProgress) => void | Promise<void>;
}): Promise<MhfeSelfCheckReport>;
```

The full self-check, run anew each time, in seconds; a failed part closes the class too.

#### `MhfeModuleClass.parameters`

```ts
parameters(): Promise<Parameters>;
```

The module's fixed values.

### Class `CompiledModule`

The parts the module classes share; a page uses the classes, not these.

```ts
export class CompiledModule {
```

#### `CompiledModule.constructor`

```ts
constructor(wasm: Uint8Array | WebAssembly.Module, name: string);
```

Keeps `wasm`; anything but bytes or a compiled module is a TypeError that names `name`.

#### `CompiledModule.source`

```ts
readonly source: Uint8Array | WebAssembly.Module;
```

The bytes or the module the page passed: the classes made with the same one share their
self-check results on the page.

#### `CompiledModule.get`

```ts
get(): Promise<WebAssembly.Module>;
```

The compiled WebAssembly, compiled at the first call, which a worker receives as it is.

### Class `PackageCheck`

The self-check of one class on its page; the classes use it, a page calls theirs.

```ts
export class PackageCheck {
```

#### `PackageCheck.constructor`

```ts
constructor(options: {
  wasm: CompiledModule;
  classFile: string;
  classBuildId: string;
  needs?: ("random" | "threads")[];
  secrets: boolean;
  identityOf?: (id: string) => unknown;
});
```

`wasm` is the class's CompiledModule; `classFile` and `classBuildId` name the class file and
its stamped build. `needs` lists what the class needs beyond workers and WebAssembly: "random"
(crypto.getRandomValues) and "threads" (SharedArrayBuffer on an isolated page). `secrets` says
whether the class encodes secrets; `identityOf(id)` tells apart parts whose outcome depends on
more than the WebAssembly.

## Browser package: `web/wallet.d.ts`

### Type `MhfeWalletSources`

runtime/worker.js and runtime/mhfe.wasm.

```ts
export type MhfeWalletSources = MhfePackageParts;
```

### Interface `MhfeWalletParameters`

The module's fixed values, from parameters().

```ts
export interface MhfeWalletParameters {
  /** The package's release version, the same in every module. */
  version: string;
  /**
   * The coins an address may belong to: the id that methods take, the name to show and the forms of
   * its addresses.
   */
  coins: { id: string; name: string; addressForms: string }[];
  /**
   * The bits of the phrase and passphrase check: 16, so a wrong passphrase passes about once in
   * 65,536.
   */
  walletCheckBits: number;
}
```

### Class `MhfeWallet`

Every method returns a promise and reports every error by rejecting it.

```ts
export class MhfeWallet extends MhfeModuleClass<MhfeWalletParameters> {
```

#### `MhfeWallet.constructor`

```ts
constructor(sources: MhfeWalletSources);
```

Takes the package parts; it throws when one is missing.

#### `MhfeWallet.walletCheck`

```ts
walletCheck(options: { phrase: string; passphrase: MhfeSecret }): Promise<boolean>;
```

A 24-word phrase and a passphrase that is not empty; otherwise refused.

#### `MhfeWallet.fingerprint`

```ts
fingerprint(options: { phrase: string; passphrase?: MhfeSecret }): Promise<string>;
```

The BIP32 master key fingerprint of the phrase with `passphrase`, eight hex digits; without
one, or with "", that of the wallet without a passphrase.

#### `MhfeWallet.wordHints`

```ts
wordHints(options: { typed: MhfeSecret }): Promise<MhfeWordHint>;
```

The hint below a line of BIP39 words being typed, by the command-line tool's rule.

#### `MhfeWallet.describeAddress`

```ts
describeAddress(options: {
  address: string;
  coin?: string;
  path?: string;
  /** 0, the default, for the usual search; else the decoy search's first-account gap. */
  scanGap?: number;
}): Promise<{
  /** The ids of the coins searched: without `coin`, every coin of the address's form. */
  coins: string[];
  /** The address type, such as "native SegWit (BIP84)", when the coin has several. */
  type: string | null;
  /** The path pattern searched, or the one path given. */
  search: string;
  /** How many addresses it derives at most; above 2^53 a JavaScript number is rounded. */
  addresses: number;
  onlyPath: boolean;
}>;
```

`coin` is an id of parameters().coins; without it, every coin whose form the address has.
