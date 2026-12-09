# mhfe command reference

Every command of `mhfe` with its options, as `mhfe --help` and `mhfe <command> --help` print them on Linux. `cargo xtask reference` writes this file from the program built from the sources, and `cargo xtask reference --check` refuses it when it differs from what the program prints, so it is never edited by hand. The [command guide](CLI.md) shows how the commands are used.

## `mhfe`

```text
MHFE: Memory-Hard Feistel Encryption for BIP39 Mnemonics

Encrypts an English BIP39 seed phrase of 12 to 24 words into a password-
protected container that is itself a valid BIP39 phrase: 24 words, or as many
as a 12- to 21-word original seed phrase if you choose so. Recovers the
original seed phrase from it.
Suites MHFE-BIP39-256-EXPERIMENTAL-3 and MHFE-BIP39-LP-EXPERIMENTAL-4.

Usage: mhfe <COMMAND>

Commands:
  encrypt         Encrypt a seed phrase into a container
  decrypt         Decrypt a container back into the seed phrase
  check           Rehearse a recovery without ever showing the phrase
  rekey           Change the password or settings of a container
  repair          Repair a container phrase with its repair words
  repair-words    Make repair words for a container phrase
  password        Make a strong password of words or characters
  self-test       Test every part of this program
  serve           Serve a browser tool on this computer in fast mode
  test-benchmark  [test only] Time one encryption and one recovery
  help            Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version

Examples:
  mhfe                            Choose a command from a menu
  mhfe encrypt                    Encrypt a phrase with the default settings
  mhfe encrypt --pim 1 --mem 1    Encrypt with twice the passes and 3 GiB
  mhfe decrypt                    Decrypt a container
  mhfe decrypt --pim 1 --mem 1    Decrypt a container made with those settings
  mhfe check                      Rehearse a recovery without showing the phrase
  mhfe check --address            Rehearse it against a wallet address
  mhfe rekey                      Change the password or settings of a container
  mhfe repair                     Repair a container phrase with its repair
                                  words
  mhfe repair-words --count 4     Make four repair words for a container phrase
  mhfe password                   Make a strong password of five dice words
  mhfe password --dice --words 6  Make a password of six words from real dice
  mhfe self-test                  Test every part of this program, in seconds
  mhfe self-test --vectors        Also run the published vectors: minutes, 2 GiB
  mhfe serve tool.html            Open a browser tool in fast mode
  mhfe encrypt --help             Every option of a command, more examples

Examples with every option:
  mhfe encrypt --pim 3 --mem 2 --same-length --new-password check-word
      PIM 3 and 4 GiB, a container as long as a 12- to 21-word phrase, and a
      password that MHFE makes: five words and a check word

  mhfe decrypt --pim 3 --mem 2 --words auto --repair --scan-gap 100
      Those settings, the length detected, the repair words asked right after
      the container, and without them a search for two missing words over the
      first 100 addresses

  mhfe rekey --pim 3 --mem 2 --new-pim 1 --new-mem 0 --new-password words
      From PIM 3 and 4 GiB to PIM 1 and 2 GiB, under five dice words that MHFE
      makes; --words, --repair and --scan-gap as for decrypt

Secrets are typed on a private screen, never passed as arguments. Use MHFE on a
trusted computer without a network connection. -h gives a short summary of a
command, --help the full explanation.
Experimental: not independently reviewed.
```

## `mhfe encrypt`

```text
Encrypt a seed phrase into a container

The container is itself a valid BIP39 phrase: 24 words by default, or for a 12-
to 21-word phrase, if you choose so, as many words as the phrase. With the
default settings the container and the password are all that recovery needs.
Encryption runs 24 rounds: 12 to encrypt, then 12 that decrypt the new container
again and compare the result with the original seed phrase. At the default
settings this takes about two to four minutes.

Usage: mhfe encrypt [OPTIONS]

Options:
      --pim <N>
          Pass multiplier, 0 to 1023 (default 0).

          Every step adds the default work again: PIM 1 doubles the time of the
          encryption and of every recovery, PIM 9 makes it ten times as long.
          Each guess of the password costs an attacker the same extra time.

          Recovery must use the same PIM. At 0 there is nothing to keep; any
          other value must be remembered or recorded, like part of the password,
          because it cannot be found from the container. It may be kept secret.

      --mem <LEVEL>
          Memory level, 0 to 21 (default 0: 2 GiB).

          The memory of every Argon2 call, doubling every two levels; the time
          grows in proportion to it:

          0 = 2 GiB, 1 = 3 GiB, 2 = 4 GiB, 3 = 6 GiB, 4 = 8 GiB, ... 21 = 3 TiB

          Recovery must use the same level and needs that much free memory, so
          choose a level that the computer you will recover on can provide. The
          browser tools support level 0 only. At 0 there is nothing to keep; any
          other level must be remembered or recorded like the PIM, and it may be
          kept secret.

      --same-length
          Keep the length of a 12- to 21-word phrase instead of making 24 words.

          Without it, a person at a terminal is asked, and 24 words is the
          default. A container of the phrase's own length looks like any other
          phrase, but nothing detects a wrong password: it opens another, empty
          wallet. The container also shows the phrase's length, and a word
          copied wrongly passes its shorter checksum more often. A 24-word
          phrase always gives 24 words.

      --new-password <KIND>
          How the new password comes: own, words, check-word or chars.

          own: typed twice, as a script always does. words: five dice words,
          about 64.6 bits. check-word: five words and a check word that repairs
          one mistyped word. chars: sixteen random characters, about 93.3 bits.
          A password made is shown once, to be written down and typed back.
          Asked at a terminal that can show a list when not given; elsewhere the
          password is typed.

      --repair-words <N>
          Repair words of the new container: 2, 4, 6 or 8, or 0 for none.

          Asked at a terminal when not given; a script that does not give it
          gets none.

      --stdin
          Read the answers from standard input (for scripts).

          Input: the phrase, the password and the password again, one per line.
          Output: the container on one line, printed only after its check has
          passed, with --repair-words N its repair words on a second line.
          Messages go to standard error. The container has 24 words unless
          --same-length is given.

  -h, --help
          Print help (see a summary with '-h')

What it asks for:
  Original seed phrase  on a private screen; 12 to 24 words; four letters per
                        word are enough
  Container length      for 12 to 21 words: 24 words (default) or the same
                        length; ? explains both
  Repair words          at a terminal: none, or 2, 4, 6 or 8 for a card kept
                        apart from the container phrase
  Password              on a private screen, typed twice

Examples:
  mhfe encrypt
      Encrypt with the default settings

  mhfe encrypt --same-length
      A container as long as the 12- to 21-word phrase

  mhfe encrypt --pim 1
      Twice the work of the default

  mhfe encrypt --mem 1
      3 GiB of memory instead of 2 GiB

  mhfe encrypt --pim 1 --mem 1
      Both: twice the passes, 3 GiB of memory

  your-program | mhfe encrypt --stdin > container.txt
      A script: the three answers from another program, the container into a
      file

The container appears after the first 12 rounds, marked as not yet verified,
while MHFE decrypts it again to check it. Rely on it only after "Verified".
Output redirected to a file or a program gets the container only after the
check.
Experimental: not independently reviewed.
```

## `mhfe decrypt`

```text
Decrypt a container back into the seed phrase

Runs 12 rounds, one to two minutes at the default settings, and shows the
decrypted seed phrase. Use the PIM and memory level of the encryption; at the
defaults no option is needed.

Every password decrypts the container into a seed phrase: yours with your own
password, another one, such as a hidden wallet's, with any other. At a terminal
you may type several passwords, each with its settings; every question comes
before the work, and each phrase is shown under its password as soon as it is
decrypted, on one screen that scrolls.

Usage: mhfe decrypt [OPTIONS]

Options:
      --pim <N>
          Pass multiplier, 0 to 1023 (default 0).

          Every step adds the default work again: PIM 1 doubles the time of the
          encryption and of every recovery, PIM 9 makes it ten times as long.
          Each guess of the password costs an attacker the same extra time.

          Recovery must use the same PIM. At 0 there is nothing to keep; any
          other value must be remembered or recorded, like part of the password,
          because it cannot be found from the container. It may be kept secret.

      --mem <LEVEL>
          Memory level, 0 to 21 (default 0: 2 GiB).

          The memory of every Argon2 call, doubling every two levels; the time
          grows in proportion to it:

          0 = 2 GiB, 1 = 3 GiB, 2 = 4 GiB, 3 = 6 GiB, 4 = 8 GiB, ... 21 = 3 TiB

          Recovery must use the same level and needs that much free memory, so
          choose a level that the computer you will recover on can provide. The
          browser tools support level 0 only. At 0 there is nothing to keep; any
          other level must be remembered or recorded like the PIM, and it may be
          kept secret.

      --repair
          Repair the container phrase with its repair words.

          The repair words are asked right after the container phrase; a script
          gives them on the next line. Without it, a terminal asks for them when
          a word is typed as ? or when the words are not a valid container.

      --scan-gap <N>
          Addresses of each chain a search for two missing words covers (default
          20).

          Without the repair words, two words of the container phrase are found
          by an address of the container's own wallet among the first N
          receiving and N change addresses of its first account. 20 is the gap
          of unused addresses a wallet leaves; give more for an address further
          on: the search takes longer in proportion. Asked at a terminal when
          not given.

      --words <N>
          Length of the original seed phrase if known: 12, 15, 18, 21, 24, or
          auto.

          Without it, or with auto, the length is detected: a 12- to 21-word
          original seed phrase carries a built-in check, and the length whose
          check passes is shown as verified. When no check passes, the 24-word
          reading is shown, not verified. When several pass, every candidate is
          shown.

          A stated length does not replace detection: a built-in check that
          passes takes precedence, and the tool says so. A stated short length
          that no check passes is refused: the password or a setting is probably
          wrong, or the phrase has 24 words. With 24 stated and a short check
          that passes, both readings are shown, the checked one first; a 24-word
          original seed phrase reads as shorter about once in four billion, and
          encryption says so when it happens.

          A container of 12 to 21 words keeps the length of its original seed
          phrase: it accepts only its own length here, and any other length is
          refused before anything is computed.

      --passphrase-used <yes|no>
          Whether a BIP39 passphrase is used: yes or no

      --stdin
          Read the answers from standard input (for scripts).

          Input: the container, with --repair then its repair words, then the
          password, one per line, and for a 24-word container with
          --passphrase-used yes, unless --words states 12 to 21, the BIP39
          passphrase of the original seed phrase on the next line, for the
          16-bit check of a 24-word reading; without it the check runs with no
          passphrase. Output: one line per result, "<words>
          <verified|unverified> <phrase>". Messages, the outcome of the 16-bit
          check among them, go to standard error.

  -h, --help
          Print help (see a summary with '-h')

What it asks for:
  Container         shown while typed; 24 words, or as many as the original seed
                    phrase for a container of the same length; four letters per
                    word are enough
  Password          on a private screen
  BIP39 passphrase  for a 24-word container, right after the password, unless
                    --words states 12 to 21: whether the original seed phrase
                    has one, and if so the passphrase, on a private screen, for
                    the 16-bit check of a 24-word reading; --passphrase-used
                    answers the question
  More passwords    at a terminal, if you choose to add them, each with its
                    settings: each recovers its own seed phrase; not with
                    --words 12 to 21 on a 24-word container, whose check every
                    other password fails

Examples:
  mhfe decrypt
      Detect the length of the original seed phrase

  mhfe decrypt --words 24
      The original seed phrase has 24 words

  mhfe decrypt --pim 1 --mem 1
      The settings used for encryption

  mhfe decrypt --pim 1 --mem 1 --words 24
      Those settings and a 24-word original seed phrase

  your-program | mhfe decrypt --stdin
      A script: the container and the password from another program

The decrypted seed phrase is shown on the screen: decrypt only on a trusted
computer without a network connection.
Experimental: not independently reviewed.
```

## `mhfe check`

```text
Rehearse a recovery without ever showing the phrase

Runs the same 12 rounds as a recovery and compares the result with something you
know about the wallet: a receiving address, the master key fingerprint, or, for
a 12- to 21-word original seed phrase, its built-in check. Without a reference
option it offers a list.

Usage: mhfe check [OPTIONS]

Options:
      --pim <N>
          Pass multiplier, 0 to 1023 (default 0).

          Every step adds the default work again: PIM 1 doubles the time of the
          encryption and of every recovery, PIM 9 makes it ten times as long.
          Each guess of the password costs an attacker the same extra time.

          Recovery must use the same PIM. At 0 there is nothing to keep; any
          other value must be remembered or recorded, like part of the password,
          because it cannot be found from the container. It may be kept secret.

      --mem <LEVEL>
          Memory level, 0 to 21 (default 0: 2 GiB).

          The memory of every Argon2 call, doubling every two levels; the time
          grows in proportion to it:

          0 = 2 GiB, 1 = 3 GiB, 2 = 4 GiB, 3 = 6 GiB, 4 = 8 GiB, ... 21 = 3 TiB

          Recovery must use the same level and needs that much free memory, so
          choose a level that the computer you will recover on can provide. The
          browser tools support level 0 only. At 0 there is nothing to keep; any
          other level must be remembered or recorded like the PIM, and it may be
          kept secret.

      --repair
          Repair the container phrase with its repair words.

          The repair words are asked right after the container phrase; a script
          gives them on the next line. Without it, a terminal asks for them when
          a word is typed as ? or when the words are not a valid container.

      --scan-gap <N>
          Addresses of each chain a search for two missing words covers (default
          20).

          Without the repair words, two words of the container phrase are found
          by an address of the container's own wallet among the first N
          receiving and N change addresses of its first account. 20 is the gap
          of unused addresses a wallet leaves; give more for an address further
          on: the search takes longer in proportion. Asked at a terminal when
          not given.

      --address
          Compare with a receiving address (strong check).

          Asks for a single-key receiving address of the wallet and tells its
          coin from it: Bitcoin, Bitcoin Cash, Cosmos, Dash, Dogecoin, Ethereum
          and EVM networks, Ethereum Classic, Injective, Litecoin, Tron, XRP or
          Zcash. A Bitcoin address may be legacy, nested SegWit, native SegWit
          or Taproot, also on testnet, and a Zcash one transparent. An address
          that two coins write alike, 1… (Bitcoin and Bitcoin Cash), 3… (Bitcoin
          and Litecoin) or 0x… (Ethereum and Ethereum Classic), is searched as
          both. It searches the first 100 receiving and change addresses of
          accounts 0 to 9 on the standard paths of that address, which it shows
          before the check.

          With a BIP39 passphrase the wallet with it is compared first, then the
          wallet without it. A match with the first confirms the phrase and the
          passphrase, with the second the phrase alone, and the result says
          which.

      --coin <COIN>
          With --address: search only the paths of this coin.

          One of bitcoin, bitcoin-cash, cosmos, dash, dogecoin, ethereum,
          ethereum-classic, injective, litecoin, tron, xrp, zcash. ethereum
          covers every EVM network, such as BNB Smart Chain, Polygon, Avalanche
          C-Chain, Arbitrum, Optimism and Base. Without this option the coin is
          told from the address.

      --fingerprint
          Compare with the master key fingerprint (quick, weaker).

          Asks for the BIP32 master key fingerprint, eight hexadecimal digits
          such as 73c5da0a, which many wallets show. It has only 32 bits: a
          match is very likely right, but it is a weaker proof than an address.

      --words <N>
          The container's built-in check, of a 12- to 21-word original seed
          phrase.

          N is the length of the original seed phrase: 12, 15, 18 or 21, or auto
          to detect it. A check that passes at another length takes precedence
          and matches, and the tool says so. A match confirms the password and
          the settings only, not the wallet or a BIP39 passphrase. A 24-word
          original seed phrase and a container as long as its original seed
          phrase have no built-in check; compare them with an address or the
          fingerprint. With auto, the BIP39 passphrase of the original seed
          phrase is asked too, which finds a 24-word phrase drawn to pass the
          phrase + passphrase check.

      --path <PATH>
          With --address: look only at this derivation path.

          A full path such as m/84'/0'/0'/0/5, for an address outside the
          standard search. Only this one address is compared.

      --stdin
          Read the answers from standard input (for scripts); needs a reference
          option. With --repair the repair words follow the container.

          Input: the container, the password, then with --address or
          --fingerprint the BIP39 passphrase (an empty line if none) and the
          reference, and with --words auto the BIP39 passphrase of the original
          seed phrase (an empty line if none), one per line. With --address,
          --coin names the coin of the address; without it the coin is told from
          the address. Output: "matches" with exit code 0, or "does not match"
          or "not verified" with exit code 3. Several lengths that match, a
          match of the wallet without the passphrase given, and what else the
          recovery shows, are named on standard error.

  -h, --help
          Print help (see a summary with '-h')

What it asks for:
  Container         shown while typed
  Password          on a private screen
  BIP39 passphrase  on a private screen, before what to compare with; Enter if
                    the wallet has none, but the phrase + passphrase check needs
                    one
  Reference         a receiving address, the fingerprint, or the word count

Examples:
  mhfe check
      Choose the reference from a list

  mhfe check --address
      Compare with a receiving address

  mhfe check --fingerprint
      Compare with the master key fingerprint

  mhfe check --words 12
      Built-in check of a 12-word original seed phrase

  mhfe check --address --path "m/84'/0'/0'/0/5"
      Compare with the address at this one path

  mhfe check --fingerprint --pim 1 --mem 1
      The fingerprint, with the settings used for encryption

  your-program | mhfe check --stdin --address --coin bitcoin
      A script: the answers from another program, one per line

The check shows only whether the recovery matches, never any part of the phrase.
Experimental: not independently reviewed.
```

## `mhfe rekey`

```text
Change the password or settings of a container

Recovers the seed phrase from the old container, confirms it, by its built-in
check, by a receiving address or the master key fingerprint of the wallet, or by
showing it to you to compare with your backup, and encrypts it under a new
password or new settings. The old container keeps opening the wallet with the
old password until every copy of it is destroyed.

Usage: mhfe rekey [OPTIONS]

Options:
      --pim <N>
          Pass multiplier, 0 to 1023 (default 0).

          Every step adds the default work again: PIM 1 doubles the time of the
          encryption and of every recovery, PIM 9 makes it ten times as long.
          Each guess of the password costs an attacker the same extra time.

          Recovery must use the same PIM. At 0 there is nothing to keep; any
          other value must be remembered or recorded, like part of the password,
          because it cannot be found from the container. It may be kept secret.

      --mem <LEVEL>
          Memory level, 0 to 21 (default 0: 2 GiB).

          The memory of every Argon2 call, doubling every two levels; the time
          grows in proportion to it:

          0 = 2 GiB, 1 = 3 GiB, 2 = 4 GiB, 3 = 6 GiB, 4 = 8 GiB, ... 21 = 3 TiB

          Recovery must use the same level and needs that much free memory, so
          choose a level that the computer you will recover on can provide. The
          browser tools support level 0 only. At 0 there is nothing to keep; any
          other level must be remembered or recorded like the PIM, and it may be
          kept secret.

      --repair
          Repair the container phrase with its repair words.

          The repair words are asked right after the container phrase; a script
          gives them on the next line. Without it, a terminal asks for them when
          a word is typed as ? or when the words are not a valid container.

      --scan-gap <N>
          Addresses of each chain a search for two missing words covers (default
          20).

          Without the repair words, two words of the container phrase are found
          by an address of the container's own wallet among the first N
          receiving and N change addresses of its first account. 20 is the gap
          of unused addresses a wallet leaves; give more for an address further
          on: the search takes longer in proportion. Asked at a terminal when
          not given.

      --repair-words <N>
          Repair words of the new container: 2, 4, 6 or 8, or 0 for none.

          Asked at a terminal when not given; a script that does not give it
          gets none.

      --new-pim <N>
          PIM of the new container, 0 to 1023 (default 0)

      --new-mem <LEVEL>
          Memory level of the new container, 0 to 21 (default 0: 2 GiB).

          Without --new-pim and --new-mem the new settings are asked at a
          terminal.

      --words <N>
          Words of the seed phrase: 12, 15, 18, 21, 24 or auto.

          Asked when not given, unless the container tells it: a same-length
          container has the length of its phrase. With auto the length is
          detected after the recovery, and an address, the fingerprint or the
          phrase shown confirms it, asked as for 24 words: a 24-word phrase can
          pass a shorter one's check by chance.

          A stated length is compared with the built-in checks. One that finds
          another length takes precedence, and then an address, the fingerprint
          or the phrase shown confirms the phrase before it is encrypted again.

      --confirm <HOW>
          How the recovered phrase is confirmed before it is encrypted again:
          check, its built-in check, for a 12- to 21-word length stated with
          --words; address or fingerprint, of the wallet, typed next; show, only
          if you know neither: the phrase on a private screen, to compare with
          your written backup or enter into your wallet, and then a fingerprint
          to rehearse the new container with.

          Asked at a terminal when not given. A way the length does not allow is
          refused before anything is computed, and after a refusal on the
          recovered phrase the question is asked again.

      --passphrase-used <yes|no>
          Whether a BIP39 passphrase is used: yes or no

      --new-password <KIND>
          How the new password comes: own, words, check-word or chars.

          own: typed twice, as a script always does. words: five dice words,
          about 64.6 bits. check-word: five words and a check word that repairs
          one mistyped word. chars: sixteen random characters, about 93.3 bits.
          A password made is shown once, to be written down and typed back.
          Asked at a terminal that can show a list when not given; elsewhere the
          password is typed.

  -h, --help
          Print help (see a summary with '-h')

Examples:
  mhfe rekey                     A new password, with the questions as lists
  mhfe rekey --new-pim 1         The same phrase with twice the passes
  mhfe rekey --pim 1 --words 24  From a container made with PIM 1 for a 24-word
                                 phrase

Wallets that other passwords open on the old container do not move to the new
one: keep the old container until their funds are moved. Rehearse the new one
with mhfe check.
Experimental: not independently reviewed.
```

## `mhfe repair`

```text
Repair a container phrase with its repair words

Repairs the words of a container phrase that cannot be read or were copied
wrongly, from the repair words kept on a card, without the password. Type ? for
a word that cannot be read. Each repair word repairs one unreadable word; two
repair one wrong word.

Without the card, Enter alone at a terminal searches for up to two words typed
as ?, as decrypt does: by the container's own wallet, without the password, or
with the password by your wallet or the original seed phrase's own checks.
--pim, --mem and --scan-gap are for that search; the settings are asked when not
given.

Usage: mhfe repair [OPTIONS]

Options:
      --pim <N>
          Pass multiplier, 0 to 1023 (default 0).

          Every step adds the default work again: PIM 1 doubles the time of the
          encryption and of every recovery, PIM 9 makes it ten times as long.
          Each guess of the password costs an attacker the same extra time.

          Recovery must use the same PIM. At 0 there is nothing to keep; any
          other value must be remembered or recorded, like part of the password,
          because it cannot be found from the container. It may be kept secret.

      --mem <LEVEL>
          Memory level, 0 to 21 (default 0: 2 GiB).

          The memory of every Argon2 call, doubling every two levels; the time
          grows in proportion to it:

          0 = 2 GiB, 1 = 3 GiB, 2 = 4 GiB, 3 = 6 GiB, 4 = 8 GiB, ... 21 = 3 TiB

          Recovery must use the same level and needs that much free memory, so
          choose a level that the computer you will recover on can provide. The
          browser tools support level 0 only. At 0 there is nothing to keep; any
          other level must be remembered or recorded like the PIM, and it may be
          kept secret.

      --scan-gap <N>
          Addresses of each chain a search for two missing words covers (default
          20).

          Without the repair words, two words of the container phrase are found
          by an address of the container's own wallet among the first N
          receiving and N change addresses of its first account. 20 is the gap
          of unused addresses a wallet leaves; give more for an address further
          on: the search takes longer in proportion. Asked at a terminal when
          not given.

      --stdin
          Read the answers from standard input (for scripts).

          Input: the container phrase, then the repair words, one line each,
          with ? for a word that cannot be read. Output: the repaired container
          on one line, or nothing when there is nothing to repair.

  -h, --help
          Print help (see a summary with '-h')

Examples:
  mhfe repair
      Type the container phrase and the card; ? for a word that cannot be read

  mhfe repair --pim 1
      The same; a search without the card recovers with PIM 1

  your-program | mhfe repair --stdin
      A script: the container phrase and the card from another program, the
      repaired container out

Experimental: not independently reviewed.
```

## `mhfe repair-words`

```text
Make repair words for a container phrase

Makes 2, 4, 6 or 8 repair words for a container, to keep on a card apart from
the container phrase. mhfe repair then repairs the container phrase with them,
without the password.

Usage: mhfe repair-words [OPTIONS]

Options:
      --count <N>
          Number of repair words: 2, 4, 6 or 8.

          Asked at a terminal when not given; a script must give it.

      --stdin
          Read the container from standard input (for scripts); needs --count.

          Input: the container on one line. Output: the repair words on one
          line.

  -h, --help
          Print help (see a summary with '-h')

Examples:
  mhfe repair-words
      Choose how many repair words to make

  mhfe repair-words --count 4
      Four repair words, the recommended number

  your-program | mhfe repair-words --stdin --count 4
      A script: the container from another program, the four words out

Experimental: not independently reviewed.
```

## `mhfe password`

```text
Make a strong password of words or characters

Each word is drawn from the EFF large word list of 7,776 words, the same list
that five dice select from. Every word is equally likely.

Usage: mhfe password [OPTIONS]

Options:
      --words <N>
          Number of words, 1 to 32 (default 5; fewer than 4 are weak).

          Each word adds about 12.9 bits: four words give about 51.7 bits, five
          about 64.6, six about 77.6. Fewer than four get a warning.

      --dice
          Roll real dice instead of using the computer's randomness.

          For each word, roll five dice and type the five numbers, 1 to 6, at a
          prompt. The computer's random generator is then not used at all.

      --check-word
          Five words and a check word that repairs one mistyped word.

          The sixth word is computed from the five before it
          (MHFE-PASSWORD-CHECK-1). When the password is typed, it restores one
          word that is missing or misspelt and notices one wrong word, before
          the long wait. It adds no strength: the password keeps about the bits
          of its five words, and the check word must stay as secret as the rest.

      --chars [<N>]
          N random characters instead of words, 1 to 64 (default 16).

          Digits and letters without those easily confused, such as 0 and O or 1
          and l: 57 characters, about 5.8 bits each. Sixteen give about 93.3
          bits, but words are easier to type correctly years later.

  -h, --help
          Print help (see a summary with '-h')

Examples:
  mhfe password                   Five random words, about 64.6 bits
  mhfe password --words 6         Six words, about 77.6 bits
  mhfe password --dice            Roll real dice instead of using the computer
  mhfe password --dice --words 6  Six words from real dice
  mhfe password --check-word      Five words and a check word, about 64.6 bits
  mhfe password --chars           Sixteen random characters, about 93.3 bits

The password is shown once and never stored.
Experimental: not independently reviewed.
```

## `mhfe self-test`

```text
Test every part of this program

Compares every part of this program with its known answers on this computer: the
hashes, Argon2id at 1, 64 and 256 MiB, the rounds of the cipher with the
published test vectors, the formats, passwords, word lists, repair words, check
words, wallet keys and addresses, hidden wallets, rekey, the rehearsal check and
the random generator. It also reads back what keeps secrets in this process: no
core dumps, the isolation, hidden input and locked memory. It takes a few
seconds and up to 256 MiB, and uses no secret.

Every command that handles a secret runs the quick part of these checks at its
start, and stops before it asks for anything if one fails.

Usage: mhfe self-test [OPTIONS]

Options:
      --vectors
          Also run the published vectors at their full cost.

          Encrypts the public suite 3 vector zero-12 and recovers the public
          suite 4 vector same-length-zero-12 at the default settings, 12 rounds
          each, and compares the results with the published ones. It finds
          faults that show only at the full size of Argon2's memory. Cost: about
          2 to 4 minutes, 2 GiB.

  -h, --help
          Print help (see a summary with '-h')

Examples:
  mhfe self-test            Every part, in a few seconds
  mhfe self-test --vectors  Every part and the published vectors

Experimental: not independently reviewed.
```

## `mhfe serve`

```text
Serve a browser tool on this computer in fast mode

A browser runs the faster, multi-threaded Argon2 only on a page served with
special headers. mhfe serve serves one page from this computer (127.0.0.1) with
those headers and opens it in the browser.

Usage: mhfe serve [OPTIONS] <FILE>

Arguments:
  <FILE>
          The HTML file of the browser tool; mhfe-fast-mode.sha256 must lie next
          to it.

          mhfe-fast-mode.sha256 holds the SHA-256 of the page in the form
          sha256sum writes. The page is served only when it matches, which
          catches a damaged, mistaken or partly updated page, but not one
          changed together with its checksum file.

Options:
      --no-browser
          Print the address instead of opening the browser.

          Open the printed address yourself, in a browser on this computer. The
          server stops when you press Ctrl+C.

  -h, --help
          Print help (see a summary with '-h')

Examples:
  mhfe serve tool.html
      Serve the page and open it in the browser

  mhfe serve --no-browser tool.html
      Serve the page and print its address to open by hand

The page is served only when mhfe-fast-mode.sha256 lies next to it and holds its
SHA-256, and only to this computer (127.0.0.1). It sees none of your secrets:
all the work happens in the page.
Experimental: not independently reviewed.
```

## `mhfe test-benchmark`

```text
[test only] Time one encryption and one recovery

Usage: mhfe test-benchmark [OPTIONS]

Options:
      --pim <N>
          Pass multiplier, 0 to 1023 (default 0).

          Every step adds the default work again: PIM 1 doubles the time of the
          encryption and of every recovery, PIM 9 makes it ten times as long.
          Each guess of the password costs an attacker the same extra time.

          Recovery must use the same PIM. At 0 there is nothing to keep; any
          other value must be remembered or recorded, like part of the password,
          because it cannot be found from the container. It may be kept secret.

      --mem <LEVEL>
          Memory level, 0 to 21 (default 0: 2 GiB).

          The memory of every Argon2 call, doubling every two levels; the time
          grows in proportion to it:

          0 = 2 GiB, 1 = 3 GiB, 2 = 4 GiB, 3 = 6 GiB, 4 = 8 GiB, ... 21 = 3 TiB

          Recovery must use the same level and needs that much free memory, so
          choose a level that the computer you will recover on can provide. The
          browser tools support level 0 only. At 0 there is nothing to keep; any
          other level must be remembered or recorded like the PIM, and it may be
          kept secret.

  -h, --help
          Print help (see a summary with '-h')

Examples:
  mhfe test-benchmark
      Time the default settings

  mhfe test-benchmark --pim 1 --mem 1
      Time twice the passes with 3 GiB of memory

  mhfe test-benchmark > timing.json
      Save the JSON record for docs/measurements/

It encrypts and recovers the public test phrase once and prints a JSON record of
the times on standard output.
Experimental: not independently reviewed.
```
