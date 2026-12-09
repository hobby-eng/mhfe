import type {
  MhfePackageParts,
  MhfePasswordRepair,
  MhfeSecret,
  MhfeWordHint,
} from "../runtime/runtime.js";
import { MhfeModuleClass } from "../runtime/runtime.js";
export {
  MhfeError,
  type MhfeErrorCode,
  type MhfeSelfCheckProgress,
  type MhfeSelfCheckReport,
} from "../runtime/runtime.js";

/** runtime/worker.js and runtime/mhfe.wasm. */
export type MhfePasswordsSources = MhfePackageParts;

/** What review() finds of a password under the check word profile, before any Argon2 work. */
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

/** The module's fixed values, from parameters(). */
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

/** Every method returns a promise and reports every error by rejecting it. */
export class MhfePasswords extends MhfeModuleClass<MhfePasswordsParameters> {
  /** Takes the package parts; it throws when one is missing. */
  constructor(sources: MhfePasswordsSources);
  /**
   * With `passwordRepeat`, a new password typed twice: a difference, an empty repetition included,
   * is PASSWORDS_DIFFER.
   */
  review(options: {
    password: MhfeSecret;
    passwordRepeat?: MhfeSecret;
  }): Promise<MhfePasswordReview>;
  /** The hint below a password being typed, from the EFF list; "noWord" is not shown there. */
  wordHints(options: { typed: MhfeSecret }): Promise<MhfeWordHint>;
  /**
   * The rough strength estimate of a password, of the text that the review choice `passwordRepair`
   * gives: its bits, and whether it is below parameters().weakBelowBits.
   */
  strength(options: {
    password: MhfeSecret;
    passwordRepair?: MhfePasswordRepair;
  }): Promise<{ bits: number; weak: boolean }>;
  /**
   * `count`: words (1 to 32, by default 5) or characters (1 to 64, by default 16). "checkWord"
   * always gives five words and their check word and takes no `count`: one given is
   * INVALID_REQUEST, as `mhfe password` refuses `--check-word` with `--words`. `dice`: five digits from 1 to 6 per
   * word, separated by spaces; empty for the browser's randomness.
   */
  make(
    options?:
      | { kind?: "words" | "characters"; count?: number; dice?: MhfeSecret }
      | { kind: "checkWord"; count?: never; dice?: MhfeSecret },
  ): Promise<{ password: string; bits: number; weak: boolean; checkWord: boolean }>;
}
