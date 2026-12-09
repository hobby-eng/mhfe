import type {
  MhfePackageParts,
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
export type MhfeWalletSources = MhfePackageParts;

/** The module's fixed values, from parameters(). */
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

/**
 * Every method returns a promise and reports every error by rejecting it.
 */
export class MhfeWallet extends MhfeModuleClass<MhfeWalletParameters> {
  /** Takes the package parts; it throws when one is missing. */
  constructor(sources: MhfeWalletSources);
  /** A 24-word phrase and a passphrase that is not empty; otherwise refused. */
  walletCheck(options: { phrase: string; passphrase: MhfeSecret }): Promise<boolean>;
  /**
   * The BIP32 master key fingerprint of the phrase with `passphrase`, eight hex digits; without
   * one, or with "", that of the wallet without a passphrase.
   */
  fingerprint(options: { phrase: string; passphrase?: MhfeSecret }): Promise<string>;
  /** The hint below a line of BIP39 words being typed, by the command-line tool's rule. */
  wordHints(options: { typed: MhfeSecret }): Promise<MhfeWordHint>;
  /** `coin` is an id of parameters().coins; without it, every coin whose form the address has. */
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
}
