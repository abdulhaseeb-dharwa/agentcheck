// Loads the native core: a local build (`npm run build:native`) first,
// else the prebuilt binary package for this platform.

import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

/** Options for the native `Verifier`. */
export interface VerifierOptions {
  /** A key directory (JSON) to trust instead of fetching keys. */
  keys?: string;
  /** Fetch signers' key directories (default true). */
  fetchKeys?: boolean;
  /** The host (and port) signatures must be made for. */
  authority?: string;
  /** Check unsigned requests' `User-Agent` claims (default false). */
  claims?: boolean;
  /** Agent name to range list JSON, used instead of fetching lists. */
  ranges?: Record<string, string>;
  /** Confirm claims by reverse DNS (default true). */
  reverseDns?: boolean;
}

export interface NativeSigner {
  readonly keyid: string;
  keyDirectory(): string;
  sign(method: string, url: string, headers: string[][]): string[][];
}

interface Native {
  version(): string;
  Signer: {
    new (seed: Uint8Array, agent: string, validitySecs?: number): NativeSigner;
    fromJwk(jwk: string, agent: string, validitySecs?: number): NativeSigner;
  };
  CardChecker: new (policy?: string) => { check(url: string): Promise<string> };
  Verifier: new (policy?: string, options?: VerifierOptions) => {
    verify(method: string, url: string, headers: string[][], peer?: string): Promise<string>;
  };
}

/** This platform's name in binary file and package names. */
export function triple(): string {
  const { platform, arch } = process;
  if (platform === "linux") return `linux-${arch}-gnu`;
  if (platform === "win32") return `win32-${arch}-msvc`;
  return `${platform}-${arch}`;
}

function load(): Native {
  const require = createRequire(import.meta.url);
  const local = fileURLToPath(new URL(`../agentvetted.${triple()}.node`, import.meta.url));
  if (existsSync(local)) return require(local);
  try {
    return require(`agentvetted-${triple()}`);
  } catch (err) {
    throw new Error(`agentvetted has no native binary for ${triple()}`, { cause: err });
  }
}

export const native: Native = load();
