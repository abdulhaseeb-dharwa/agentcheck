// Verify Web Bot Auth signed agents, and sign and check them as an agent.
// `agentvetted/express` and `agentvetted/hono` hold the server middleware;
// `agentFetch` is the client. All share the Rust core.

import { native, type NativeSigner, type VerifierOptions } from "./native.js";

export type { VerifierOptions } from "./native.js";
export { agentFetch, type AgentFetchOptions } from "./fetch.js";

/** Request headers in any shape `fetch` accepts. */
export type HeaderPairs = Iterable<[string, string]> | Record<string, string>;

/** One piece of evidence, as the Rust core reports it. */
export interface Evidence {
  type: string;
  method?: string;
  status: string;
  detail?: string;
  [field: string]: unknown;
}

/** What a policy decided about one agent, and the evidence behind it. */
export class Verdict {
  readonly decision!: "allow" | "deny" | "ask";
  readonly reason!: string;
  readonly keyid?: string;
  readonly operator?: string;
  readonly claimed?: string;
  /** `verified`, `claimed_matched`, `claimed_wrong` or `unknown`. */
  readonly rating?: string;
  readonly evidence: Evidence[] = [];

  /** The verdict in the JSON the native core returns. */
  static fromJson(raw: string): Verdict {
    return Object.freeze(Object.assign(new Verdict(), JSON.parse(raw)));
  }

  /** Whether the agent may go ahead (`allow` or `ask`). */
  get proceeds(): boolean {
    return this.decision !== "deny";
  }
}

/** The policy denied the target agent, so the request was not sent. */
export class Blocked extends Error {
  constructor(readonly target: string, readonly verdict: Verdict) {
    super(`blocked by policy (${verdict.reason}): ${target}`);
    this.name = "Blocked";
  }
}

function pairs(headers: HeaderPairs): string[][] {
  const list = Symbol.iterator in headers ? [...headers] : Object.entries(headers);
  return list.map(([name, value]) => [name, value]);
}

/** An agent's Ed25519 key and its `https` URL. Servers fetch the public
 * key from that URL's origin, at `/.well-known/http-message-signatures-directory`. */
export class Signer {
  private constructor(private readonly inner: NativeSigner) {}

  /** A signer for a 32-byte Ed25519 seed. */
  static fromSeed(seed: Uint8Array, agent: string, validitySecs?: number): Signer {
    return new Signer(new native.Signer(seed, agent, validitySecs));
  }

  /** A signer for the key file `agentvetted keygen` wrote (its text). */
  static fromJwk(jwk: string, agent: string, validitySecs?: number): Signer {
    return new Signer(native.Signer.fromJwk(jwk, agent, validitySecs));
  }

  /** The key id sent with each signature. */
  get keyid(): string {
    return this.inner.keyid;
  }

  /** The public key directory JSON to serve at the agent's origin. */
  keyDirectory(): string {
    return this.inner.keyDirectory();
  }

  /** The `[name, value]` signature headers to add to this request. */
  sign(method: string, url: string, headers: HeaderPairs = []): [string, string][] {
    return this.inner.sign(method, url, pairs(headers)) as [string, string][];
  }
}

/** Checks target agents' cards against a policy, cached per origin. */
export class CardChecker {
  private readonly inner;

  /** `policy` is policy TOML; every target is denied without one. */
  constructor(policy?: string) {
    this.inner = new native.CardChecker(policy);
  }

  async check(url: string): Promise<Verdict> {
    return Verdict.fromJson(await this.inner.check(url));
  }
}

/** Verifies signed requests and applies a policy. Keep one per app: it
 * caches keys, range lists and DNS answers, and remembers nonces. */
export class Verifier {
  private readonly inner;

  /** `policy` is policy TOML; everyone is denied without one. */
  constructor(policy?: string, options?: VerifierOptions) {
    this.inner = new native.Verifier(policy, options);
  }

  /** The verdict on one request. `peer` is the address it came from. */
  async verify(method: string, url: string, headers: HeaderPairs, peer?: string): Promise<Verdict> {
    return Verdict.fromJson(await this.inner.verify(method, url, pairs(headers), peer));
  }
}

/** The policy that lets in any agent whose signature verifies. */
export const SIGNED_AGENTS_ONLY = 'default = "allow"\n[require]\nsigned_request = true\n';

/** The native core's version. */
export const version: string = native.version();
