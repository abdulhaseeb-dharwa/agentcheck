# Policy

A policy is a small TOML file that turns evidence into `allow`, `deny` or
`ask`. The same format is used on both sides: servers judge the agents that
call them, and agents judge the targets they are about to call.

Anything not allowed is denied, including when `default` is left out and
when no policy is given at all.

```toml
default = "ask"             # when no rule matches: allow, deny or ask
on_warning = "deny"         # optional: when any evidence is a warning

[require]
signed_request = true       # servers: a verified Web Bot Auth signature
signed_card = false         # agents: a verified card signature

[[agent]]
operator = "example.com"    # signer's key directory host, subdomains included
decision = "allow"

[[agent]]
keyid = "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"
decision = "deny"

[[agent]]
claimed = "googlebot"       # unsigned, but its User-Agent claim matched
decision = "allow"
```

## Keys

| Key | Default | Meaning |
|---|---|---|
| `default` | `"deny"` | The decision when nothing else decides |
| `on_warning` | none | The decision when any evidence is a warning and no rule matched |
| `require.signed_request` | `false` | Deny unless the request's signature verified |
| `require.signed_card` | `false` | Deny unless the card's signature verified |
| `[[agent]]` | none | A rule: exactly one of `keyid`, `operator` or `claimed`, plus `decision` |

- `keyid` matches the signer's key id, only when the signature verified.
- `operator` is a registrable domain. It matches that host and every name
  under it, by whole labels. The operator is only known when it was proved:
  the signature verified with keys fetched from that host's key directory
  (servers), or the target was reached over HTTPS (agents).
- `claimed` is a known agent's name (lowercase, like `googlebot` or
  `chatgpt-user`; the list is in [Claim check](claims.md#built-in-agents)).
  It matches only a `claimed_matched` request and never satisfies
  `require.signed_request`.

Unknown keys are an error, so a typo fails loudly instead of being ignored.
Files are limited to 64 KiB and 1000 rules.

## Order

1. Any failed or expired evidence: **deny**. A spoofed `User-Agent` claim
   is failed evidence, so it is always denied.
2. `require`: deny when required evidence is missing.
3. `keyid` rules, then `operator` rules, then `claimed` rules, each in file
   order. The first match decides.
4. `on_warning`, when set and any evidence is a warning.
5. `default`.

`ask` lets the request through: the handler gets the verdict and decides,
for example by asking a person before a payment.

## Reasons

Every verdict carries the `reason` it was reached for:

| Reason | Step |
|---|---|
| `evidence_failed` | Some evidence failed or expired |
| `claim_mismatch` | The named agent sent from an address its vendor does not publish |
| `signed_request_required` | No verified request signature, and the policy requires one |
| `signed_card_required` | No verified card signature, and the policy requires one |
| `keyid_rule`, `operator_rule`, `claimed_rule` | An `[[agent]]` rule matched |
| `warning` | `on_warning` decided |
| `default` | Nothing else matched |

## Recipes

Servers: only signed agents, from operators you know, and ask about the
rest:

```toml
default = "ask"

[require]
signed_request = true

[[agent]]
operator = "partner.example"
decision = "allow"
```

Agents: only call targets with a signed card, and stop if anything about
the card looks off:

```toml
default = "allow"
on_warning = "deny"

[require]
signed_card = true
```

Public reads: let search crawlers in when their claim checks out:

```toml
default = "deny"

[[agent]]
claimed = "googlebot"
decision = "allow"

[[agent]]
claimed = "bingbot"
decision = "allow"
```

The bindings export `SIGNED_AGENTS_ONLY`, which is
`default = "allow"` with `require.signed_request = true`.
