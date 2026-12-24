# Evidence and report schema

Everything agentvetted finds is reported as typed evidence. The CLI's
`--json` reports, and the verdicts the Python and Node packages return, all
follow one JSON Schema:
[`schema/v1.json`](https://github.com/abdulhaseeb-dharwa/agentvetted/blob/main/schema/v1.json)
(JSON Schema 2020-12). It is frozen at `format_version` `"1.0"`; how it may
grow is in [Stability](stability.md).

## Documents

| Document | Produced by | Key fields |
|---|---|---|
| Card report | `agentvetted card --json` | `outcome`, `schema_version`, `card_sha256`, `findings`, `card`, `claims`, `evidence`, `source` |
| Request report | `agentvetted request --json` | `outcome`, `authority`, `keys`, `rating`, `evidence` |
| Claim report | `agentvetted claim --json` | `outcome`, `peer`, `agent`, `rating`, `evidence` |
| Verdict | the middleware and the bindings | `decision`, `reason`, `keyid`, `operator`, `claimed`, `rating`, `evidence` |

Every report also carries `format_version`, `tool` (`name` and `version`)
and `subject` (the URL, file or header that was checked). `outcome` is
`pass`, `warn` or `fail`.

## Evidence records

```json
{
  "type": "endpoint_origin_control",
  "method": "label_match",
  "status": "warning",
  "host": "georoute-agent.example.com",
  "reason": "outside_claimed_domains",
  "detail": "not under *.examplegeoservices.com (from provider.url)"
}
```

| Field | Always | Meaning |
|---|---|---|
| `type` | yes | What kind of fact (below) |
| `method` | yes | How it was checked, such as `https_fetch`, `label_match`, `jws`, `web_bot_auth`, `ip_range` |
| `status` | yes | The result (below) |
| `host` | no | The host the record is about |
| `reason` | no | A stable code saying why |
| `detail` | no | Readable text; not covered by SemVer |
| `verified_at`, `expires_at` | no | RFC 3339 times |

### Types

| `type` | The fact |
|---|---|
| `card_origin_control` | The card was served from a host inside the agent's domains |
| `endpoint_origin_control` | A declared endpoint's host is inside the agent's domains |
| `card_signature` | A JWS signature over the canonical card |
| `content_flag` | A content finding: instruction-like text, look-alike characters, outside URLs |
| `domain_control` | A host proved by a challenge file or TXT record |
| `key_possession` | A Web Bot Auth request signature |
| `agent_claim` | The agent named in `User-Agent`, checked against its vendor's addresses |

### Statuses

| `status` | Meaning | Effect |
|---|---|---|
| `verified` | The fact holds | passes |
| `failed` | Checked, and it does not hold | `fail`; any policy denies |
| `expired` | Was valid; its window has passed | `fail`; any policy denies |
| `warning` | Worth a look, not a failure | `warn`; `on_warning` decides |
| `not_present` | Nothing to check (no signature, no card URL) | neutral; `require` may deny |
| `info` | Context only | never changes the outcome |
| `pending`, `revoked`, `acknowledged` | Reserved for systems that store evidence | |

### Common reasons

- Request signatures: `not_signed`, `bad_signature`, `signature_expired`,
  `created_in_future`, `validity_too_long`, `replayed_nonce`,
  `wrong_authority`, `unknown_key`, `key_unavailable`, `not_web_bot_auth`.
- Card signatures: `not_signed`, `alg_none`, `unsupported_algorithm`,
  `missing_kid`, `unknown_kid`, `insecure_key_url`, `bad_signature`.
- Origins: `outside_claimed_domains`, `cross_host_redirect`, `ip_literal`,
  `no_claimed_domain`, `no_card_url`.
- Claims: `claim_mismatch`.

The full list lives in each crate's `reason.rs`. Codes are never renamed or
reused within 1.x.

## Findings

Card reports also list schema and content findings, each with `severity`
(`info`, `warning`, `error`), a stable `code`, a JSON Pointer `path` into
the card, and a readable `message`:

```json
{
  "severity": "warning",
  "code": "insecure_endpoint",
  "path": "/supportedInterfaces/0/url",
  "message": "endpoint `http://georoute-agent.example.com/a2a/v1` does not use https"
}
```

## Ratings

Request and claim reports, and verdicts on requests, carry one `rating`:
`verified`, `claimed_matched`, `claimed_wrong` or `unknown`. See
[Claim check](claims.md#ratings).

## A claim report

```json
{
  "format_version": "1.0",
  "tool": { "name": "agentvetted", "version": "1.0.0" },
  "subject": "Mozilla/5.0 (compatible; Googlebot/2.1)",
  "peer": "66.249.66.1",
  "outcome": "fail",
  "rating": "claimed_wrong",
  "evidence": [
    {
      "type": "agent_claim",
      "method": "ip_range",
      "status": "failed",
      "reason": "claim_mismatch",
      "detail": "googlebot from 66.249.66.1: not in the vendor's range list"
    }
  ]
}
```

## Reading reports safely

Check the major version of `format_version` and refuse one you don't know.
Ignore fields you don't know, treat an unknown `status` like `warning` and
an unknown `rating` like `unknown`, and match records by `type`, not by
position.
