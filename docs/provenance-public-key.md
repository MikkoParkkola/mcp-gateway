# Public provenance signatures

A second, publicly verifiable signature over each runtime-provenance receipt.
The HMAC in `result._meta.provenance` stays the gateway's own seal; the Ed25519
signature travels beside it as the `public_signature` member, so anyone
holding the public JWK can verify a receipt without any gateway secret.

A receipt is publicly signed only in the request that minted it, once: the
mint records the receipt, and the seal consumes that record. A receipt minted
in another request — a replayed response, a backend-planted copy — is never
sealed, at any depth, on any method.

Sealing principle: the seal must cover the bytes as delivered, so every
deterministic wire transform happens before it.

## Setup

Set two environment variables (an env file works; see `docs/DEPLOYMENT.md`):

```bash
openssl rand -base64 32  # put the output in GATEWAY_PROVENANCE_SIGNING_SEED
```

```env
GATEWAY_PROVENANCE_SIGNING_SEED=<base64 of 32 random bytes>
GATEWAY_PROVENANCE_KEY_ID=prov-2026-10
```

The seed is STANDARD base64 of 32 bytes, or of 64 bytes to add the
[post-quantum signature](#post-quantum-signature); any other length refuses
startup. The key id is required when
the seed is set, is 1-64 bytes of `0x21..=0x7E`, and must name neither the
attestation key id nor its `bnaut/` form. A malformed seed or key id refuses
startup with a value-free error. Unset or blank means no public signature,
and the HMAC output is byte-identical to stamping without it.

Export the public key and publish the JWK to verifiers:

```bash
mcp-gateway provenance public-key
# {"jwk":{"kty":"OKP","crv":"Ed25519","kid":"prov-2026-10","x":"..."},"thumbprint":"..."}
```

Prerequisites are provenance stamping on with the HMAC signing key configured, plus the seed and key-id env vars below. Without stamping there is no receipt to seal; without the seed there is no public part.

To make a trust file from the export, run the public-key command and extract the `jwk` member with `jq .jwk` into a file usable with `--trust`.

## Signed bytes

`public_signature` is a payload and sig pair:

- `payload` is base64url without padding of the exact JSON bytes in member order alg, kid, receipt, result_sha256, v as the committed fixture serializes it. Verifiers must use the exact payload bytes, never re-serialize.
- `sig` is base64url without padding of the 64-byte Ed25519 signature over the domain tag followed by the payload bytes.
- `result_sha256` is the hex digest of the result exactly as the client receives it, minus its top-level `_meta` and `_signature` members, or null when there is no result to bind.

The verifier checks the signature over the decoded payload bytes it was
given; it never re-canonicalizes.

## Verifier order

1. A provisional duplicate-rejecting parse of the payload, only to read
   `kid` (`duplicate_member` for a duplicate member at any depth).
2. Key selection by `kid` (`unknown_kid`).
3. The Ed25519 check over the tag plus the payload bytes (`bad_signature`).
4. The suite and the second signature, as the trust entry requires: see
   [What a verifier checks](#what-a-verifier-checks).
5. Profile: `v` is 1 and `alg` is `EdDSA` (`bad_profile`), and the outer
   `receipt` is JSON-equal to the payload `receipt`
   (`outer_receipt_mismatch`).
6. Result binding: a null digest is `UNBOUND`; a given result is recomputed
   and a mismatch is `result_mismatch`; a given result that is unhashable
   while the digest is non-null is `result_unhashable`; equal is `BOUND`;
   no result is `SIGNATURE-ONLY`.

## Statuses and flags

- `BOUND` (exit 0): the signature is valid and the given result matches.
- `UNBOUND` (exit 1 unless `--accept-unbound`): the signature is valid but
  the payload carries no result digest.
- `SIGNATURE-ONLY` (exit 1 unless `--signature-only`): the signature is
  valid and no result was offered.
- `INVALID <reason>` (exit 1): anything else.

```bash
# Bind to a result file:
mcp-gateway provenance verify --trust jwk.json provenance.json --result result.json
# BOUND kid=prov-2026-10

# Check a signature without a result:
mcp-gateway provenance verify --trust jwk.json provenance.json --signature-only
# SIGNATURE-ONLY kid=prov-2026-10 (accepted: --signature-only)

# Accept a receipt that carries no digest:
mcp-gateway provenance verify --trust jwk.json event.json --result event-result.json --accept-unbound
# UNBOUND kid=prov-2026-10 (accepted: --accept-unbound)
```

`<receipt>` may be a provenance object or a full stamped result (its
`result._meta.provenance` is used — `result.result._meta.provenance` for a
task, passing `result.result` as `--result`); `--result` may likewise be a
bare or stamped result.

Unbound receipts come from event receipts, non-object results, and results
holding an integer outside ±(2^53−1).

## Where receipts live

- Top level: `result._meta.provenance`, `--result` = `result`. Sealed at delivery.
- Task: `result.result._meta.provenance`, `--result` = `result.result`.
  Sealed at creation, when the result is recovered.
- Chain: parse `content[0].text`; each step's receipt is at
  `results[i].result._meta.provenance`, `--result` = `results[i].result`.
  Sealed at creation, when the step answers.
- Playbook without an output mapping: `output.<step>._meta.provenance`,
  `--result` = `output.<step>`. Sealed at creation, when the step answers.
- A mapped playbook output carries no step receipt.

Step seals are made when the step answers, before the egress firewall runs. While
the firewall can redact an answer (response scanning on and a redacting policy
applying), every `public_signature` in it is removed first, at every depth and
in JSON text: chain and playbook step seals and a stored task's own seal at
`tasks/get` and in notifications are not served, even when nothing is redacted.
A seal made before a redaction carries the digest of the unredacted bytes, so
serving it next to the redacted body would let a client test guesses of the
removed value offline. The receipts stay, and the fresh top-level seal, applied
after the scan, covers what is delivered. An answer the firewall rewrote whose
text names `public_signature` without parsing as JSON is refused. With no
redacting policy, step seals stay and verify.

Step-receipt asymmetry: step results sit inside `content[0].text`, which the
wire never clamps, so a step's `cacheScope` is delivered as the backend sent
it.

A direct idempotent replay that does not re-stamp delivers its stored receipt
unsealed: the receipt was minted in an earlier request, so this request's seal
refuses it.

Stored answers lose their seals while the gateway holds any secret value for
the stored-answer scrub (any backend with a configured or sent secret). A
response-cache hit, an idempotency replay, `tasks/get` and a task notification
serve the stored answer with every `public_signature` removed, at every
depth, chain and playbook steps in `content[0].text` included. The receipts
stay, and a fresh delivery is sealed as before. A stored answer is scrubbed against the
values held when it is served, and a seal made before that scrub carries the
digest of the unscrubbed bytes, so serving it next to a redacted body would
let a client test guesses of the removed value offline. With no secret value
held, stored answers keep their seals. A stored answer the scrub redacted and
whose text names `public_signature` without parsing as JSON is refused.

## Reading a saved response

```bash
# The receipt and the result it binds:
jq '.result._meta.provenance' response.json
jq '.result' response.json
# A task answer:
jq '.result.result._meta.provenance' response.json
jq '.result.result' response.json
# A chain step (inside the wrapped text):
jq -r '.result.content[0].text' response.json | jq '.results[0].result._meta.provenance'
jq -r '.result.content[0].text' response.json | jq '.results[0].result'
# A playbook step:
jq -r '.result.content[0].text' response.json | jq '.output.<step>._meta.provenance'
jq -r '.result.content[0].text' response.json | jq '.output.<step>'
```

## Digest recipe for non-Rust verifiers

`result_sha256` is SHA-256 hex of RFC 8785 canonical JSON of the result
object exactly as the client receives it, without its top-level `_meta` and `_signature` members, refusing
(non-interoperable) numbers outside the exact-integer range: integers must
be within ±(2^53−1); anything else unhashable yields a null digest.

## Rotation

To rotate with an overlap window: publish the new JWK first, set the new
seed and kid and restart, have verifiers trust both kids (the `--trust`
file accepts a `{"keys":[...]}` set) until the old receipts' retention
ends, then drop the old kid.

## Post-quantum signature

A large quantum computer could compute an Ed25519 private key from its public
key. With a 64-byte seed the gateway also signs every receipt and every
Activity export with ML-DSA-65 (FIPS 204), which is designed to withstand
that. A forger then has to break both.

### Turning it on

1. Upgrade every verifier first. An older `provenance verify` or
   `audit verify --export` checks only the Ed25519 signature.
2. Make a new seed. The first 32 bytes are the Ed25519 seed, the last 32 the
   ML-DSA-65 seed. Never build it from a seed that is already in use, and give
   it a key id that was never used before:

   ```bash
   openssl rand -base64 64 | tr -d '\n'
   ```

3. Set both variables where you run the next command, but do not restart the
   gateway yet, and export the public keys. The `jwk` now has a third key
   member, `ml_dsa_65`, and the output a second fingerprint:

   ```bash
   mcp-gateway provenance public-key
   # {"jwk":{...,"kid":"prov-2027-01","ml_dsa_65":"...","x":"..."},"ml_dsa_65_sha256":"...","thumbprint":"..."}
   ```

4. Send the `jwk` to the verifiers. Each one adds it to its trust file, prints
   the fingerprints of that file and compares both with yours over another
   channel, such as a phone call. `thumbprint` does not cover the ML-DSA-65
   key, so comparing it alone is not enough:

   ```bash
   mcp-gateway provenance public-key --trust trust.json
   # {"keys":[{"kid":"prov-2027-01","ml_dsa_65_sha256":"...","thumbprint":"..."}]}
   ```

5. Restart the gateway.
6. Remove the old Ed25519-only entry from the trust files as soon as nobody
   needs to check documents signed with it. While a verifier trusts that entry,
   whoever breaks its Ed25519 key can still forge documents under its key id.

To go back, restore the old seed and the old key id together. A gateway version
from before this feature refuses to start with a 64-byte seed.

The gateway refuses a seed whose two halves are the same, because the two keys
must not depend on each other.

### What is signed

- Receipt: the payload gains the member `suite` with the value
  `Ed25519+ML-DSA-65`; `v` and `alg` keep their values. `sig_ml_dsa_65` stands
  beside `sig` and is base64url without padding of the 3,309-byte signature
  over `mcp-gateway-provenance-ml-dsa-65-v1\0` followed by the same payload
  bytes. The context string is empty.
- Export: the manifest gains `suite` and `public_signature_ml_dsa_65`. ML-DSA-65
  signs the manifest without either signature, after the tag
  `mcp-gateway-activity-export-ml-dsa-65-v1\0`. Ed25519 then signs the manifest
  including the ML-DSA-65 signature.

The key id and the suite are therefore inside the bytes both signatures cover.

### What a verifier checks

The trust entry decides, never the document. An entry with `ml_dsa_65` accepts
only documents that name the suite and carry both valid signatures. An entry
without it accepts only documents without a suite and without a second
signature.

| Reason | Meaning |
| --- | --- |
| `bad_signature` | the Ed25519 signature is wrong |
| `suite_mismatch` | the suite in the document does not fit the keys in the trust entry |
| `missing_ml_dsa_65` | the entry requires the second signature and it is absent |
| `bad_ml_dsa_65_signature` | the second signature is malformed or wrong |
| `trust_bad_ml_dsa_65` | an `ml_dsa_65` member in the trust file is not a valid key; the whole file is refused |

A valid document signed with both prints ` suite=Ed25519+ML-DSA-65` after the
key id. `--json` always has `suite`: `Ed25519`, `Ed25519+ML-DSA-65`, or null
when the document is invalid.

### Limits

- Each receipt and each export grows by about 4.5 KB. A client that passes
  receipt metadata on to a model pays for it in tokens.
- The gateway makes the extra signature before it sends the answer, so the
  caller waits for it once per sealed receipt. In a chain or playbook, every
  sealed step adds its own.
- If the library returns an error while making the ML-DSA-65 signature, the
  receipt goes out without `public_signature` and an export request fails with
  status 500. The gateway never falls back to the Ed25519 signature alone. If
  the operating system's random source itself fails, the process ends.
- The HMAC seal and connections to the gateway are not changed by this setting.

## Reference verifier (Python, documentation only)

This sketch checks the Ed25519 signature only. It therefore refuses with
`needs_ml_dsa_65_check` when the trust entry has `ml_dsa_65`, or when the
receipt names a suite or carries `sig_ml_dsa_65`. To accept those receipts,
replace the refusal with the checks in
[What a verifier checks](#what-a-verifier-checks).

```python
import base64, hashlib, json
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

TAG = b"mcp-gateway-provenance-ed25519-v1\0"

def b64u_no_pad(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def verify(jwk: dict, prov: dict, result: dict | None = None) -> dict:
    payload_b64 = prov["public_signature"]["payload"]
    sig = b64u_no_pad(prov["public_signature"]["sig"])
    payload = b64u_no_pad(payload_b64)
    if len(sig) != 64 or "=" in payload_b64 or "=" in prov["public_signature"]["sig"]:
        raise ValueError("bad_encoding")
    key = Ed25519PublicKey.from_public_bytes(b64u_no_pad(jwk["x"]))
    key.verify(sig, TAG + payload)
    body = json.loads(payload)
    if "ml_dsa_65" in jwk or "suite" in body or "sig_ml_dsa_65" in prov["public_signature"]:
        raise ValueError("needs_ml_dsa_65_check")
    if not (body["v"] == 1 and body["alg"] == "EdDSA"):
        raise ValueError("bad_profile")
    if body["kid"] != jwk["kid"]:
        raise ValueError("kid_mismatch")
    if body["receipt"] != prov["receipt"]:
        raise ValueError("outer_receipt_mismatch")
    if result is not None and body["result_sha256"] is not None:
        trimmed = {k: v for k, v in result.items() if k not in ("_meta", "_signature")}
        # canonical_json is RFC 8785 canonical JSON of the value it is given.
        digest = hashlib.sha256(canonical_json(trimmed)).hexdigest()
        if digest != body["result_sha256"]:
            raise ValueError("result_mismatch")
    return body
```
