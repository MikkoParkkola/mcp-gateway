# ADR-036: The access decisions live in one crate, and are proved

- **Status**: Proposed, 2026-12-25.
- **Relates to**: ADR-008 (identity propagation), ADR-022 (API keys), ADR-029 (policies live in
  `gateway.yaml`).

## Context

Two access bugs have been published and fixed: a token exchange could issue a token wider than
the rule that granted it (GHSA-vx6f-j6gr-v958), and an email address nobody had verified could
decide what its holder may do (GHSA-v6p4-fhpp-5mpc). A third let a web page act as an admin when
authentication was off (GHSA-89h6-rm4x-9rw7). Each passed the tests of its day. Each was one
wrong line in one of about a dozen places that decided something about access, and a test shows
only the cases someone thought of.

Before this change the project proved five small functions, none of them about access. The method
that sends a request to a backend took any text as its method name, so a route that forgot the
access check compiled and ran.

## Decision

1. **One crate decides.** `crates/gateway-access` holds every access decision about a tool call:
   which backends and tools a credential reaches, the tool policy, the certificate policy, agent
   scopes, identity grants, what an exchanged token may carry, when an email address may decide
   anything, which credentials make an admin, and which browser requests are answered. It has no
   dependency, reads nothing, writes nothing and keeps no state. The gateway calls it; it keeps no
   second copy of these rules.
2. **The crate is proved.** Each function states what it returns, and the Verus verifier checks
   the statement against the code, for lists and names of any length. `src/proof.rs` proves what
   the decisions add up to; `src/witnesses.rs` shows for each statement a case it applies to, so
   that none is true only because it says nothing.
3. **No permit, no call.** A `Permit` is made from four answers: the caller may make this call,
   the admin rule is met, the identity grants let it through, and the content scan did not block
   it. Each answer is a value only its own decision can make, and none can be copied or built by
   hand. A backend and the capability executor send a tool call only for a `Permit` that names the
   same server and tool, so a route without a permit does not compile. A route that makes its own
   permit from the crate's functions does compile. Every other method goes out as an
   `OtherMethod`, which cannot be `tools/call` in any spelling.
4. **The old decisions stay as a check.** `src/access_oracle_tests` holds the replaced code, in test
   builds only. There every decision is made both ways, and a difference fails the test.
5. **A script counts what the compiler cannot see**: `scripts/proof/coverage.py` lists each path
   that sends a call to a tool and fails for one that reaches a tool without a door, or for a new
   place that makes a permit, trusts a stored address or stands in for the local operator.

## What is proved

- A token never lets through a call that the rule it was issued under does not.
- "Nothing matched" is never read as "everything is allowed": an empty backend list reaches
  nothing, a narrowed list that came out empty issues no token, a certificate no rule is about is
  refused, a missing agent scope or identity grant refuses.
- An address its provider did not verify, or in a token meant for someone else, never brings its
  holder to a rule that names an address or a domain, nor to any rule behind one.
- Only the operator's bearer token, a dashboard session, a key marked admin, an identity mapped to
  admin and the person who started the process are ever admins. Turning authentication off makes
  nobody one.
- Taking away an allowed entry, adding a denied one, or switching on a policy never lets a new
  call through.
- A request addressed to a name that is neither loopback nor configured is refused, wherever the
  gateway listens. A script on another origin is refused.
- A permit exists only where all four decisions said yes, and covers only its own server and tool.

## What an independent test found

A test written apart from this work planted 200 faults in the access rules and in the code around
them. The proof caught all 55 in the crate and none of the 145 outside it: 27.5% in all. The
outside ones were judged by reading, because the verifier reads only the crate. So the proof says
that the rules are right, not that the gateway asks and obeys them everywhere. Open points:

- A rule and its contract changed the same way passed the proof in 12 of 18 tries, over deny
  lists, certificates, agent scopes, grants, identity rules and email trust. Review such a change
  by hand.
- The statement about a permit does not say that the grant, the admin answer and the scan were
  about the tool the permit names, nor that the arguments sent are the ones judged.
- A new route that makes its own permit under other variable names, and a send that ignores the
  answer to "is this permit for this call", are noticed by neither command.
- Code hidden from the verifier with `cfg!(..)`, and some ways of making a permit copyable, pass.

## What the proof takes on trust

The proof is about the crate. It says nothing about the following, and a mistake in any of them
can let a call through that should have been refused.

1. **The facts the gateway hands over are true.** The crate is told "this certificate names Ann",
   "this token's audience was checked", "this key is marked admin", "this tool belongs to a
   capability only its owner may use". The code that works these out is ordinary, tested code.
2. **Logging in.** The libraries and code that check passwords, keys, token signatures and dates,
   and the sign-in providers themselves.
3. **TLS**, including the check of a client certificate and of a certificate that was withdrawn.
4. **Reading addresses.** Splitting a URL, a host and an email address into parts, and bringing an
   address into one spelling, happens before the crate sees them.
5. **The configuration says what the operator meant.** A rule that allows too much is followed.
6. **The checks the crate is only told the answer of**: the content scan and whether a backend's
   network address is acceptable. Other checks run beside it and are not part of it: attestation,
   the kill switch, routing profiles and spending limits.
7. **An address already in the gateway's own event store** was trusted when it was written.
8. **The person who started the process** may do what the operator may, on its standard input and
   on the command line.
9. **The tools**: the Rust compiler, the Verus verifier with the solver it uses, and what Verus
   states about the standard library's text and lists.
10. **Nobody goes round the crate.** The compiler enforces it for backends and capabilities. Code
    that opened its own connection to a tool would compile; only the script would report it.

## What the rules do not promise

The proof covers the rules as they are, and these surprise people:

- The tool policy as shipped allows what no entry mentions. "Nothing matched" then means the
  default the operator chose, which is why the statement about it is limited to a policy set to
  deny.
- A key server rule that lists backends and no tools grants every tool on those backends.
- Identity rules are read in order and the first match decides. Adding a condition to one can move
  a person on to a later, wider rule. It is proved only that a rule which cannot be judged, for
  lack of a trusted address, stops the search.

## Behaviour changes

- `mcp-gateway invoke` and `mcp-gateway cap test` refuse a capability whose name is not made of
  ASCII letters, digits, `_` and `-`, or is longer than 128 characters. The gateway already
  refused calls to those.
- In the library, `Backend::request` and its relatives take a permit or an `OtherMethod` in place
  of the method's name, and a capability runs through `call_permitted` or `execute_permitted`.

## Alternatives

- **Kani**, already used here, checks every case up to a fixed size. Lists of rules and names have
  none, and a bound would have to be argued for each statement. Kept for the five functions it
  covers.
- **Lean, or a model of the rules in another language.** The model and the code would be two
  things, and the gap between them unproved.
- **More tests.** They stay. The published bugs are what they missed.

## Running it

`scripts/proof/verify.sh` downloads a pinned verifier on its first run and takes under a minute
after that. `scripts/proof/plant.py published` puts each published bug back in a throwaway copy and
fails unless the proof does. `scripts/proof/plant.py sweep` does the same with small random faults.
The `Access proof` workflow runs the first two and the coverage script. It is not a required check.

Changing a rule means changing its statement too. If the statement in `proof.rs` that says why the
rule is safe no longer holds, that is the review question, not an obstacle to be edited away.
