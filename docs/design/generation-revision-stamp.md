# The revision a decision record names

Status: design, under review (2026-12-04).

## Problem

A decision record names the config revision that decided the call. Today the
record builder reads the revision published when the record is written, so a
call that spans a config reload names a configuration its gates never read.

## Outcomes

1. A generation carries its revision, fixed when it is published.
2. Every record of a request reads the revision from the request's pinned
   generation; no gate is changed to pass it along.
3. A call spanning a reload names the configuration it was pinned to.
4. A change of revision without a new config (a grants-only change, including
   one landing while a config reload is refused; an env-file change under an
   unchanged config file; a capability-file change) puts a new generation in
   place that holds the same config by reference and the new revision, so a
   request pinned after it never carries a stale id.
5. `running_revision` and `pending_restart` keep their values and meaning,
   read from the same pin as the revision.
6. A revision-only change is not a publish: no publish observer call, no
   policy-epoch change, no credentials signal, exactly as before.

## Design

- `Generation` gains a stamp: the published revision snapshot (`Applied`) and
  the running revision. `LiveConfig` keeps no second copy; it reads the stamp
  of the generation it holds.
- A generation built by `prepare` carries no stamp. The stamp is set at the
  swap, under the admission gate and the write lock.
- The three revision-only paths (`set_inputs_from`, `set_grants`,
  `set_capabilities`) swap in a re-stamped generation that shares every part
  by reference, and call no observer, epoch or credentials signal. When the
  new stamp equals the current one, the current generation stays in place.
- The record builder takes the request's pinned generation instead of the live
  config. The dispatch and replay records take it from the caller context;
  the router's refusal record from the route stage that holds it. A record
  with no pin reads the generation published when it is written, as before.

## What the id means

The record names the generation the request was pinned to, also when a reload
lands mid-call. Grants and capabilities are still read live at their gates,
and a replay runs no new decision, so the id does not name every input of an
outcome.
