# Control Plane

The control plane is the governance surface for mcp-gateway. It defines the
objects, RBAC checks, read-only inventory projection, mutation guard, audit
event, rollback requirement, and license boundary that API and web UI work must
use.

## Domain Model

The model covers:

- Servers and tools.
- TrustCard references.
- TrustLab evaluation references.
- Grants and policies.
- Users and groups.
- Runtime health.
- Audit events and rollback plans.

The read-only projection intentionally excludes grant and policy mutation
helpers. This lets inventory and evidence views ship before editing workflows are
enabled.

The decision queue is the UI/API-ready projection for the next control-plane
surface. It turns pending approvals, requested grants, non-enforced policies,
low-trust evaluations, and unhealthy runtimes into role-aware human decision
items with a reason code, suggested next step, required role, license tier, and
per-actor `can_act` flag. It does not mutate state; grant and policy changes
still require the audited mutation contract below.

## Local API

`GET /ui/api/control-plane` returns the current read-only control-plane
projection for the local gateway process. It is served by the authenticated web
UI API router and does not mutate state.

The response includes:

- `schema_version`: currently `control_plane.api.v1`.
- `source`: currently `local_runtime_snapshot`.
- `route`: confirms the route is read-only and is not a mutation endpoint.
- `actor`: the authenticated client projected into a control-plane role.
- `features`: free/core versus enterprise feature boundaries.
- `authorizations`: RBAC decisions for read, review, and mutation actions.
- `coverage` and `inventory_counts`: which domains are represented in the local snapshot.
- `view`: read-only server, tool, trust evidence, runtime health, and audit evidence projection.
- `decision_queue`: human-gated items derived from policy, trust, server, grant, and runtime state.
- `current_limits`: machine-readable limitations of this slice.
- `mutation_disabled_reason`: why no store is open, `auth_off` or
  `store_unavailable`. Absent when a store is open.
- `authority`: where grants and policies are enforced from.
  `grants` is `security.identity_grants.path`; `policies` is
  `security.sanitize_input, security.ssrf_protection`.

## Grant and policy writes are refused

`POST /ui/api/control-plane/grants`, `/policies` and `/decisions` check RBAC
(a non-admin gets 403) and then return 409, with no store or audit write.
Dispatch never reads the control-plane store, so a write there would be
accepted and ignored. The reason codes are
`grants_managed_in_identity_grants_file` (use `mcp-gateway identity grants`,
which edits the file at `security.identity_grants.path`) and
`policies_managed_in_gateway_config` (policy is set in gateway config:
`security.tool_policy`, `security.firewall.rules`,
`security.firewall.credential_redaction`, `security.firewall.collusion`,
`security.sanitize_input` and `security.ssrf_protection`, per ADR-029). A policy
write gets that 409 even when the store is unavailable; a grant write then gets
503 `CONTROL_STORE_UNAVAILABLE`. A decision on another kind still returns 422. The
snapshot's grants and policies are the enforced ones; the store's rows for
those kinds are not shown, and `route.read_only` is always `true`.
- `base_source`: `explicit` when `control_plane.store_dir` chose the store
  directory, `default` when it came from the config file's location.

The local API derives server and runtime health from the in-process backend
registry. It does not fetch tools over the network; it only reports tools already
present in the backend cache.

When cached tool metadata is present, the local API also derives local
TrustCard references for Control Plane consumers. The projection includes the
server id, TrustCard schema version, and canonical TrustCard SHA-256 digest.
The same digest source is projected into live `tools/list` descriptors as a
small `trustCard` reference so Control Plane rows, protocol clients, and policy
consumers can correlate a tool descriptor with its local TrustCard evidence
without embedding the full TrustCard in every descriptor.

## Store location

The store needs auth on and a writable directory. The directory holds `store/`
(grant and policy rows that nothing enforces, kept for 4.1) and `audit.jsonl`
(the governance audit log, which the page and SIEM export read).

```yaml
control_plane:
  store_dir: /var/lib/mcp-gateway/control-plane
```

- **Unset** (the default): `<config dir>/<config stem>-control-plane`, for
  example `/etc/mcp-gateway/gateway-control-plane` for
  `--config /etc/mcp-gateway/gateway.yaml`, or `~/.mcp-gateway/control-plane`
  with no config file. If that directory cannot be opened, the gateway still
  starts, serves governance read-only, logs a WARN naming the path, reports
  `mutation_disabled_reason: store_unavailable`, and answers writes with 503
  `CONTROL_STORE_UNAVAILABLE` and a reason naming the path.
- **Set**: `~` is expanded, and the result must be absolute; a relative value
  refuses start. With auth on, a directory the gateway cannot create and write
  also refuses start, with the path and the OS error.
- The store takes no lease. Run one gateway process per `store_dir`.
- Changing `store_dir` takes a restart. A reload reports `control_plane` as
  restart-required and the running process keeps its directory.
- Every start logs the directory in use and whether it came from `store_dir`.
- Moving an existing store is a copy of the directory; the gateway does not
  migrate it.

## Evidence export to a SIEM

Off until `sink_path` is set, in the file or through the environment
(`enabled: false` keeps it off either way). When it is on, a background task reads the gateway's two audit
logs every 15 seconds: the transparency log of tool calls, and the
governance `audit.jsonl` described above. It checks each new entry's hash chain,
and its HMAC when the transparency log has a signing secret, then appends the
verified entries to `sink_path`, one JSON object per line. Point your SIEM agent
at that file.

```yaml
control_plane:
  export:
    sink_path: ~/.mcp-gateway/export/siem.ndjson   # the default
```

When the gateway writes the whole config file out again (a CLI write given
`--force`, or a first write that creates the file), a `sink_path` set only
through the environment (`MCP_GATEWAY_CONTROL_PLANE__EXPORT__SINK_PATH`) is not
written into the file: the export stays on while the variable is set and is off
once it is gone. A `sink_path` the file holds is written as it is, and so is
one the write itself sets to another value.

- Delivery is at least once. The export saves its place only after the file
  write succeeds, so a crash can resend entries: deduplicate on each entry's
  `entry_hash`. The saved place sits beside each log, in a file named like the
  log with the extension `.export-cursor.json`.
- An entry that fails its hash or HMAC check stops the export from that log, and
  that entry is never written. The other log keeps exporting.
- The export follows the gateway's own log rotation. If retention has already
  removed the segment it had reached, it restarts at the oldest segment left and
  counts `mcp_audit_export_segments_skipped_total`. Rotating the logs with an
  outside tool (logrotate, `copytruncate`) breaks the chain.
- If the transparency log's signing secret does not resolve, or the sink file's
  directory cannot be created, the export stays off and the gateway logs a WARN
  saying why. The gateway still starts.
- A write to the sink file that fails is logged and tried again on the next
  poll; the export's saved place does not move past an entry until its write
  succeeds.
- With auth off the gateway logs a WARN at start that the governance log may be
  absent; the tool-call log still exports.
- The file is the only sink. There is no OTel or HTTP sink.

## Local Web UI

The embedded `/ui` dashboard includes a `Control Plane` tab that consumes
`GET /ui/api/control-plane`. It shows the local actor, inventory coverage,
server inventory, TrustCard digest references, runtime health, role-aware
decision queue, RBAC projection, and free/core versus enterprise feature
boundaries.

The tab is intentionally read-only. It does not add grant or policy mutation
controls, approval actions, persistence, OIDC/SCIM integration, or an export
sink of its own. The gateway's evidence export runs separately, outside the tab:
see [Evidence export to a SIEM](#evidence-export-to-a-siem).

## Roles

- `admin`: can read, review, approve, and mutate grants or policies. The grant
  and policy routes pass RBAC and then refuse with 409 (see above).
  A `role: admin` rule also makes that identity a gateway admin on every other
  admin surface (meta-tools and `/ui/api/*`), and a `role: admin` rule whose
  only condition is `domain` fails to load. See `docs/MULTI_USER.md`.
  Admin is gateway-wide: an admin whose backend scope names some backends but
  not `*` (an admin key with such a `backends` list, or an Admin-role token
  whose key-server policy scopes it so) is an `auditor` here and holds no
  gateway-wide admin power elsewhere. It keeps admin breadth inside its scope:
  Activity on its backends and the admin-only capabilities on its backends.
  An admin key with an empty `backends` list stays a gateway-wide admin.
- `security_reviewer`: can read inventory/evidence and record reviews, but cannot mutate grants or policies.
- `developer`: can read inventory/evidence, but only its own grants and audit events.
- `auditor`: read-only inventory/evidence role, over every principal's grants and audit events.
- `viewer`: a caller no role rule maps (an API key without admin rights, or a signed-in identity no rule matches). Reads inventory/evidence, but only its own grants and audit events.

Admin, security reviewer and auditor read every principal's grants and audit events in the snapshot; viewer and developer read only rows about themselves (grants under their own subject, events they performed). `auditor` is an explicit role rule, or the cap on a backend-scoped admin. A key's backend scope bounds every role, whatever its identity maps to. A key whose `backends` names some backends (admin or not) sees only those backends, and a non-admin key with an empty `backends` sees none. Either is shown no identity grant, local policy, store audit event or shadow-radar discovery, since each is gateway-wide, and its radar reads `scan_status: "out_of_scope"`.

All mutations require an audit event whose actor, action, and target match the requested mutation, plus a rollback plan.

Reading the audit log is bounded work: each query returns one page of at most `limit` events newest-first, examining at most `scan_budget` records (default and maximum 50,000) and, on the file backend, at most 1 MiB of the log per call (plus one record of up to 4 MiB when a record is longer than that window; a line over the 4 MiB cap is reported in the page as `unreadable` and skipped); when the scan stops before the start of the log it returns a cursor to continue from, so a filter that matches nothing stays cheap and is never silently truncated.

## License Split

Free/core:

- Local read-only status.
- Local inventory and evidence summaries.
- `GET /ui/api/control-plane` local runtime snapshot.
- `/ui#control-plane` local read-only control-plane tab.

Enterprise:

- Fleet inventory.
- Grant and policy mutation workflows.
- Approval queues.
- Evidence export.
- Multi-user governance.

## Current Limits

- The visual web UI is local and read-only.
- No database persistence is added.
- No mutation API route is added.
- No OIDC/SCIM integration is added.
- The tab adds no export sink. The SIEM evidence export is a separate gateway
  feature ([Evidence export to a SIEM](#evidence-export-to-a-siem)).

Those pieces should consume the domain and RBAC contract here instead of creating parallel authorization rules.
