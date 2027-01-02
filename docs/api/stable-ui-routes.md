<!-- SPDX-FileCopyrightText: 2026 Mikko Parkkola -->
<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->
# Stable UI API routes

> The listed methods and path templates are stable. Unlisted routes are unstable by default.

```text
GET /ui/api/status — Gateway health and the caller's access.
GET /ui/api/overview — Overview of gateway activity and backend health.
GET /ui/api/keys — Configured API keys and their last use, without secrets.
DELETE /ui/api/keys/{name} — Revoke one API key using a revision and optional expected_key_tag.
GET /ui/api/activity — Recent activity from the transparency logs.
GET /ui/api/decisions — Decisions awaiting an administrator.
GET /ui/api/refusals — Recent refused administration changes.
GET /ui/api/tools — Available tools and their schemas.
POST /ui/api/reload — Reload the gateway configuration.
GET /ui/api/events/dead-letters — List failed event deliveries.
POST /ui/api/events/dead-letters/{id}/replay — Queue one failed event delivery again.
POST /ui/api/events/dead-letters/replay — Replay a subscription's failed deliveries with all=1 and subscription query parameters.
POST /ui/api/backends/{name}/revive — Reset a backend's circuit breaker and restart its transport.
POST /ui/api/backends — Add a backend; env values the gateway's rule stores go to its secret store.
PATCH /ui/api/backends/{name} — Change a backend's settings.
DELETE /ui/api/backends/{name} — Remove a backend.
GET /ui/api/registry — List the built-in registry's servers.
GET /ui/api/registry/search — Search the built-in registry with a q query parameter.
GET /ui/api/discovery — List servers found in other clients' configs, with a revision.
POST /ui/api/discovery/adopt — Add one discovered server using its find_id and the listing's revision.
GET /ui/api/config — A sanitized snapshot of the running configuration.
GET /ui/api/capabilities — List the gateway's capabilities.
POST /ui/api/capabilities — Create a capability from a name and its YAML.
GET /ui/api/capabilities/{name} — Read a capability's YAML and its ETag.
PUT /ui/api/capabilities/{name} — Replace a capability's YAML, against its ETag in If-Match.
DELETE /ui/api/capabilities/{name} — Remove a capability, against its ETag in If-Match.
POST /ui/api/capabilities/{name}/validate — Check capability YAML without saving it.
POST /ui/api/import/openapi/preview — List the tools an OpenAPI spec would import, with a digest.
POST /ui/api/import/openapi — Import an OpenAPI spec's tools as capabilities.
GET /ui/api/imports — List the imported APIs, each with its setting: read only, or read and write.
POST /ui/api/imports — Import an OpenAPI spec's tools with the setting `access`.
POST /ui/api/imports/{name}/access — Change the setting of one imported API.
POST /ui/api/previews — Describe, then run, a one-time start of a server before it is added.
```
