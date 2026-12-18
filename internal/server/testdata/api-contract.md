# API v1 details assumed by the M2 Go tests

`docs/spec/m2-server.md` fixes the Go entry points and the endpoint list. It leaves some
wire details open. The black-box tests in `internal/server` and `internal/agent` assume the
choices below. If the implementation chooses otherwise, change the spec, this file and the
helpers together (`internal/server/helpers_test.go`).

## General

- All endpoints are under `/api/v1`. JSON keys are English snake_case.
- IDs are JSON numbers or strings. Tests send them back unchanged.
- Lists are a JSON array or an object with an `items` array (paged lists may add `total`).
  The default page holds at least 50 items.
- Times are RFC 3339 strings, in UTC from `Config.Now`. A missing time is `null` or absent.
- Strict JSON: unknown fields → `400`.
- Unknown id, or an id the caller may not see → the same status (`404` recommended; `403` also accepted).
  A remediator can never tell the two apart.

## Session and CSRF

- `POST /session` `{"name","password"}` → `200`. The body contains `csrf_token`; `GET /me` may also return it.
- Session cookie: `HttpOnly; Secure; SameSite=Strict`. Every cookie set is `Secure; SameSite=Strict`.
- Cookie-authenticated writes, including `DELETE /session`, need the `X-CSRF-Token` header. Otherwise they return `403`.
- `Authorization: Bearer <token>` requests need no CSRF token.
- Login failures look the same for unknown and existing users, including status and body.
  Lockout starts within 10 failures and ends within 1 hour on the `Config.Now` clock.
- `GET /me` → `{"name","role",...}`.

## Roles and scopes

- `read` tokens: GET only. `act` tokens: remediation writes such as exceptions; admin endpoints return `403`.
- Admin endpoints: users, teams, tokens, settings, `/vulndb/update`, `/vulndb/import`.
- Remediators cannot create an exception with `host_id: null` because it covers all hosts. They get `403`.
- Agent tokens work only for `/agent/inventory`. Other endpoints return `401` or `403`.
  User credentials on `/agent/inventory` also return `401` or `403`.

## Objects

- Team: `POST /teams {"name"}` → `{"id",...}`.
- User: `POST /users {"name","password","role","team_ids":[...]}` → `{"id",...}`; `PATCH /users/{id} {"disabled":true}`.
- Token: `POST /tokens {"kind":"enroll"|"api","scope":"read"|"act","group"?}` → `{"id","token"}`.
  The token appears only once. `GET /tokens` never shows it. `DELETE /tokens/{id}` revokes it.
- Host: `id, hostname, machine_id, os, ecosystem, group, owner_team_id, agent_version, last_seen`.
  `GET /hosts/{id}` adds `packages`, `repos` and `findings`.
  `PATCH /hosts/{id}` accepts `{"group"?, "owner_team_id"?}`.
- Finding uses the table names: `host_id, package, source, cve_id, advisories, installed_version,
  fixed_version, kev, epss, priority, due, fix, status, first_seen, last_seen, fixed_at`.
  `status` is `open`, `fixed` or `exception`. `due = first_seen + policy duration for the priority`.
  It is recomputed from `first_seen` when the priority changes.
- `GET /findings` accepts the filters `priority, status, fix, host, cve, team`. Tests always pass `status`.
- Exception: `POST /exceptions {"cve_id","host_id"|null,"reason","until"}` → `201 {"id",...}`.
  It applies on the next inventory or `RematchAll`. It is active while `now < until`.
- `GET /today` → `{"counts":{"urgent_open","past_due","waiting_import","exceptions_expiring"},"urgent":[upgrade groups]}`.
  - Counts are finding counts, except `exceptions_expiring`, which counts exceptions.
  - `past_due` counts open findings with `due < now`.
  - `waiting_import` counts open findings with `fix = needs-import`.
  - An exception expiring within 12 h counts as "expiring". One that expires in 28 days or more does not.
- Upgrade group (`GET /upgrades`, `/today` urgent): `{"ecosystem","package","target_version","hosts","cves","priority"}`.
  - The group uses the binary package and fixed version.
  - `hosts` is a list of ids or of objects with `id`.
  - `priority` is the highest priority in the group.
- Import group (`GET /imports`): `{"package","version","ecosystem","hosts"}`, where `version` is the needed fixed version.
- `GET /cves/{id}` → `{"id", "hosts":[...], ...}`. Hosts the caller cannot see are left out.
- `GET /audit` items: `time, actor, via ("ui" for cookie sessions, "api" for tokens, "ai"), action, target, detail`.
- `PATCH /settings {"notification_targets":[{"kind":"webhook"|"slack"|"email","url"?,"lang","daily_time"?}]}`.
  `GET /settings` never returns secrets such as URLs or SMTP passwords.

## Notifications (`notify.Event.Kind`)

- `new_urgent`: an urgent finding first seen. It is sent once per finding.
- `past_due`: an open finding has passed `due`. It is checked on inventory and `RematchAll`.
- `daily_summary`.
- `Event.Lang` is the target's language. `Event.Payload` JSON mentions the CVE IDs.

## Agent protocol

- `agent.Enroll(ctx, client, server, token, group)` takes `server` as the base URL (`https://host:port`).
- `agent.Send` POSTs `/api/v1/agent/inventory` with:
  - `Authorization: Bearer <agent token>`
  - `Content-Encoding: gzip`
  - a JSON body
- Send retries on connection errors and `5xx` until `ctx` ends.
- Inventory is processed synchronously: when the request returns `2xx`, findings are updated.
- If the payload `host.machine_id` belongs to another host, the server returns `403` or `409`.
- The inventory limit is 32 MiB after gzip decoding. A larger body gets `413`.
- Payload JSON:
  - `schema`, `host{hostname, machine_id, os fields}`
  - `packages[{name, version, arch, source, source_version, manager}]`
  - `repos[{kind, url, location, enabled, ...}]`
  - `offers[{repo, name, versions, source, source_version}]`
- When `Collector.Root` is not `/`, `machine_id` comes from `Root/etc/machine-id`.
- `HTTPClient(fp)` takes `fp` as lowercase hex SHA-256 of the leaf certificate DER, without colons.
