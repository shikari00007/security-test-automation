# Dynamic testing (EXPERIMENTAL, lab-only)

> **Read this first.** Dynamic testing sends real HTTP requests. In this release it is an
> **experimental, lab-only** feature for a **disposable copy of your own application, on loopback,
> with synthetic data**. It refuses everything else. It is **not** a scanner for staging, shared or
> production systems and must never be pointed at a system you do not own and are not authorized to test.
> A failing check is a *candidate*, a passing check proves only the requests that were made.

## Safety rules (enforced in code, tested)

| Rule | How it is enforced |
|---|---|
| Lab only, loopback only | The scope file must say `"environment": "lab"`. The target must be `http://host:port` where the host is `127.0.0.0/8`, `::1` or `localhost` resolving only to loopback, **and** be listed in `targets` (IPv6 entries may be written `[::1]:8000` or `::1:8000`). Anything else is refused before a socket is opened. The connection goes to the resolved loopback IP literal (no re-resolution). `staging` scopes load for static policy but are refused by dynamic testing; `production` is never permitted. |
| Written scope | `--scope` is mandatory: `authorized_by`, `environment`, explicit `targets` (no wildcards), `isolation_confirmed: true`, and an `expires` time in the future. The scope file hash is recorded in the run. |
| No state-changing requests by default | Only `GET`, `HEAD`, `OPTIONS` are sent. `POST` is sent only if the scope sets `"allow_state_changing": true`, and only by checks that need it (login/logout). `PUT`, `PATCH` and `DELETE` are never sent. |
| No credential guessing | No wordlists. The lockout check (SEC-WEB-052) needs the extra flag `"allow_lockout_test": true`; it sends one fixed wrong password for one synthetic account, at most 10 times. |
| No escape from the target | Paths must be a single-slash relative path (no scheme, `//`, whitespace, backslash or control characters). Redirects are never followed. |
| Budgets | `max_requests` (default 300), `max_rps` (default 5), `timeout_s` (10), `max_response_bytes` (1 MB), `deadline_s` (600); the scope options are validated and bounded: `max_requests` 1..100000, `max_rps` 0.01..1000, `deadline_s` <= 3600, `timeout_s` <= 300 (anything outside is refused with a scope violation). The pacing sleep between requests never extends past `deadline_s`: if the next request cannot start before the deadline, the run stops with the budget exhausted instead of sleeping. Every attempted request counts against the budget, including failed or reset connections, which are logged with status 0. `deadline_s` is also enforced while a response body is being read. Exhausted budget makes the remaining checks `blocked`, never `pass`. Limits are per process: there is no cross-process limit, and a server that drips header bytes slowly is bounded only by `timeout_s`. |
| Redacted, tamper-evident log | Every request is recorded in a hash chain. In both request and response headers these are replaced by `[REDACTED]`: `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-Auth-Token`, any header whose name matches `token`, `secret`, `key`, `auth`, `password` or `session`, and the profile's `auth_header`. Query-string values and userinfo in logged URLs are redacted. Redaction is by name and is deliberately broad, so it also hides evidence you may want: **every** query-string value (a BOLA probe such as `GET /things?x=<other tenant id>` is stored as `?x=[REDACTED]`) and the `WWW-Authenticate` response header on 401s (its name contains `auth`). The log keeps the request hash and the observation detail, but not the probed value: keep your own record of the probe ids, paths and identities you seeded, so a reviewer can tell which object a finding refers to. Response bodies are hashed and not stored; `Set-Cookie` values are dropped (attributes only). Login request bodies are stored only as SHA-256 hashes, so use random synthetic passwords (a hash of a guessable password can be brute-forced). `dynamic verify` flags any unredacted sensitive header it finds in a log. The report is sealed with a manifest hash (optionally HMAC-signed). |
| Offline guarantee of the static runner | `audit` makes no network connections unless you pass `--external-tools auto` (tools run in a no-network namespace). The dynamic HTTP client lives only in `security_runner/dynamic/` and is imported only by the `dynamic` subcommand (tested). `tools install|update-db` and `regression verify` do use the network/loopback. |
| Response content is data | Only status, selected headers and body length/hash are interpreted. Bodies are never executed or fed back as instructions. |

There is deliberately no flag to disable the loopback guard.

## What you need

* A **disposable copy** of your app listening on `127.0.0.1:<port>`, seeded with **synthetic** data only
  (two tenants, one user per role per tenant). Run it with no access to real data, real credentials, the
  internet or other services. Isolating it in a private network namespace is recommended, for example
  `unshare --user --map-root-user --net` (bring `lo` up inside), because loopback alone does not protect other
  services on a shared machine.
* A **scope file**:

```json
{"authorized_by": "you@example.test", "environment": "lab", "targets": ["127.0.0.1:8000"],
 "isolation_confirmed": true, "expires": "2030-01-01T00:00:00Z",
 "allow_state_changing": false, "allow_lockout_test": false, "max_requests": 300, "max_rps": 5}
```

* A **target profile** (JSON): login path/body template (`{tenant_id}`, `{email}`, `{password}` placeholders)
  and `token_field`, optional `logout`, `me`, `health_path`, `openapi_path`, `public_paths`,
  `resource_templates` (`name`, `path` with `{id}`, `owner_ids_key`), `bola_roles` (roles used by the BOLA checks; default `["admin", "user"]`), `default_role` (the role used by single-identity checks such as SEC-WEB-050 and SEC-WEB-052; default `"user"`, so the seeded identities must contain that role unless you set another), and optionally
  `expected_access` / `expected_access_src` (see below).
* An **identities file** (JSON): `{"tenants": {"a": {"tenant_id": "...", "owner_ids": [...], "users": {"<role>": {"email": "...", "password": "..."}}}, "b": {...}}}`.
  Use throw-away synthetic credentials only.

## Run

```
security-skills dynamic run --base-url http://127.0.0.1:8000 --scope scope.json \
    --profile-file profile.json --identities identities.json [--checks SEC-API-053,SEC-API-054] \
    [--output-dir ./dynamic-artifacts] [--hmac-key-env KEYVAR]
security-skills dynamic verify dynamic-artifacts/dynamic-run.json [--hmac-key-env KEYVAR]
```

The manifest records `target.host` (IPv6 hosts bracketed, e.g. `[::1]:8000`) and `target.connect_ip`, the loopback literal actually connected to. `verify` requires the recorded target to be a loopback IP literal and never resolves names. It reports malformed manifests as clean errors (it does not crash). It checks the manifest digest, the hash chain, that the host is in the recorded scope, that no
forbidden method was used, that POST only occurred with `allow_state_changing`, and that every executed
check cites real logged requests, and that no sensitive header was left unredacted. It proves internal consistency and tamper-evidence, **not** that the traffic
really happened (a dynamic run cannot be re-derived offline). Sign with `--hmac-key-env` if that matters.

## Checks (all `experimental`)

| ID | What it does | Needs |
|---|---|---|
| SEC-API-050 | two-identity object-level authorization (tenant B reads tenant A's resource) | `allow_state_changing` (logins), `resource_templates` |
| SEC-API-053 | parameterless `GET` operations from the OpenAPI document answer unauthenticated requests with 401/403 | OpenAPI document |
| SEC-API-054 | CORS does not echo an untrusted `Origin` (`https://evil.invalid`, inert) | - |
| SEC-API-055 | a foreign `Host` header is rejected | - |
| SEC-API-056 | baseline security headers (`nosniff`, cache control on authenticated responses) | - |
| SEC-API-057 | role-based function-level authorization matrix (BFLA) against an expected-access map; parameterless `GET` only | `allow_state_changing`, `expected_access` |
| SEC-API-058 | object-level authorization on object ids harvested from list routes (cross-tenant `GET`) | `allow_state_changing`, identities |
| SEC-WEB-050 | session token is invalid server-side after logout (cites CWE-1464; CWE-613 is deprecated) | `allow_state_changing` |
| SEC-WEB-052 | login rate limiting / account lockout (bounded, one account) | `allow_state_changing` and `allow_lockout_test` |

Checks that need a flag you did not grant are reported `blocked`; so is any check that raises an error, with the reason `check error: <ExcType>` (the requests it already made stay in the log); checks whose preconditions are absent are
`not_applicable`. Other dynamic/hybrid checks in the catalog (for example SEC-API-051, SEC-WEB-051) remain
**unimplemented** and are never executed.

### Expected-access generator

SEC-API-057 needs an independent oracle. `python -m security_runner.dynamic.expectations <app-source-dir>`
derives `expected_access` **offline** from the application's own declared permission map using `ast` only (the
application is never imported or executed). It currently understands one convention: a FastAPI-style layout
with `app/core/permissions.py` defining `ROLE_PERMISSIONS` and routers under `app/api/v1` using
`Depends(require_permission("x"))`, `require_any_permission(...)` or `Depends(current_actor)`. Operations whose
guard cannot be resolved get no expectation and are not judged; with no expectations the check is
`not_applicable`. Only "reached the handler although the permission map denies it" fails. For other
frameworks write `expected_access` by hand in the profile.

## Limitations

* Narrow: nine checks. No fuzzing, payload injection, crawling, file upload, business logic or exploitation,
  and no state-changing role tests (POST/PUT/PATCH/DELETE operations are listed as not tested).
* The role matrix covers parameterless `GET` operations only; a status-code oracle cannot see in-handler
  filtering. List-harvest BOLA only reaches resources that have a list route and a `GET` item route and seeded rows.
  A 5xx is indeterminate. Results depend on the synthetic seed you provide.
* Loopback does not isolate a shared machine; use a throw-away namespace or VM.
* The guard checks the address, not what is behind it. A port forward, SSH tunnel or reverse proxy on 127.0.0.1 leading to a system you do not own is outside what the code can detect and is unauthorized use. `isolation_confirmed` and `authorized_by` are self-attested.
* Not a substitute for a human penetration test. Confirm candidates independently (`security-skills confirm`).
