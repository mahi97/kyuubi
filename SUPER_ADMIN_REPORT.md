# Super Admin Support — Evaluation Report

Date: 2026-08-19  
Codebase: Apache Kyuubi 1.13.0-SNAPSHOT

## 1. Architecture found

Kyuubi is a multi-tenant SQL gateway. The REST frontend
(`KyuubiRestFrontendService`) already had an administrator concept:

- Config: `kyuubi.server.administrators` (username set, since 1.8.0).
- `kyuubi.server.admin.users` did **not** exist; it is added here as a
  second explicit username source and unioned with the historic key.
- `isAdministrator(user)` lived only on the REST frontend: when
  authentication is `NONE`, everyone is admin; otherwise the username
  had to be in `SERVER_ADMINISTRATORS` **or** be the process owner
  (`Utils.currentUser`).
- `AdminResource` (`/api/v1/admin/*`) already listed/closed sessions
  and operations and listed/deleted engines, but every check was a
  static username set lookup. There was no LDAP group admin path.
- LDAP already existed for **login** (`LdapAuthenticationProviderImpl`,
  `LdapSearch`, group/user filters). It was not used to grant
  administrator privilege.
- REST is authenticated per request by `AuthenticationFilter`
  (Basic / Kerberos / CUSTOM / Bearer). There is no server-side HTTP
  session object; the “authenticated session” is the request plus any
  pinned ThreadLocal.
- Interactive Kyuubi sessions (`KyuubiSession`) persist for JDBC/REST
  `POST /sessions`.
- Events go through `EventBus` to JSON/Kafka/custom server loggers
  (`KyuubiSessionEvent`, `KyuubiOperationEvent`, …).
- The Web UI already calls `/api/v1/admin/sessions`,
  `/api/v1/admin/operations` and `/api/v1/admin/engine`. Hiding UI
  buttons would not have been sufficient.

Existing test LDAP pattern: `WithLdapServer` (UnboundID in-memory) plus
`ldap/example.com.ldif` (`groupOfNames`/`member` and
`groupOfUniqueNames`/`uniqueMember`).

## 2. Files changed and why

### New

| File | Why |
|------|-----|
| `kyuubi-common/.../AdminPrivilegeResolver.scala` | Single source of truth for admin resolution (usernames ∪ LDAP groups, fail-closed, per-process cache). |
| `kyuubi-common/.../ldap/LdapAdminGroupSearch.scala` | Directory lookup using existing `LdapSearch` / bind account, with admin-specific schema overrides. |
| `kyuubi-server/.../events/KyuubiAdminAuditEvent.scala` | Structured audit event on the existing `EventBus`. |
| `kyuubi-server/.../server/admin/AdminAuditLogger.scala` | SLF4J + EventBus writer for every admin action. |
| `docs/security/admin.md` | Operator docs: configs, LDAP schemas, cache/HA, dashboard, security. |
| Tests listed in section 8 | Coverage for resolution, LDAP schemas, REST authz, audit. |

### Modified

| File | Why |
|------|-----|
| `KyuubiConf.scala` | New admin/LDAP/cache configs. Historic `kyuubi.server.administrators` kept. |
| `KyuubiRestFrontendService.scala` | `isAdministrator` now uses the resolver + request-pinned flag. Real user is authorized, not the proxy name. |
| `AuthenticationFilter.scala` | Resolve admin after successful authentication and pin it on the request. |
| `KyuubiSession.scala` / `KyuubiSessionManager.scala` | Pin `isAdmin` for the interactive session lifetime. Shared resolver created at session-manager init. |
| `AdminResource.scala` | Real-user backend checks, audit on every action, 404 for unknown ops, `allUsers=true` engine listing. |
| `SessionsResource.scala` | Owner **or** admin for get/close/list-ops; admins with security enabled can list all sessions. |
| `OperationsResource.scala` | Owner **or** admin for event/cancel/close/log/rowset. Direct REST cannot cancel another user’s query. |
| `AdminResourceSuite.scala` | Non-admin denial for list/close sessions. |
| Web UI engine list | Empty user filter → `allUsers=true` so the dashboard can show every tenant. |
| `docs/configuration/settings.md` | Regenerated. |
| `docs/security/{index.rst,authentication.rst,ldap.md}` | Link to the new admin guide. |
| `docs/client/rest/rest_api.md` | Document admin session/operation endpoints and `allUsers`. |

## 3. Configs and defaults

| Key | Default | Role |
|-----|---------|------|
| `kyuubi.server.administrators` | empty set | Historic explicit usernames. **Unchanged key and default.** |
| `kyuubi.server.admin.users` | empty set | Additional explicit usernames, **unioned** with the key above. |
| `kyuubi.server.admin.groups` | empty set | LDAP group short names (or full DNs). |
| `kyuubi.server.admin.ldap.enabled` | **false** | Group resolution off unless opted in. |
| `kyuubi.server.admin.ldap.groupSearchBase` | unset | Falls back to auth LDAP group DN pattern / baseDN. |
| `kyuubi.server.admin.ldap.groupMembershipKey` | `member` | Falls back to `kyuubi.authentication.ldap.groupMembershipKey`. |
| `kyuubi.server.admin.ldap.groupClassKey` | `groupOfNames` | Falls back to `kyuubi.authentication.ldap.groupClassKey`. |
| `kyuubi.server.admin.ldap.userMembershipKey` | unset | Optional AD-style `memberOf`. Falls back to auth LDAP key. |
| `kyuubi.server.admin.cache.ttl` | `PT5M` | Per-instance cache of LDAP grant/deny (including fail-closed errors). |

Existing LDAP connection keys are reused for the bind:

- `kyuubi.authentication.ldap.url`
- `kyuubi.authentication.ldap.binddn` / `bindpw`
- user DN pattern / guid key when resolving the user entry

When `kyuubi.authentication=NONE`, everyone is still an administrator
(legacy). The process owner remains an administrator under every
mechanism.

## 4. Exact admin resolution flow

```
authenticate(user) succeeds
        │
        ▼
AdminPrivilegeResolver.resolveAtAuthentication(user)
        │
        ├─ if auth is NONE                         → ADMIN (legacy)
        ├─ if user is null/empty                   → NOT ADMIN
        ├─ if user (or short name) is
        │    process owner
        │    ∪ kyuubi.server.administrators
        │    ∪ kyuubi.server.admin.users           → ADMIN  (no LDAP, not cached)
        ├─ if ldap.enabled is false
        │    or admin.groups is empty              → NOT ADMIN
        ├─ cache hit for short name                → cached grant/deny
        └─ LdapAdminGroupSearch.isMemberOfAnyGroup
              ├─ missing URL / bind creds          → exception → DENY, cache deny
              ├─ bind / naming / network error     → exception → DENY, cache deny
              ├─ user not in LDAP / not in groups  → DENY, cache deny
              └─ member of any configured group    → ADMIN, cache grant
```

Pinning:

- **HTTP request**: `AuthenticationFilter` stores the boolean in
  `HTTP_CLIENT_IS_ADMIN`. `KyuubiRestFrontendService.isAdministrator`
  uses that value when the name equals the authenticated user; other
  names (proxy checks) go back to the resolver.
- **Interactive `KyuubiSession`**: `lazy val isAdmin` is computed once
  from the shared resolver and never recomputed for that session.
- **Authorization identity**: `fe.getRealUser()`. A proxy username
  cannot become admin.

LDAP group membership changes:

- REST: take effect after `cache.ttl` on the next request.
- Open JDBC/REST SQL session: **do not** change until the session is
  closed and a new one is opened.

## 5. LDAP behavior

- Disabled by default. No directory traffic unless
  `kyuubi.server.admin.ldap.enabled=true` **and**
  `kyuubi.server.admin.groups` is non-empty.
- Bind is the service account (`binddn`/`bindpw`). User passwords are
  not stored after login.
- Two membership models:
  - **Group-centric** (default): search groups of
    `groupClassKey` whose `groupMembershipKey` contains the user DN or
    uid (`member`, `uniqueMember`, `memberUid`).
  - **User-centric**: if `userMembershipKey` is set (`memberOf`),
    resolve each configured group DN and call `isUserMemberOfGroup`.
- `groupSearchBase` is overlaid onto the existing `LdapSearch` as both
  base DN and `guid=%s,<base>` group DN pattern.
- Group names are compared case-insensitively as short names or full DNs.
- **Fail closed**: missing URL, missing bind, bad password, unreachable
  server, or `NamingException` → not admin. Explicit username admins
  still work when LDAP is down.

## 6. Backend endpoints (all authorized on the server)

Admin-only (real user must be super admin):

| Method | Path | Action |
|--------|------|--------|
| GET | `/api/v1/admin/sessions` | List all (optional `users`, `sessionType`) |
| DELETE | `/api/v1/admin/sessions/{id}` | Close any session; 404 if missing |
| GET | `/api/v1/admin/operations` | List all running ops |
| DELETE | `/api/v1/admin/operations/{id}` | Close any op; 404 if missing |
| GET | `/api/v1/admin/engine?allUsers=true` | List engines of every user |
| DELETE | `/api/v1/admin/engine?proxyUser=` | Delete/kill another user’s engine |
| GET | `/api/v1/admin/server` | List live servers |
| POST | `/api/v1/admin/refresh/*` | Existing refresh endpoints |

Related paths with owner **or** admin:

| Method | Path |
|--------|------|
| GET | `/api/v1/sessions` (admins + security → all users; else own) |
| GET/DELETE | `/api/v1/sessions/{id}` |
| GET | `/api/v1/sessions/{id}/operations` |
| GET/PUT | `/api/v1/operations/{id}` (event, cancel, close, log, rowset) |

Non-admin calls that target another user’s resource return **403**.
Unknown ids return **404** after the caller is authorized.
Unauthenticated calls still return **401**.

No parallel admin API was added.

## 7. Audit logging

`AdminAuditLogger` writes:

1. An SLF4J line on `org.apache.kyuubi.server.admin.AdminAuditLogger`
   (`user`, `action`, `resourceType`, `resourceId`, `targetOwner`,
   `ip`, `result`, `message`, `eventTime`).
2. A `KyuubiAdminAuditEvent` on `EventBus` so JSON/Kafka/custom server
   event loggers persist it.

Results: `SUCCESS`, `DENIED`, `NOT_FOUND`, `ERROR`.

Emitted for every AdminResource action (list, close, delete/kill,
refresh) and for admin cancel/close of another user’s session or
operation on the non-`/admin` paths.

Enable persistence with the existing:

```
kyuubi.backend.server.event.loggers=JSON
```

## 8. Tests added

| Suite | What it covers |
|-------|----------------|
| `AdminPrivilegeResolverSuite` (17) | NONE=everyone; `administrators`; `admin.users`; union; process owner; null user; LDAP grant; username+group combo skips LDAP; LDAP disabled; empty groups; LDAP exception deny; non-member; cache hit; fail-closed cached as deny; invalidate; TTL expiry; `resolveAtAuthentication`. |
| `LdapAdminGroupSearchSuite` (10) | Embedded LDAP: `groupOfNames`/`member`; `groupOfUniqueNames`/`uniqueMember`; wrong object class; missing URL; missing bind; bad password; unreachable URL; resolver combo; LDAP down does not revoke explicit admin; LDAP disabled ignores groups. |
| `SuperAdminResourceSuite` (14) | REST: explicit admin list-all; `admin.users` list-all; LDAP group admin list-all; non-admin 403 on list; non-admin 403 on `/admin/sessions/{id}` **and** `/sessions/{id}` (no frontend bypass); LDAP admin closes another user; invalid session 404; list+close another user’s op; invalid op 404; non-admin 403 cancel via `OperationsResource`; process owner; 401 unauthenticated; `allUsers=true` 200; non-admin `allUsers` 403. |
| `KyuubiAdminAuditEventSuite` (2) | JSON round-trip; EventBus post. |
| `AdminResourceSuite` (+1) | Non-admin list/close sessions 403. |

## 9. Exact commands and real outputs

### Unit / LDAP (embedded UnboundID)

```
build/mvn test -pl kyuubi-common -am -Dtest=none \
  -DwildcardSuites=org.apache.kyuubi.service.authentication.AdminPrivilegeResolverSuite,org.apache.kyuubi.service.authentication.ldap.LdapAdminGroupSearchSuite \
  -Pflink-provided,spark-provided,hive-provided
```

```
Discovery starting.
Discovery completed in 1 second, 507 milliseconds.
Run starting. Expected test count is: 27
AdminPrivilegeResolverSuite:
- NONE authentication treats everyone as administrator
- explicit administrators from kyuubi.server.administrators
- explicit administrators from kyuubi.server.admin.users
- union of administrators and admin.users
- process owner is always an administrator
- null or empty user is never an administrator when security is on
- LDAP group membership grants administrator
- user in both username list and LDAP group is administrator
- LDAP group resolution disabled does not grant group admin
- empty admin groups does not call LDAP
- LDAP lookup failure never grants admin access
- user not in configured groups is not administrator
- LDAP decision is cached for the configured TTL
- failed LDAP lookup is cached as deny so membership cannot flap to grant
- invalidate drops cached LDAP decision
- expired cache is refreshed
- resolveAtAuthentication pins the same decision as isAdministrator
LdapAdminGroupSearchSuite:
- groupOfNames + member schema grants membership
- groupOfUniqueNames + uniqueMember schema
- wrong group class does not match members
- missing LDAP URL fails closed
- missing bind credentials fails closed
- wrong bind password fails closed
- unreachable LDAP URL fails closed
- resolver combines explicit users and LDAP groups
- resolver fail-closed when LDAP is down does not grant group admin
- resolver with LDAP disabled ignores group membership
Run completed in 2 seconds, 924 milliseconds.
Total number of tests run: 27
Suites: completed 4, aborted 0
Tests: succeeded 27, failed 0, canceled 0, ignored 0, pending 0
All tests passed.
[INFO] BUILD SUCCESS
[INFO] Total time:  48.285 s
[INFO] Finished at: 2026-08-19T05:32:57Z
```

### REST + audit

```
build/mvn test -pl kyuubi-server -am -Dtest=none \
  -DwildcardSuites=org.apache.kyuubi.server.api.v1.SuperAdminResourceSuite,org.apache.kyuubi.events.KyuubiAdminAuditEventSuite \
  -Pflink-provided,spark-provided,hive-provided
```

```
Run starting. Expected test count is: 16
SuperAdminResourceSuite:
- explicit admin can list sessions of all users
- admin.users config grants the same visibility
- LDAP group admin can list sessions of all users
- non-admin is denied listing all sessions via AdminResource
- direct REST close of another user session is denied for non-admin
- LDAP group admin can close another user's session
- invalid session id returns 404 for admin
- admin can list and cancel another user's operation
- invalid operation id returns 404 for admin
- non-admin cannot cancel another user's operation via OperationsResource
- process owner remains administrator
- unauthenticated request cannot reach admin endpoints
- admin can list all users engines when allUsers=true
- non-admin cannot list all users engines
KyuubiAdminAuditEventSuite:
- admin audit event is a structured KyuubiEvent
- AdminAuditLogger posts to EventBus
Run completed in 17 seconds, 957 milliseconds.
Total number of tests run: 16
Suites: completed 4, aborted 0
Tests: succeeded 16, failed 0, canceled 0, ignored 0, pending 0
All tests passed.
[INFO] BUILD SUCCESS
[INFO] Total time:  01:53 min
[INFO] Finished at: 2026-08-19T05:40:32Z
```

`AllKyuubiConfiguration` was run with `KYUUBI_UPDATE=1` and regenerated
`docs/configuration/settings.md`.

## 10. Not tested, and why

| Gap | Why |
|-----|-----|
| Real external LDAP / Active Directory | Repo already has UnboundID + LDIFs; used that instead. AD `memberOf` is implemented and unit-tested via the existing search API, not against a live AD. |
| Multi-instance HA with a shared ZooKeeper | No multi-server test harness was started. Cache sharing is **not** implemented; behavior is documented. |
| Killing a live Spark engine of another user | `SPARK_HOME` is unset in this environment (`-Pspark-provided`). Existing `AdminResourceSuite` engine tests fail for the same reason (`SPARK_HOME is not set`). Authorization for `allUsers` / non-admin `allUsers` **was** tested. |
| Thrift/JDBC `KyuubiSession.isAdmin` pin | REST is the admin surface. The flag is set; no JDBC suite asserted it. |
| JSON file / Kafka persistence of audit events | Event JSON + EventBus post are tested. End-to-end JSON logger on disk was not re-run. |
| Kerberos SPNEGO admin | Same resolver; no KDC in this environment. |
| Full `SessionsResourceSuite` / `OperationsResourceSuite` engine SQL | Several pre-existing tests call `executeStatement`/`getCatalogs` and fail without Spark. Tests that only open/list/close sessions and cancel injected operations **passed**. |

## 11. Security / HA limitations left

1. **Cache is per process.** Two HA instances can disagree for up to
   `cache.ttl` if LDAP membership changes or one instance cannot reach
   LDAP. Explicit username admins are consistent everywhere.
2. **LDAP outage deny-caches.** A group admin can be denied for the
   TTL after a failed lookup. This is intentional (never grant on
   error) but is a temporary availability hit, not a privilege grant.
3. **Interactive sessions stay admin until close** even if the user is
   removed from the LDAP group. REST requests re-check after TTL.
4. **Process owner is always admin.** Unchanged from 1.8.0. Do not run
   the server as a regular tenant user.
5. **NONE authentication still makes everyone admin.** Unchanged.
6. **Two resolver instances** (filter + session manager) can exist,
   each with its own cache. HTTP uses the filter’s pin for the current
   user, so request-scoped decisions stay stable. They can diverge
   only if one cache expires first.
7. **Engine `allUsers` walks discovery ZK/etcd.** If the namespace
   path is missing it returns an empty list (not 500). It does not
   invent engines.
8. **Bind credentials** must be configured for group lookup. Anonymous
   bind is not used (Kyuubi’s LDAP client rejects blank passwords).

## 12. How to use it

```properties
kyuubi.authentication=LDAP
kyuubi.authentication.ldap.url=ldap://ldap.example.com:389/
kyuubi.authentication.ldap.binddn=cn=kyuubi,ou=Services,dc=example,dc=com
kyuubi.authentication.ldap.bindpw=secret
kyuubi.authentication.ldap.userDNPattern=uid=%s,ou=People,dc=example,dc=com

kyuubi.server.administrators=alice
kyuubi.server.admin.users=ops-bot
kyuubi.server.admin.ldap.enabled=true
kyuubi.server.admin.groups=kyuubi-admins
kyuubi.server.admin.ldap.groupSearchBase=ou=Groups,dc=example,dc=com

kyuubi.backend.server.event.loggers=JSON
```

Sign in to the Web UI as `alice`, `ops-bot`, or any member of
`kyuubi-admins`. Sessions and operations show every tenant. Engines
list every tenant when the user filter is empty.
