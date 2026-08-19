<!--
- Licensed to the Apache Software Foundation (ASF) under one or more
- contributor license agreements.  See the NOTICE file distributed with
- this work for additional information regarding copyright ownership.
- The ASF licenses this file to You under the Apache License, Version 2.0
- (the "License"); you may not use this file except in compliance with
- the License.  You may obtain a copy of the License at
-
-   http://www.apache.org/licenses/LICENSE-2.0
-
- Unless required by applicable law or agreed to in writing, software
- distributed under the License is distributed on an "AS IS" BASIS,
- WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
- See the License for the specific language governing permissions and
- limitations under the License.
-->

# Super Administrators

Kyuubi super administrators can inspect and terminate resources that belong
to other users. Authorization is enforced on the REST backend. The web UI
calls the same `/api/v1/admin/*` endpoints and cannot bypass those checks.

When `kyuubi.authentication` is `NONE`, every connected user is treated as
an administrator. With any other authentication mechanism, administrator
status is resolved from:

1. The Kyuubi process owner (`user.name` of the server process).
2. Explicit usernames in `kyuubi.server.administrators`.
3. Explicit usernames in `kyuubi.server.admin.users`.
4. LDAP group membership, only when `kyuubi.server.admin.ldap.enabled` is `true`.

A user is an administrator when any of those sources grants the privilege.
LDAP lookup errors never grant access.

## Username configuration

```properties
# Historic and still primary explicit username list
kyuubi.server.administrators=alice,service-account
# Additional explicit username list, unioned with the key above
kyuubi.server.admin.users=bob
```

Both keys keep working independently. If both are set, the two sets are
unioned.

## LDAP group administrators

Group resolution is **disabled by default**. Enable it only when the server
can bind to LDAP with a service account.

```properties
kyuubi.authentication=LDAP
kyuubi.authentication.ldap.url=ldap://ldap.example.com:389/
kyuubi.authentication.ldap.baseDN=dc=example,dc=com
kyuubi.authentication.ldap.binddn=cn=kyuubi,ou=Services,dc=example,dc=com
kyuubi.authentication.ldap.bindpw=secret
kyuubi.authentication.ldap.userDNPattern=uid=%s,ou=People,dc=example,dc=com

kyuubi.server.admin.ldap.enabled=true
kyuubi.server.admin.groups=kyuubi-admins,platform-oncall
kyuubi.server.admin.ldap.groupSearchBase=ou=Groups,dc=example,dc=com
```

Kerberos or CUSTOM authentication can still use LDAP only for admin groups.
Set `kyuubi.authentication.ldap.url` plus bind credentials even if clients
do not authenticate with LDAP.

### Schema customization

Different directories publish group membership differently. Override the
admin-specific keys; they fall back to the corresponding
`kyuubi.authentication.ldap.*` values when unset.

| Directory style | Object class | Membership attribute | Extra |
|-----------------|--------------|----------------------|-------|
| OpenLDAP `groupOfNames` | `groupOfNames` | `member` (user DN) | default |
| OpenLDAP `groupOfUniqueNames` | `groupOfUniqueNames` | `uniqueMember` | |
| POSIX | `posixGroup` | `memberUid` (short uid) | |
| Active Directory | `group` | `member` | or set `userMembershipKey=memberOf` |

```properties
# OpenLDAP uniqueMember
kyuubi.server.admin.ldap.groupClassKey=groupOfUniqueNames
kyuubi.server.admin.ldap.groupMembershipKey=uniqueMember

# Active Directory memberOf
kyuubi.server.admin.ldap.groupClassKey=group
kyuubi.server.admin.ldap.userMembershipKey=memberOf
```

`kyuubi.server.admin.ldap.groupSearchBase` is the subtree that contains
group objects. When unset, Kyuubi uses
`kyuubi.authentication.ldap.groupDNPattern` or
`kyuubi.authentication.ldap.baseDN`.

## Resolution, cache and HA

Administrator status is resolved when a user authenticates:

- **HTTP / REST**: resolved in the authentication filter and pinned on that
  request. Subsequent requests on the same Kyuubi instance reuse a
  per-process cache for `kyuubi.server.admin.cache.ttl` (default 5 minutes).
- **Interactive Kyuubi session** (JDBC / REST `POST /sessions`): the
  decision is stored on the session and does not change until the session
  is closed.

LDAP group membership changes therefore apply:

- to new REST requests after the cache TTL expires
- to new interactive sessions only

They do **not** revoke or grant privilege on an already-open session.

The cache is local to each Kyuubi server process. It is not stored in
ZooKeeper or etcd. Every HA instance must use the same administrator
username lists, the same LDAP settings, and reach the same directory.
A transient LDAP failure on one instance fail-closes (denies group
admin) on that instance only; explicit username admins are unaffected.

Failed LDAP lookups are cached as *deny* for the same TTL so a flapping
directory cannot accidentally grant privilege.

## What super admins can do

All of the following are authorized on the backend:

| Action | Endpoint |
|--------|----------|
| List sessions of every user | `GET /api/v1/admin/sessions` |
| Close another user's session | `DELETE /api/v1/admin/sessions/{id}` |
| List running operations of every user | `GET /api/v1/admin/operations` |
| Cancel / close another user's operation | `DELETE /api/v1/admin/operations/{id}` or `PUT /api/v1/operations/{id}` |
| List engines of every user | `GET /api/v1/admin/engine?allUsers=true` |
| Stop or kill another user's engine | `DELETE /api/v1/admin/engine?proxyUser=...` |
| Refresh server-side admin configs | `POST /api/v1/admin/refresh/*` |

Non-admins may still manage their own sessions, operations and engines.
They receive HTTP 403 if they call admin list APIs or try to terminate
another user's resource, including when they call the non-`/admin`
session and operation URLs directly.

Invalid identifiers return HTTP 404 after the caller has been authorized.

## Dashboard

The Kyuubi Web UI talks to `/api/v1/admin/sessions`,
`/api/v1/admin/operations` and `/api/v1/admin/engine`. Sign in as a
super admin (explicit username or LDAP group member). The Sessions and
Operations pages show every user. The Engines page lists all users when
the user filter is empty (`allUsers=true`); set the user filter to
restrict the list.

## Audit logging

Every admin action emits a `KyuubiAdminAuditEvent` on the existing
server event bus and an SLF4J line from
`org.apache.kyuubi.server.admin.AdminAuditLogger`.

Each record includes:

- `user` — who performed the action
- `action` — for example `CLOSE_SESSION`, `LIST_OPERATIONS`, `KILL_ENGINE`
- `resourceType` / `resourceId`
- `targetOwner` — owner of the target when known
- `eventTime`
- `result` — `SUCCESS`, `DENIED`, `NOT_FOUND` or `ERROR`
- `ipAddress` and optional `message`

Enable JSON or Kafka server event loggers to persist these events:

```properties
kyuubi.backend.server.event.loggers=JSON
kyuubi.backend.server.event.json.log.path=file:///var/log/kyuubi/events
```

You can also route the SLF4J logger
`org.apache.kyuubi.server.admin.AdminAuditLogger` to a dedicated appender.

## Security considerations

- Do not rely on the Web UI hiding buttons. Every privileged operation is
  re-checked on the server using the authenticated real user.
- Proxy usernames never grant administrator status. Only the real
  authenticated user is evaluated.
- Keep LDAP bind credentials in a file readable only by the Kyuubi
  process. They are server-audience, immutable configs.
- Leave `kyuubi.server.admin.ldap.enabled` false unless group lookup is
  required. An empty `kyuubi.server.admin.groups` list never grants
  access via LDAP.
- A down or misconfigured LDAP server cannot elevate anyone. It can only
  delay group-based admins until LDAP recovers and the cache expires.
- Share identical admin configuration across HA instances.
