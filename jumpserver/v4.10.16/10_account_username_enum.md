# JumpServer — Broken Authorization: Privileged Account Username Enumeration via the Terminal-Sessions Endpoint

## Summary

| Field | Value |
|-------|-------|
| Product | JumpServer (open-source Privileged Access Management / bastion host) |
| Vendor repository | https://github.com/jumpserver/jumpserver |
| Vulnerability type | CWE-863 (Incorrect Authorization) / CWE-200 (Sensitive Information Exposure) |
| Component | `apps/terminal/api/session/session.py` (`SessionViewSet`) — serializer exposes `account` while the endpoint is not filtered by the requester's account-view permission |
| Affected versions | present through **v4.10.16** (latest) |
| Fixed version | Not fixed as of v4.10.16 |
| Privileges required | Low — a user with `terminal.view_session` but **without** `accounts.view_account` |
| Verification | Dynamically verified on `jumpserver/jms_all:v4.10.16`: a non-superuser lacking `accounts.view_account` (403 on the account API) read a privileged account's exact username (`svc_domain_admin`) + `account_id` + asset from `/api/v1/terminal/sessions/`. |

## Vulnerability Description

The terminal-sessions list endpoint `/api/v1/terminal/sessions/` returns session records whose serializer includes the `account` (the login account username used on the target asset), `account_id`, `asset`, and `user` fields. Access is gated by `terminal.view_session`, and the returned rows are **not filtered by whether the requester may view the underlying accounts**. A low-privilege user who is explicitly denied the account inventory (`GET /api/v1/accounts/accounts/` → 403) can therefore still enumerate the exact usernames of the organization's privileged accounts (`root`, `svc_domain_admin`, database admins, …) by reading session history.

## Impact

Disclosure of the organization's privileged account-naming scheme (including which privileged accounts exist and on which assets) to a user who is not authorized to view accounts. Combined with asset-inventory disclosure, this is precise targeting data for brute-force / password-spray / lateral movement against the assets the bastion protects. Secrets (passwords/keys) are not returned by this endpoint.

## GitHub Address

https://github.com/jumpserver/jumpserver

## Affected Version Range

Through v4.10.16 (latest).

## CVSS 3.1

**Base score: 4.3 (Medium)**
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`

Rationale: network-reachable, low complexity, low-privilege authenticated user (`PR:L`), no interaction; limited confidentiality impact (account usernames / naming scheme, not secrets), no integrity/availability impact.

## Exploitation Conditions

- The attacker holds `terminal.view_session` but not `accounts.view_account`. (This split is realistic for auditor/session-review style roles.)

## Exploitation Steps

1. Authenticate as the low-priv user (web session or AccessKey).
2. Confirm the account API is blocked: `GET /api/v1/accounts/accounts/` → 403.
3. `GET /api/v1/terminal/sessions/?limit=100` → 200; each record's `account` field is a privileged account username, with `account_id` and `asset`.

## SINK

`apps/terminal/api/session/session.py` (`SessionViewSet`) — the session serializer exposes `account`/`account_id`/`asset`; the queryset is gated by `terminal.view_session` only and not filtered by the requester's account-view permission. The response row:
```json
{"id":"5dd9c270-...","user":"someadmin","asset":"exp-target-...","account":"svc_domain_admin",
 "account_id":"8380db2a-...","protocol":"ssh", ... ,"org_name":"DEFAULT"}
```

## SOURCE

The `/api/v1/terminal/sessions/` list response (server data), reachable with `terminal.view_session`; no cross-check that the requester is allowed to view the referenced accounts.

## Call Stack

```
GET /api/v1/terminal/sessions/?limit=100     (attacker holds terminal.view_session, NOT accounts.view_account)
  └─ SessionViewSet.list()                    apps/terminal/api/session/session.py
       └─ SessionSerializer (fields include account, account_id, asset)   → HTTP 200 leaks privileged account usernames
CONTROL: GET /api/v1/accounts/accounts/  -> 403 permission_denied  (same user)
```

## Dynamic Verification (real instance)

Official `jumpserver/jms_all:v4.10.16`. Attacker = `lowpriv`, `is_superuser=False`, holds `terminal.view_session`, `has view_account: False`, via AccessKey:

```
CONTROL: GET /api/v1/accounts/accounts/           -> 403 permission_denied
LEAK:    GET /api/v1/terminal/sessions/?limit=100 -> 200
  leaked: account='svc_domain_admin' (privileged=True), account_id='8380db2a-...', asset='exp-target-...'
```

## PoC

`poc_10_account_username_enum.py` (standalone; AccessKey auth).

## Suggested Fix

1. Filter the `account`/`account_id` fields (or the whole session record) by the requester's account-view permission, or omit account identifiers for users without `accounts.view_account`.
2. Apply consistent per-user authorization across all endpoints that reference account identifiers, not just the account API.
