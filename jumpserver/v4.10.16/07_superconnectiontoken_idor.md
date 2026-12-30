# JumpServer — SuperConnectionTokenViewSet Cross-User/Cross-Org IDOR → Plaintext Credential Disclosure

## Summary

| Field | Value |
|-------|-------|
| Product | JumpServer (open-source Privileged Access Management / bastion host) |
| Vendor repository | https://github.com/jumpserver/jumpserver |
| Vulnerability type | CWE-639 (Authorization Bypass Through User-Controlled Key / IDOR) → CWE-522 (Insufficiently Protected Credentials) |
| Component | `apps/authentication/api/connection_token.py` (`SuperConnectionTokenViewSet`) |
| Affected versions | v2.24.0 (introduced 2022-07-11, commit `27cbbfbc`) through **v4.10.16** (latest) |
| Fixed version | Not fixed as of v4.10.16 |
| Privileges required | Low — a custom system role holding only `authentication.view_superconnectiontokensecret` (not superuser, not the token owner) |
| Verification | Dynamically verified on `jumpserver/jms_all:v4.10.16`: a non-superuser, non-owner holding only that permission POSTed a victim token UUID and received the victim asset account's **plaintext** secret (`account.secret=VICTIM_PLAINTEXT_SECRET_...`) in a 200 response. |

## Vulnerability Description

`SuperConnectionTokenViewSet.get_queryset()` returns `.none()`, but the object lookup used by `get_object()` and every action (`get_secret_detail`, `check`, `renewal`, `get_applet_info`, `get_virtual_app_info`) calls `get_object_or_404(ConnectionToken, pk=pk)` with **no filter on the requesting user or organization**. Authorization is enforced only at the method level via the RBAC permission `authentication.view_superconnectiontokensecret`; there is no object-level ownership check. Any caller holding that single permission can therefore supply an arbitrary ConnectionToken UUID belonging to another user (in any organization) and receive the token's decrypted account secret.

The permission `view_superconnectiontokensecret` is a fine-grained RBAC permission that can be granted alone in a custom role — it does **not** require super-admin, and the attacker does not need `view_superconnectiontoken` (list/retrieve of super tokens) at all.

## Impact

A low-privileged user reads the plaintext password / SSH private key of **any** other user's connection token across users and organizations — i.e. the credentials of the privileged asset accounts (e.g. `root`, database admins) that the bastion is meant to protect. The same missing-ownership flaw allows renewing/activating other users' tokens (`renewal`, `check`).

## GitHub Address

https://github.com/jumpserver/jumpserver

## Affected Version Range

v2.24.0 – v4.10.16 (latest). The unfiltered object lookup is present on the current release.

## CVSS 3.1

**Base score: 8.2 (High)**
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N`

Rationale: network-reachable, low complexity, needs a custom low-privilege role, no interaction; cross-user/cross-org disclosure of plaintext privileged credentials (Scope changed, high confidentiality); limited integrity (token renewal), no availability impact.

## Exploitation Conditions

- The attacker holds a custom system role granting `authentication.view_superconnectiontokensecret` (not super-admin, not the token owner).
- The attacker knows/obtains a victim ConnectionToken UUID (from logs, audit trails, session references, or enumeration). Note: JumpServer creates a super connection token in the normal course of connecting to an asset.

## Exploitation Steps

1. Authenticate as the low-priv attacker (web session or AccessKey).
2. `POST /api/v1/authentication/super-connection-token/secret/` with body `{"id":"<victim token uuid>"}`.
3. The 200 response's `account.secret` field contains the victim asset account's plaintext password / private key.

## SINK

`apps/authentication/api/connection_token.py` — object lookup without requester/org filter:
```python
def get_object(self):
    pk = ...
    # no queryset filtered by request.user / org — any token id is fetched
    return get_object_or_404(ConnectionToken, pk=pk)

def get_secret_detail(self, request, *args, **kwargs):
    token = self.get_object()                       # attacker-supplied id
    ... ConnectionTokenSecretSerializer(token) ...  # serializes account.secret (plaintext)
```
The account secret is exposed by `_ConnectionTokenAccountSerializer` (`apps/authentication/serializers/connect_token_secret.py`), which includes the decrypted `secret` field.

## SOURCE

The HTTP request body `id` (attacker-controlled ConnectionToken primary key), never validated against the requester's ownership. `SuperConnectionTokenViewSet.rbac_perms` gates only on `authentication.view_superconnectiontokensecret`.

## Call Stack

```
POST /api/v1/authentication/super-connection-token/secret/  {"id": "<victim token uuid>"}
  └─ SuperConnectionTokenViewSet.get_secret_detail()          apps/authentication/api/connection_token.py
       └─ self.get_object() → get_object_or_404(ConnectionToken, pk=pk)   (no user/org filter)
            └─ ConnectionToken.get_typed_connection_token(token_id)
                 └─ ConnectionTokenSecretSerializer → _ConnectionTokenAccountSerializer  (secret field)
                      └─ HTTP 200 response includes account.secret (plaintext)
```

## Dynamic Verification (real instance)

Official `jumpserver/jms_all:v4.10.16`. Attacker = a user holding ONLY `authentication.view_superconnectiontokensecret` (verified `is_superuser=False`, not the token owner, does not hold `view_superconnectiontoken`), via AccessKey:

```
POST /api/v1/authentication/super-connection-token/secret/  {"id":"<victim token uuid>"}
  -> HTTP 200
  -> account.secret = VICTIM_PLAINTEXT_SECRET_3908d074      <-- another user's plaintext credential
```
Negative control confirming the requester-side check is absent: when the token owner (not the attacker) lacked asset permission, the API returned 403 naming the **owner** — proving the check is always against the token owner, never the requester.

## PoC

`poc_07_superconnectiontoken_idor.py` (standalone; AccessKey auth; needs a victim token UUID).

## Suggested Fix

1. In `SuperConnectionTokenViewSet`, filter the object lookup by the requesting user (and organization) — a user must only be able to read secrets of tokens they own, or the endpoint must require true super-admin.
2. Do not gate plaintext-secret disclosure on a single fine-grained permission that can be delegated; require ownership + an explicit elevated permission, and audit every access.
