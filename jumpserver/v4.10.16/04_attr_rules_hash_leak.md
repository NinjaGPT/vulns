# JumpServer — `attr_rules` ORM Field-Name/Lookup Injection: Low-Privilege Blind Exfiltration of the Super-Admin Password Hash

## Summary

| Field | Value |
|-------|-------|
| Product | JumpServer (open-source Privileged Access Management / bastion host) |
| Vendor repository | https://github.com/jumpserver/jumpserver |
| Vulnerability type | CWE-89 (Improper Neutralization of Special Elements in an ORM query — field-name/lookup injection) + CWE-863 (Incorrect Authorization) → CWE-522 (Insufficiently Protected Credentials) |
| Component | `apps/common/drf/filters.py` (`AttrRulesFilterBackend`) + `apps/common/db/fields.py` (`RelatedManager._get_filter_attrs_qs`) |
| Affected endpoints | `/api/v1/users/users/`, `/api/v1/assets/assets/`, `/api/v1/accounts/accounts/` (all mount `AttrRulesFilterBackend`) |
| Affected versions | present through **v4.10.16** (latest) |
| Fixed version | Not fixed as of v4.10.16 |
| Privileges required | Low — a role holding `users.view_user` (built-in SystemAuditor/Auditor, or any custom role granting it). NOT the default lowest `User` role. |
| Verification | Dynamically verified on `jumpserver/jms_all:v4.10.16`: a non-superuser holding `users.view_user` recovered the `admin` PBKDF2 password hash character-by-character while the serializer never returns the password field. |

## Vulnerability Description

`AttrRulesFilterBackend.filter_queryset` base64+JSON-decodes the `attr_rules` query parameter and passes each rule's attacker-controlled `name` and `match` into `Q(**{f"{name}__{match}": value})` (via `RelatedManager._get_filter_attrs_qs`), then applies `queryset.filter(q)`. There is **no allowlist** on `name`, so it may be any model column (e.g. `password`) or a Django `__` relation traversal, and `match` may be `startswith`, `regex`, `contains`, etc.

Because the endpoint returns rows that match the filter, an attacker gets a **boolean oracle** over columns the serializer never exposes. By iterating `password__startswith` (or `password__regex`) prefixes against `username=admin`, the attacker recovers the admin PBKDF2 password hash character-by-character. The `UserSerializer` lists `password` as write-only and never returns it, but the filter reads it at the database level regardless.

## Impact

A low-privilege (auditor-level) user reads the super-administrator's password hash and other serializer-hidden columns. The PBKDF2-SHA256 (390000 iterations) hash is offline-crackable; against a weak or default admin password this yields full super-admin takeover. It also breaks the intended read-only confidentiality boundary of the Auditor role. (Encrypted columns — `AccessKey.secret`, `otp_secret_key`, `private_key` — return ciphertext and are not directly usable.)

## GitHub Address

https://github.com/jumpserver/jumpserver

## Affected Version Range

Through v4.10.16 (latest). The unfiltered `attr_rules` field-name injection is present on the current release.

## CVSS 3.1

**Base score: 6.5 (Medium)**
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N`

Rationale: network-reachable, low complexity, requires a low-privilege auditor role (`PR:L`), no interaction; reads credentials belonging to other principals across the authorization boundary (Scope changed, high confidentiality). No integrity/availability impact. *(If the recovered hash is cracked to reach super-admin, the effective end-to-end impact is higher, but that additional step depends on password strength and is not scored here.)*

## Exploitation Conditions

- The attacker holds a role granting `users.view_user` (SystemAuditor/Auditor built-in role, or a custom role). The default `User` role only has `match_user` and is rejected (403) on the list endpoint.

## Exploitation Steps

1. Authenticate as the auditor-level user (web session or AccessKey).
2. For each prefix, `GET /api/v1/users/users/?attr_rules=<base64 JSON>` where the JSON is `{"type":"attrs","attrs":[{"name":"username","match":"exact","value":"admin"},{"name":"password","match":"startswith","value":"<prefix>"}]}`.
3. A non-empty result set means the prefix is correct → extend it character-by-character to recover the full hash. (`match:"regex"` speeds this up.)

## SINK

`apps/common/db/fields.py` — `_get_filter_attrs_qs` builds a lookup from attacker-controlled `name`/`match`:
```python
name = attr.get('name'); val = attr.get('value'); match = attr.get('match', 'exact')
...
elif match in ("contains", "startswith", "endswith", "gte", "lte", "gt", "lt"):
    lookup = "{}__{}".format(name, match)          # attacker-controlled column + lookup
    q = Q(**{lookup: val})
elif match == 'regex':
    lookup = "{}__{}".format(name, match)
    q = Q(**{lookup: val})
...
filters.append(q)
```
Applied in `apps/common/drf/filters.py`:
```python
qs = RelatedManager.get_to_filter_qs(attr_rules, queryset.model)
for q in qs:
    queryset = queryset.filter(q)          # boolean oracle over hidden columns
```

## SOURCE

The `attr_rules` query parameter (base64 JSON, fully attacker-controlled) on `/api/v1/users/users/` (and assets/accounts). `UserViewSet` (`apps/users/api/user.py`) mounts `AttrRulesFilterBackend` in `extra_filter_backends`; list is gated only by `users.view_user`. `password` is `fields_write_only` in `apps/users/serializers/user.py` (never serialized in responses), yet reachable by the filter.

## Call Stack

```
GET /api/v1/users/users/?attr_rules=<base64 {name:password, match:startswith, value:<prefix>}>
  └─ UserViewSet (extra_filter_backends=[AttrRulesFilterBackend])   apps/users/api/user.py
       └─ AttrRulesFilterBackend.filter_queryset()                  apps/common/drf/filters.py
            └─ RelatedManager.get_to_filter_qs() → _get_filter_attrs_qs()  apps/common/db/fields.py
                 └─ Q(**{"password__startswith": prefix})
            └─ queryset.filter(q)   → row present/absent = boolean oracle over users_user.password
```

## Dynamic Verification (real instance)

Official `jumpserver/jms_all:v4.10.16`. Attacker = a non-superuser holding `users.view_user`, via AccessKey:

```
[*] acting as: <auditor>  is_superuser=False
[oracle] admin password startswith 'pbkdf2_sha256$390000$L8' -> HTTP 200, count=1  (True)
[oracle] admin password startswith 'pbkdf2_sha256$390000$ZZ' -> HTTP 200, count=0  (False)
=> iterating recovers the full admin hash: pbkdf2_sha256$390000$L8aloJcGDgfnsAMCfIDYdj$4zIuqM5KVQ0mbFMgfOR4Q2jjLCwQevlFaW2+5LgvQVE=
   (matches the DB value character-for-character; UserSerializer never returns `password`)
```

## PoC

`poc_04_attr_rules_hash_leak.py` (standalone; AccessKey auth; blind-extracts the hash via the startswith oracle).

## Suggested Fix

1. In `AttrRulesFilterBackend` / `_get_filter_attrs_qs`, enforce a strict allowlist of filterable field names per model; reject sensitive columns (`password`, `*_key`, `secret`, …) and arbitrary `__` relation traversal.
2. Validate `match` against a fixed set and validate `name` against the serializer's exposed fields, not arbitrary model columns.
