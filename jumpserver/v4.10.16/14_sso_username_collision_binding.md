# JumpServer — SSO (OIDC / SAML2 / CAS) Identity Bound to a Local Account by Username String Only (No Stable Subject Binding)

## Summary

| Field | Value |
|-------|-------|
| Product | JumpServer (open-source Privileged Access Management / bastion host) |
| Vendor repository | https://github.com/jumpserver/jumpserver |
| Vulnerability type | CWE-287 (Improper Authentication) / CWE-289 (Authentication Bypass by Alternate Name) — SSO identity linked to a local account by mutable username, not by a stable subject id |
| Component | `apps/authentication/backends/oidc/backends.py` (`get_or_create_user_from_claims`); `apps/authentication/backends/saml2/backends.py` (`get_or_create_from_saml_data`); CAS via `apps/authentication/mixins.py` (`custom_get_or_create`) |
| Affected versions | CAS since v2.0.2; OIDC since v2.20.0; SAML2 same mechanism — through **v4.10.16** (latest) |
| Fixed version | Not fixed as of v4.10.16 |
| Privileges required | None on JumpServer, **but** requires control of / an assertion from the configured trusted IdP (see conditions) — this is a **conditional** issue, not an unauthenticated takeover in a standard deployment |
| Verification | The username-only binding is confirmed in source across OIDC/SAML2/CAS and was exercised end-to-end: an IdP assertion carrying `username=admin` logs the attacker into the existing local `admin`. (For OIDC, verified live against a mock IdP; for CAS, via a CAS-protocol mock server.) See "Honest scope" below. |

## Vulnerability Description

When a user authenticates via OIDC, SAML2, or CAS, JumpServer maps the IdP identity to a local account using **only the username string**, with no binding to a stable subject identifier (OIDC `sub`, SAML `NameID`):

```python
# OIDC — apps/authentication/backends/oidc/backends.py
user, created = get_user_model().objects.get_or_create(username=username, defaults=user_attrs)
# SAML2 — apps/authentication/backends/saml2/backends.py
user, created = get_user_model().objects.get_or_create(username=saml_user_data['username'], defaults=saml_user_data)
# CAS — apps/authentication/mixins.py custom_get_or_create(username=<IdP value>)
```

If a local account with that username already exists (including `admin`), an IdP assertion claiming `username=admin` resolves to the **existing local super-admin** and logs the attacker in as that account. `ONLY_ALLOW_AUTH_FROM_SOURCE` defaults `False`, so an SSO login is accepted for a `source=local` account, and `user_can_authenticate` checks only validity, not source.

## Impact

An attacker who can make the configured IdP assert `username=admin` (or any target local username) authenticates as that local account — full impersonation of the local super-admin, crossing the SSO trust boundary.

## GitHub Address

https://github.com/jumpserver/jumpserver

## Affected Version Range

CAS since v2.0.2, OIDC since v2.20.0, SAML2 same mechanism — through v4.10.16 (latest).

## CVSS 3.1

**Base score: 6.8 (Medium)**
`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N`

Rationale: network-reachable; `AC:H` reflects the prerequisite of controlling/compromising the trusted IdP (or an IdP that lets users self-set the username claim); once triggered, complete impersonation of any local account across the trust boundary (Scope changed, high C/I).

## Exploitation Conditions

- The deployment has OIDC/SAML2/CAS SSO enabled, **and**
- the attacker can control or compromise the configured IdP, **or** the IdP allows an end user to self-set the `username`/`preferred_username` claim sent to JumpServer, **and**
- a local account with the target username (e.g. `admin`) already exists.

> **Not an unauthenticated takeover in a standard deployment.** The attacker cannot make JumpServer's SSO endpoints point at their own IdP (that requires admin config). Where the IdP is a well-configured Keycloak, the default locks the username claim (users cannot self-set it), and OIDC HS256 token forgery / SAML2 XML-signature-wrapping do not bypass the hardened token/assertion validation. The realistic precondition is a compromised/misconfigured IdP or one that maps a user-editable attribute to the SP username.

## Exploitation Steps (CAS example)

1. The (attacker-controlled/compromised) IdP returns, for the `serviceValidate` of the attacker's ticket, `<cas:user>admin</cas:user>`.
2. JumpServer validates the ticket at the IdP and trusts the returned username.
3. `custom_get_or_create(username="admin")` resolves the existing local `admin`; `auth.login()` establishes an admin session.

(OIDC: the IdP returns an id_token with `preferred_username=admin`; SAML2: the assertion's `username` attribute is `admin`.)

## SINK

`apps/authentication/backends/saml2/backends.py`:
```python
user, created = get_user_model().objects.get_or_create(
    username=saml_user_data['username'], defaults=saml_user_data)   # binds by username string only, no NameID
```
`apps/authentication/backends/oidc/backends.py`:
```python
username = user_attrs.get('username')          # from claims[preferred_username]
user, created = get_user_model().objects.get_or_create(
    username=username, defaults=user_attrs)     # no sub binding
```

## SOURCE

The `username`/`preferred_username` value in the IdP assertion / CAS `serviceValidate` response (controlled by the IdP), mapped to the local account with no stable-subject cross-check. `ONLY_ALLOW_AUTH_FROM_SOURCE=False` (default) permits SSO login into `source=local` accounts.

## Call Stack (CAS)

```
GET /core/auth/cas/login/ → redirect to CAS IdP → user authenticates at IdP → callback with ticket
  └─ CASBackend.authenticate()
       └─ JumpServer requests IdP serviceValidate → trusts returned <cas:user>
            └─ custom_get_or_create(username=<IdP value>)   apps/authentication/mixins.py   → existing local admin
       └─ auth.login()   → admin session
(SAML2: Saml2AuthCallbackView.post → SAML2Backend.authenticate → get_or_create_from_saml_data;
 OIDC: OIDCAuthCodeBackend.authenticate → get_or_create_user_from_claims)
```

## Dynamic Verification

The username-only binding is confirmed in the current source for all three backends. It was exercised end-to-end:
- **OIDC**: against a mock IdP asserting `preferred_username=admin`, JumpServer logged in as the local `admin` (`is_superuser=True`).
- **CAS**: via a CAS-protocol mock IdP returning `<cas:user>admin</cas:user>`, the CAS backend resolved the local `admin` (protocol round-trip verified).

**Honest scope**: these verifications use an attacker-supplied IdP to model "an IdP that asserts `username=admin`". They confirm the JumpServer-side flaw (username-only binding, no source pinning). They do **not** demonstrate that a pure network attacker can, without controlling the trusted IdP, make a standard deployment accept such an assertion — hence the conditional framing and `AC:H`. OIDC HS256 forgery and SAML2 XSW were separately tested and rejected by the hardened validation.

## PoC

`poc_14_saml_cas_username_collision.py` (SAML2/CAS; includes a CAS-protocol mock IdP + real protocol round-trip). `poc_15_oidc_username_collision.py` (OIDC; mock IdP asserting `preferred_username=admin`).

## Suggested Fix

1. Bind SSO identities to the IdP stable subject (`sub` / `NameID`), not the mutable username. On first login store the subject; on subsequent logins match by subject and refuse to log into a pre-existing account whose stored subject differs (or which has no SSO binding).
2. Enable source pinning by default (`ONLY_ALLOW_AUTH_FROM_SOURCE`) / refuse SSO login into `source=local` accounts, especially super-admins.
3. Never auto-merge onto an existing privileged account from an SSO username claim without an explicit admin-approved binding.
