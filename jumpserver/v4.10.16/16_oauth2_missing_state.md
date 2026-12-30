# JumpServer — OAuth2 Client Login Flow Missing `state` Parameter (Login CSRF / Session Fixation)

## Summary

| Field | Value |
|-------|-------|
| Product | JumpServer (open-source Privileged Access Management / bastion host) |
| Vendor repository | https://github.com/jumpserver/jumpserver |
| Vulnerability type | CWE-352 (Cross-Site Request Forgery) — OAuth2 login flow without `state`, enabling login CSRF / session fixation |
| Component | `apps/authentication/backends/oauth2/views.py` (`OAuth2AuthRequestView` / `OAuth2AuthCallbackView`) |
| Affected versions | v2.25.0 (introduced 2022-08-04, commit `2099baaa`) through **v4.10.16** (latest) |
| Fixed version | Not fixed as of v4.10.16 |
| Privileges required | None (attacker uses their own OAuth2 identity); requires victim interaction |
| Verification | The callback's absence of a `state` gate is confirmed on the real route on `jumpserver/jms_all:v4.10.16` (a callback with `code` but no `state` still enters the authenticate path). The full CSRF chain needs a real OAuth2 IdP — PARTIALLY_VERIFIED. |

## Vulnerability Description

`OAuth2AuthRequestView.get()` builds the authorization request **without generating or storing a `state`**, and `OAuth2AuthCallbackView.get()` **does not read or validate `state`** on the callback. Without a `state` bound to the user's session, the OAuth2 login flow cannot detect a forged/cross-delivered authorization code. An attacker can obtain an authorization `code` for **their own** OAuth2 identity and deliver a callback link using it to a victim; the victim's browser completes the exchange and is logged into the **attacker's** account (login CSRF / session fixation), so subsequent sensitive actions the victim performs occur inside the attacker's account (or the attacker later accesses data the victim entered).

## Impact

Login CSRF / session fixation on the OAuth2 login flow: a victim is silently logged into an attacker-controlled account, enabling harvesting of victim-entered data or pre-staged phishing inside a trusted-looking session.

## GitHub Address

https://github.com/jumpserver/jumpserver

## Affected Version Range

v2.25.0 – v4.10.16 (latest). No `state` generation/validation is present on the current release.

## CVSS 3.1

**Base score: 6.5 (Medium)**
`CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:H/A:N`

Rationale: network-reachable; `AC:H` + `UI:R` reflect the need to lure the victim to complete a real third-party authorization and the dependence on the IdP flow; integrity impact from account/identity confusion; no direct confidentiality/availability loss.

## Exploitation Conditions

- The target has an OAuth2 authentication backend enabled.
- The victim is lured to a callback link carrying the attacker's authorization code and completes the flow.

## Exploitation Steps

1. Confirm the callback lacks a `state` gate: `GET /core/auth/oauth2/callback/?code=<x>` (no `state`) still enters `authenticate(code=...)` (no 400/state-mismatch rejection).
2. Full attack: the attacker obtains a valid authorization `code` for their own OAuth2 identity, then induces the victim's browser to hit `/core/auth/oauth2/callback/?code=<attacker code>`; the victim's session is bound to the attacker's identity.

## SINK

`apps/authentication/backends/oauth2/views.py` — the callback processes `code` with no `state` validation:
```python
class OAuth2AuthCallbackView(View):
    def get(self, request):
        # reads `code` from callback params; NO `state` read/compare
        user = authenticate(request=request, code=request.GET.get('code'))
        if user:
            auth.login(request, user)
```
And the request view never generates a `state`:
```python
class OAuth2AuthRequestView(View):
    def get(self, request):
        # builds the IdP authorize URL WITHOUT a state parameter
        ...
```

## SOURCE

The OAuth2 callback request parameters (`code`), with no companion `state` generated at request time or validated at callback time.

## Call Stack

```
GET /core/auth/oauth2/login/ → OAuth2AuthRequestView.get()   (no state generated)   apps/authentication/backends/oauth2/views.py
  → redirect to third-party IdP authorize
GET /core/auth/oauth2/callback/?code=...   (no state)        → OAuth2AuthCallbackView.get()   (no state validated)
  → authenticate(code=...) → OAuth2Backend.authenticate()    apps/authentication/backends/oauth2/backends.py
       → auth.login(request, user)
```

## Dynamic Verification

Official `jumpserver/jms_all:v4.10.16`. On the real route, the OAuth2 callback with a `code` and no `state` is not rejected for a missing/invalid `state` — the flow proceeds into `authenticate(code=...)`, confirming there is no CSRF `state` gate. The complete login-CSRF chain requires a real OAuth2 IdP to issue a usable `code` and a victim to complete the flow (external dependencies not stood up here), so this is **PARTIALLY_VERIFIED**: the missing-`state` defect and the unguarded callback are confirmed; the end-to-end victim-side takeover depends on a live IdP + victim interaction.

## PoC

`poc_17_oauth2_missing_state.py` (confirms the callback has no `state` gate on the real route; full CSRF needs a real IdP, noted in the script).

## Suggested Fix

1. Generate a cryptographically random `state`, store it in the session at authorization-request time, include it in the IdP authorize URL, and reject the callback unless the returned `state` matches the session value.
2. Bind the session to the flow (and consider PKCE) to prevent code cross-delivery / session fixation.
