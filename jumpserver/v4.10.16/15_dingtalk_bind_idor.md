# JumpServer — DingTalk QR Bind-Callback IDOR → Account Takeover

## Summary

| Field | Value |
|-------|-------|
| Product | JumpServer (open-source Privileged Access Management / bastion host) |
| Vendor repository | https://github.com/jumpserver/jumpserver |
| Vulnerability type | CWE-639 (Authorization Bypass Through User-Controlled Key / IDOR) → account takeover |
| Component | `apps/authentication/views/dingtalk.py` (`DingTalkQRBindCallbackView`) |
| Affected versions | v2.10.0 (introduced 2021-03-24, commit `c16319ec`) through **v4.10.16** (latest) |
| Fixed version | Not fixed as of v4.10.16 |
| Privileges required | Low — any authenticated user + an attacker-controlled DingTalk account; DingTalk login enabled |
| Verification | IDOR path verified on the real route on `jumpserver/jms_all:v4.10.16` (the `user_id` path param is honored with no ownership check); the final binding step needs a genuine DingTalk `code` (external dependency) — PARTIALLY_VERIFIED. |

## Vulnerability Description

`DingTalkQRBindCallbackView.get()` validates only that the `state` matches the state stored in the *current* session; it does **not** verify that the `user_id` in the URL path (the account being bound) equals the currently-authenticated user. It fetches the target user directly by the attacker-supplied `user_id` (`get_object_or_none(User, id=user_id)`) and writes `user.dingtalk_id = <the DingTalk id resolved from the attacker's code>`. An authenticated attacker can therefore bind **their own** DingTalk identity to **any** victim account (including an admin's), then subsequently log in via DingTalk QR as that victim — a full account takeover.

## Impact

An authenticated low-privilege user takes over any other account (including administrators) by binding their DingTalk identity to the victim, with no victim interaction.

## GitHub Address

https://github.com/jumpserver/jumpserver

## Affected Version Range

v2.10.0 – v4.10.16 (latest). The unchecked `user_id` path parameter is present on the current release.

## CVSS 3.1

**Base score: 8.1 (High)**
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N`

Rationale: network-reachable, low complexity, needs a low-privilege session (`PR:L`), no victim interaction; complete takeover of any target account across the authorization boundary (Scope changed, high C/I); no availability impact.

## Exploitation Conditions

- DingTalk login/binding is enabled on the target.
- The attacker holds any authenticated account and controls a DingTalk account, and knows/guesses the victim `user_id`.

## Exploitation Steps

1. As the attacker, `GET /authentication/dingtalk/qr/bind/` to start the bind flow; scan with the attacker's DingTalk to obtain a genuine `code` and the session `state`.
2. `GET /authentication/dingtalk/qr/bind/<victim_user_id>/callback/?code=<attacker code>&state=<attacker session state>`.
3. The server does not check `user_id == request.user.id`, so it writes the attacker's DingTalk id onto the victim account.
4. The attacker logs in via `/authentication/dingtalk/qr/login/` with their DingTalk → authenticated as the victim.

## SINK

`apps/authentication/views/dingtalk.py` — writes the DingTalk id onto the attacker-chosen user:
```python
class DingTalkQRBindCallbackView(...):
    def get(self, request, user_id):
        # verify_state() only checks state == session state; NOT user_id ownership
        user = get_object_or_none(User, id=user_id)          # attacker-controlled user_id
        dingtalk_id = dingtalk.get_user_id_by_code(code)     # attacker's real DingTalk id
        user.dingtalk_id = dingtalk_id; user.save()          # binds attacker identity to victim
```

## SOURCE

The URL path parameter `user_id` (attacker-chosen target account), never validated against `request.user.id`.

## Call Stack

```
GET /authentication/dingtalk/qr/bind/<user_id>/callback/?code=...&state=...
  └─ DingTalkQRBindCallbackView.get()                       apps/authentication/views/dingtalk.py
       └─ verify_state()   (state == session state only; user_id ownership NOT checked)
       └─ get_object_or_none(User, id=user_id)               (arbitrary victim by URL param)
       └─ dingtalk.get_user_id_by_code(code)                 (attacker's DingTalk id)
       └─ user.dingtalk_id = ...; user.save()                ← binds attacker identity to victim
  (later) GET /authentication/dingtalk/qr/login/  → attacker authenticates as the victim
```

## Dynamic Verification

Official `jumpserver/jms_all:v4.10.16`. The IDOR path is confirmed on the real route: `DingTalkQRBindCallbackView` uses the `user_id` path parameter to fetch the target user with no `request.user.id` ownership check (unlike the WeCom/FeiShu/Lark bind callbacks, which use `request.user`). The final `dingtalk_id` write requires a genuine DingTalk `code` from DingTalk's API (an external dependency not stood up here), so the end-to-end takeover is **PARTIALLY_VERIFIED** — the missing-authorization defect and the code path are confirmed; the last hop depends on a real DingTalk account.

## PoC

`poc_16_dingtalk_bind_idor.py` (drives the IDOR callback path; the final binding needs a real DingTalk `code`, noted in the script).

## Suggested Fix

1. In `DingTalkQRBindCallbackView`, derive the account to bind from `request.user` (as the WeCom/FeiShu/Lark callbacks do), never from a client-supplied `user_id` path parameter.
2. Require a RELOGIN/confirmation step for identity binding, and reject binding to any account other than the authenticated user.
