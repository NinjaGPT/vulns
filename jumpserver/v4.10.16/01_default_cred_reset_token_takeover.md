# JumpServer — Unauthenticated Super-Admin Takeover via Password-Reset Token Leaked in the Rejected-Login Flash-Message Page

## Summary

| Field | Value |
|-------|-------|
| Product | JumpServer (open-source Privileged Access Management / bastion host) |
| Vendor repository | https://github.com/jumpserver/jumpserver |
| Vulnerability type | CWE-640 (Weak Password Recovery Mechanism) + CWE-1392 (Use of Default Credentials) + CWE-200 (Sensitive Information Exposure) |
| Component | `apps/authentication/mixins.py` (`_check_passwd_is_too_simple` / `_check_passwd_need_update` → `generate_reset_password_url_with_flash_msg`) |
| Affected versions | v2.6.0 through **v4.10.16** (latest at time of writing); logic unchanged on the current release |
| Fixed version | Not fixed as of v4.10.16 |
| Privileges required | None — a network attacker using the public vendor default password (`ChangeMe`) |
| Verification | Dynamically verified end-to-end on `jumpserver/jms_all:v4.10.16`: an unauthenticated attacker leaked the admin reset token, reset the password, and logged in as `is_superuser=True`. |

## Vulnerability Description

A default JumpServer install seeds the `admin` super-administrator with the public, hardcoded password `ChangeMe` (`apps/users/migrations/0001_initial.py`) and `need_update_password=True`. When a client logs in with `admin`/`ChangeMe`, password validation **succeeds**; the flow then reaches the post-authentication policy checks in `check_user_auth`. Because `ChangeMe` is on the simple-password denylist and `need_update_password` is set, `_check_passwd_is_too_simple` / `_check_passwd_need_update` raise a redirect error whose URL is built by `generate_reset_password_url_with_flash_msg`. That helper calls `user.generate_reset_token()` and embeds the resulting **valid, verification-free password-reset token** into a flash-message page returned to the client.

A request made with a merely *known default* password is therefore answered with a live, single-factor password-reset token for the admin account — no email/SMS delivery and no possession of the admin's inbox required. The attacker submits the token to `/core/auth/password/reset/`, sets a new password, and owns the super-administrator account.

## Impact

Complete takeover of the JumpServer super-administrator (`is_superuser=True`) by a network attacker with no prior access, on any install still using the default admin password. Control of the bastion means control of every managed asset, credential, session, and user — the keys to the entire protected network. Single-shot compromise, no chaining required.

## GitHub Address

https://github.com/jumpserver/jumpserver

## Affected Version Range

v2.6.0 – v4.10.16 (latest). The flash-message reset-token disclosure logic is present and unchanged on the current release.

## CVSS 3.1

**Base score: 9.8 (Critical)**
`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

Rationale: network-reachable, no privileges required (the default password is public vendor information), no user interaction; yields full super-administrator takeover (complete C/I/A loss). *(A scorer who models "operator kept the default password" as a required precondition of `PR:L` gets 8.8; this report treats the public default credential as attacker-known information → `PR:N`.)*

## Exploitation Conditions

- The target still uses the default `admin` password `ChangeMe` (the forced first-login change has not been completed).
- No other prerequisite — no session, no email access, no optional feature.

## Exploitation Steps

1. `GET /core/auth/login/` to obtain the `jms_public_key` cookie (per-session RSA public key) and the `jms_csrftoken` cookie.
2. `POST /core/auth/login/` with `username=admin` and the password encrypted in JumpServer's hybrid format `base64(RSA(aes_key)):base64(AES_ECB("ChangeMe"))`, plus the CSRF token. The server responds `302 → /core/common/flash-message/?code=<code>` instead of logging in.
3. `GET /core/common/flash-message/?code=<code>` — the page HTML contains `href="/core/auth/password/reset/?token=<RESET_TOKEN>"`. Scrape the token.
4. `POST /core/auth/password/reset/?token=<RESET_TOKEN>` with `new_password`/`confirm_password` set to the attacker's password.
5. Log in with `admin`/`<attacker password>` → full super-administrator session (`is_superuser=True`).

## SINK

`apps/authentication/mixins.py` — the rejected-login checks build and expose a reset URL containing a fresh reset token:
```python
def generate_reset_password_url_with_flash_msg(cls, user, message):
    reset_passwd_url = reverse('authentication:reset-password')
    query_str = urlencode({'token': user.generate_reset_token()})   # valid reset token
    reset_passwd_url = f'{reset_passwd_url}?{query_str}'
    message_data = {'title': ..., 'message': message, 'redirect_url': reset_passwd_url}
    # -> rendered into the client-visible flash-message page

def _check_passwd_is_too_simple(cls, user: User, password):
    if user.check_passwd_too_simple(password) or user.check_leak_password(password):
        url = cls.generate_reset_password_url_with_flash_msg(user, message=...)
        raise errors.PasswordTooSimple(url)      # 'ChangeMe' triggers this

def _check_passwd_need_update(cls, user: User):
    if user.check_need_update_password():
        url = cls.generate_reset_password_url_with_flash_msg(user, message=...)
        raise errors.PasswordNeedUpdate(url)     # need_update_password=True triggers this
```
Reset-token creation — `apps/users/models/user/_token.py`:
```python
def generate_reset_token(self):
    token = random_string(50)
    cache.set(self.CACHE_KEY_USER_RESET_PASSWORD_PREFIX.format(token),
              {"id": self.id, "email": self.email}, 3600)          # valid 1h, no code required
    return token
```

## SOURCE

The default credential that reaches the vulnerable branch — `apps/users/migrations/0001_initial.py`:
```python
admin = user_model.objects.create(
    username="admin", name="Administrator", role="Admin",
    password=make_password("ChangeMe"),        # public, hardcoded default
)
```
`ChangeMe` is on the simple-password denylist — `apps/users/models/user/_auth.py`:
```python
def check_passwd_too_simple(password):
    simple_passwords = ['admin', 'ChangeMe']
    if password in simple_passwords:
        ...
```

## Call Stack

```
POST /core/auth/login/  (admin / ChangeMe)                     [unauthenticated]
  └─ UserLoginView → AuthMixin.check_user_auth()               apps/authentication/mixins.py:633
       ├─ password validated OK  (check_password("ChangeMe") == True)
       └─ _check_passwd_is_too_simple(user, "ChangeMe")  → raise PasswordTooSimple(url)   mixins.py:647
            └─ generate_reset_password_url_with_flash_msg(user)                            mixins.py:410
                 └─ user.generate_reset_token()  → valid 1h reset token cached
       └─ 302 → /core/common/flash-message/?code=<code>
GET /core/common/flash-message/?code=<code>                    [unauthenticated]
  └─ flash page HTML exposes  /core/auth/password/reset/?token=<RESET_TOKEN>   ← token leak
POST /core/auth/password/reset/?token=<RESET_TOKEN>            [unauthenticated]
  └─ UserResetPasswordView.form_valid → user.reset_password(new_password)      ← admin takeover
```

## Dynamic Verification (real instance)

Official `jumpserver/jms_all:v4.10.16`, admin in its seeded default state (`ChangeMe`, `need_update_password=True`). Executed over real HTTP with the production RSA+AES login encryption:

```
[*] login admin/'ChangeMe' -> 302 /core/common/flash-message/?code=JdV8gBeCqtnL
[+] LEAKED admin password-reset token: 71ufbTnf9NCSx2JfAUAa4tx6fHiB6oHEotR7O9vbt7Pv47eOFb
[*] reset submit -> 302 /core/common/flash-message/?code=5TRddrslavtc
[+] TAKEOVER CONFIRMED: logged in as admin is_superuser=True
```

## PoC

`poc_01_default_cred_reset_token_takeover.py` (standalone; reproduces the production RSA+AES login format).

## Suggested Fix

1. Do not expose a usable password-reset token as the remediation path for a rejected login. Require the standard reset flow (code delivered to the user's registered email/SMS) before issuing a token.
2. For the "too simple / needs update" case, force the change **within the already-authenticated session**, not via a pre-issued reset token embedded in a client-visible page.
3. Block login for the seeded default password until it is changed, and generate a random admin password per install at setup instead of a shared hardcoded default.
