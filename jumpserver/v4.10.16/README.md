# JumpServer v4.10.16 — Verified Vulnerability Reports & PoCs  

Target: **JumpServer v4.10.16** (`github.com/jumpserver/jumpserver`, commit `ded38791c`), official image `jumpserver/jms_all:v4.10.16`, `--privileged` (installer default), x86_64.

Each vulnerability has one English report (`NN_*.md`) and one standalone Python PoC (`poc_NN_*.py`). Every report lists: principle, impact, GitHub URL, affected version range, CVSS 3.1 score+vector, exploitation conditions, exploitation steps, SINK/SOURCE code, call stack, and dynamic-verification evidence.

## PoC dependencies

```bash
pip install requests
pip install pycryptodomex     # poc_01 (RSA+AES web login)
pip install drf-httpsig       # poc_02/03/04/07/09/10/11 (AccessKey / HTTP-Signature auth)
pip install websocket-client  # poc_08 (LDAP WebSocket SSRF)
```

## Verified vulnerabilities (dynamically confirmed on the live instance)

| # | Report | Vulnerability | Auth level | CVSS 3.1 |
|---|--------|---------------|-----------|----------|
| 01 | `01_default_cred_reset_token_takeover.md` | Unauth super-admin takeover via reset-token leaked in the rejected-login flash page (default `admin`/`ChangeMe`) | **Unauthenticated** | 9.8 Critical |
| 02 | `02_orgadmin_to_systemadmin.md` | OrgAdmin → global SystemAdmin via role-scope override | Low (OrgAdmin) | 9.9 Critical |
| 03 | `03_job_name_path_traversal.md` | Job `name` path traversal escapes ANSIBLE_DIR | Low (default User) | 8.1 High |
| 04 | `04_attr_rules_hash_leak.md` | `attr_rules` ORM field-name injection → blind-read admin password hash | Low (Auditor) | 6.5 Medium |
| 05 | `05_filter_plugins_keyword_bypass.md` | `filter_plugins/*.py` bypasses `check_dangerous_keywords` → root code exec on runner | Low (`ops.job`)+cmd-exec | 8.8 High |
| 06 | `06_bwrap_privileged_escape.md` | ansible-runner bwrap `--dev-bind /dev` + privileged container → Docker host root | (from runner exec) | 9.3 Critical |
| 07 | `07_superconnectiontoken_idor.md` | SuperConnectionToken IDOR → cross-user plaintext credential leak | Low (`view_superconnectiontokensecret`) | 8.2 High |
| 08 | `08_ldap_websocket_ssrf.md` | LDAP test WebSocket SSRF gated only by `view_setting` | Low (`view_setting`) | 7.1 High |
| 09 | `09_automation_name_path_traversal.md` | Automation `name` path traversal escapes ANSIBLE_DIR | Low (automation add-perm) | 7.1 High |
| 10 | `10_account_username_enum.md` | Privileged account username enumeration via sessions endpoint | Low (`view_session`, no `view_account`) | 4.3 Medium |
| 11 | `11_ticket_asset_disclosure.md` | Asset name/address disclosure via ticket API | Low (`view_ticket`, no `view_asset`) | 4.3 Medium |
| 12 | `12_sqlserver_tsql_injection.md` | SQL Server change_secret Jinja2 T-SQL injection | Low (account mgmt) | 8.0 High |
| 13 | `13_secret_key_predictable_credential_decryption.md` | All credential encryption keyed on a predictably-generated SECRET_KEY | (ciphertext + predicted key) | 7.5 High |
| 14 | `14_sso_username_collision_binding.md` | OIDC/SAML2/CAS identity bound to a local account by username string only (conditional) | (control of trusted IdP) | 6.8 Medium |
| 15 | `15_dingtalk_bind_idor.md` | DingTalk QR bind-callback IDOR → account takeover (partially verified) | Low (auth'd + DingTalk acct) | 8.1 High |
| 16 | `16_oauth2_missing_state.md` | OAuth2 login flow missing `state` → login CSRF / session fixation (partially verified) | None + victim UI | 6.5 Medium |

### PoC ↔ report mapping (a few POCs share numbering)

| Report | PoC file(s) |
|--------|-------------|
| 01–13 | `poc_01`…`poc_13` (same number) |
| 14 (SSO collision) | `poc_14_saml_cas_username_collision.py`, `poc_15_oidc_username_collision.py` |
| 15 (DingTalk IDOR) | `poc_16_dingtalk_bind_idor.py` |
| 16 (OAuth2 no-state) | `poc_17_oauth2_missing_state.py` |

## Notable chains

- **Unauth → host root**: 01 (unauth admin takeover) → enable command execution → 05 (filter_plugins root exec) → 06 (bwrap escape). Precondition: default `ChangeMe` admin + command execution enabled + x86_64 privileged container.
- **OrgAdmin → host root**: 02 → 05 → 06.
- **Low-priv → host root**: 05 → 06 directly (command-execution-enabled deployment; verified with a non-superuser `User`-role account).

## Verification notes / preconditions (stated honestly per report)

- 01 requires the target to still use the public default admin password `ChangeMe`. Verified end-to-end, remote from an independent attacker host (`is_superuser=True`).
- 02, 03, 07, 09, 10, 11 verified via AccessKey (HTTP-Signature) auth with purpose-built low-priv test accounts; all escalation artifacts cleaned up.
- 05/06 require `SECURITY_COMMAND_EXECUTION` enabled (default off; common in production) and the official `privileged:true` x86_64 container. The keyword-scan bypass itself has no precondition.
- 08 verified end-to-end on the real ASGI runtime (server made a genuine outbound LDAP connection to an attacker listener); negative control confirmed the HTTP settings API 403s for the same user.
- 12 confirmed at the template/render-path level (Jinja2-concatenated unparameterized T-SQL); full runtime landing needs a live SQL Server asset.
- 13: the "known key → decrypt" half verified directly; the "key is predictable" half rests on the installer's confirmed `sha256(dmidecode system-uuid)[:48]` derivation.

 
