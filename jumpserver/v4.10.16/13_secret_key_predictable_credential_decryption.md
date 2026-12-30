# JumpServer — Managed-Credential Encryption Keyed Solely on a Predictably-Generated `SECRET_KEY`

## Summary

| Field | Value |
|-------|-------|
| Product | JumpServer (open-source PAM) + official installer |
| Vendor repository | https://github.com/jumpserver/jumpserver ; installer https://github.com/jumpserver/installer |
| Vulnerability type | CWE-321 (Use of Hard-coded / Predictable Cryptographic Key) + CWE-327 → CWE-522 (Insufficiently Protected Credentials) |
| Component | `apps/common/db/fields.py` (`EncryptTextField` / `EncryptMixin`) + `apps/common/db/utils.py` (`Encryptor`) + installer `scripts/gists/common.sh` (`random_str`) |
| Affected versions | present through **v4.10.16** (latest); installer key-generation long-standing |
| Fixed version | Not fixed as of v4.10.16 |
| Privileges required | None on JumpServer itself; requires the ciphertext + the (predictable) `SECRET_KEY` |
| Verification | Dynamically verified on `jumpserver/jms_all:v4.10.16`: an `Account.secret` ciphertext read directly from the DB was decrypted to plaintext using only `settings.SECRET_KEY`. Installer key derivation `SECRET_KEY=sha256(dmidecode system-uuid)[:48]` confirmed in `installer/scripts/gists/common.sh`. |

## Vulnerability Description

Every sensitive column JumpServer stores — asset/privileged account secrets (`Account.secret`), SSH private keys, access-key secrets, temp-token secrets, connection-token input secrets, vault fields — is an `EncryptTextField` whose encryption is keyed **solely** on `settings.SECRET_KEY`. Anyone who knows `SECRET_KEY` can decrypt all of these offline from a database dump, with no login and no vault.

`SECRET_KEY` is not necessarily a secure random value: the official installer's `random_str()` derives it as `sha256(dmidecode system-uuid)[:48]` when run as root with `dmidecode` present (the common case on bare-metal/VM deployments), falling back to `/dev/urandom` only if that fails. Where the system UUID is knowable or predictable (some cloud/VM environments, prior host access, leaked inventory), `SECRET_KEY` is predictable, so an attacker who additionally obtains any credential ciphertext (DB backup/read, or via the separately-reported `attr_rules` blind-read) recovers every managed credential in plaintext.

## Impact

Offline plaintext recovery of **all** managed credentials (asset passwords, SSH private keys, tokens) from a database dump, given a known/predicted `SECRET_KEY` — i.e. total compromise of the credentials the bastion exists to protect, without authenticating to JumpServer.

## GitHub Address

https://github.com/jumpserver/jumpserver ; https://github.com/jumpserver/installer

## Affected Version Range

Through v4.10.16 (latest). The single-key encryption design and the installer's deterministic key derivation are present on the current release.

## CVSS 3.1

**Base score: 7.5 (High)** *(crypto weakness; environment-dependent exploitation)*
`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`

Rationale: no JumpServer privileges required, but exploitation is conditional on obtaining the ciphertext **and** predicting/knowing `SECRET_KEY` (`AC:H`). When both hold, confidentiality impact is total (all managed credentials); no integrity/availability impact. Where `SECRET_KEY` is simply leaked (config/env/logs) alongside a DB backup, the same disclosure follows at lower complexity.

## Exploitation Conditions

- The attacker obtains any credential ciphertext (DB dump/backup, a DB read, or via the `attr_rules` blind-read primitive), **and**
- knows or predicts `SECRET_KEY` — feasible where the installer derived it from `dmidecode` system-uuid and that UUID is knowable, or where `SECRET_KEY` is leaked via config/env/logs.

## Exploitation Steps

1. Obtain a credential ciphertext (e.g. the `_secret` column of `accounts_account` from a DB dump).
2. Obtain/predict `SECRET_KEY` (e.g. `sha256(system-uuid)[:48]`, or from a leaked config).
3. Reproduce JumpServer's `Encryptor` (AES, keyed on `SECRET_KEY`) offline to decrypt the ciphertext to plaintext.

## SINK (encryption keyed on SECRET_KEY)

`apps/common/db/fields.py` + `apps/common/db/utils.py`:
```python
# EncryptMixin.from_db_value -> Encryptor(value).decrypt();  get_prep_value -> Encryptor(value).encrypt()
class Encryptor:
    def __init__(self, value):
        self.value = value
        self.secret_key = settings.SECRET_KEY[:32]     # key derived ONLY from SECRET_KEY
    def decrypt(self): return crypto.decrypt(self.value)   # AES keyed on SECRET_KEY
```
Affected columns (non-exhaustive): `apps/accounts/models/base.py` `Account.secret`; `apps/authentication/models/ssh_key.py` `private_key`; `apps/authentication/models/access_key.py` `secret`; `apps/authentication/models/temp_token.py` `secret`; `apps/authentication/models/connection_token.py` `input_secret` — all `EncryptTextField`.

## SOURCE (predictable key generation)

`installer/scripts/gists/common.sh` `random_str()`:
```bash
# preferred (root + dmidecode): deterministic
uuid=$(dmidecode -s system-uuid | sha256sum | awk '{print $1}' | head -c ${len})   # SECRET_KEY = sha256(system-uuid)[:48]
# fallback only if the above is short:
head -c200 < /dev/urandom | base64 | tr -dc A-Za-z0-9 | head -c ${len}
```

## Call Stack

```
(offline) DB ciphertext (Account._secret)  +  SECRET_KEY (predicted: sha256(dmidecode system-uuid)[:48])
  └─ reproduce Encryptor(value, key=SECRET_KEY).decrypt()   apps/common/db/utils.py / crypto.py
       └─ AES decrypt → plaintext credential (asset password / private key / token)
```

## Dynamic Verification

Official `jumpserver/jms_all:v4.10.16`: an `Account` was created with plaintext secret `SuperSecretDBPassword_2026!`; its `_secret` ciphertext was read directly from the database and decrypted to the original plaintext using only `settings.SECRET_KEY` (reproducing JumpServer's encryption scheme). The installer's `SECRET_KEY=sha256(dmidecode system-uuid)[:48]` derivation was confirmed in `installer/scripts/gists/common.sh`.

Honest scope: on this test instance `SECRET_KEY` was a random value passed at container start, so the "known key → decrypt" half was verified directly; the "key is predictable" half rests on the installer's documented `dmidecode` derivation (confirmed by source), not on predicting this instance's random key.

## PoC

`poc_13_secret_key_decrypt.py` — decrypts a ciphertext given a known `SECRET_KEY` (reproducing JumpServer's scheme); includes the `sha256(system-uuid)[:48]` key-derivation helper.

## Suggested Fix

1. Generate `SECRET_KEY` from a CSPRNG (`/dev/urandom`) unconditionally; never derive it from a system UUID or any low-entropy/knowable value.
2. Do not protect all stored credentials with a single application key derived from `SECRET_KEY`; use a dedicated key-management/vault with per-secret keys and rotation, and store the master key outside the application config.
