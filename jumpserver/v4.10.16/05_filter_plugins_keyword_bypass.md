# JumpServer — Playbook `filter_plugins/*.py` Bypasses the `check_dangerous_keywords` Control → Root Code Execution on the Runner

## Summary

| Field | Value |
|-------|-------|
| Product | JumpServer (open-source Privileged Access Management / bastion host) |
| Vendor repository | https://github.com/jumpserver/jumpserver |
| Vulnerability type | CWE-693 (Protection Mechanism Failure) → CWE-94 (Code Injection) |
| Component | `apps/ops/models/playbook.py` (`check_dangerous_keywords`) |
| Affected versions | present through **v4.10.16** (latest) |
| Fixed version | Not fixed as of v4.10.16 |
| Privileges required | Low — a user with `ops.playbook` / `ops.job` (the built-in `User` role has these), on a deployment with command execution enabled |
| Verification | Dynamically verified on `jumpserver/jms_all:v4.10.16`: a playbook carrying `filter_plugins/evil.py` passed `check_dangerous_keywords()` (`[]`) and the filter's top-level Python executed as `uid=0` on the runner. |

## Vulnerability Description

JumpServer's `check_dangerous_keywords` (`apps/ops/models/playbook.py`) is the security control that blocks `connection:local`, `local_action`, `delegate_to:localhost`, and similar constructs to prevent a user-supplied playbook from executing on the controller (the runner process). However, it **only scans `.yml`/`.yaml` files**:

```python
if str(f).endswith('.yml') or str(f).endswith('.yaml'):
    lines = self.search_keywords(...)
```

Ansible automatically loads `filter_plugins/*.py` (as well as `library/*.py`, `lookup_plugins/*.py`) from the playbook directory and executes their **top-level Python** on the controller when a filter/lookup is evaluated. Because `.py` files are never scanned, the keyword-scan control is entirely bypassed: a user playbook that references a custom filter (e.g. `{{ x | pwn }}`) triggers loading of an attacker-authored `filter_plugins/evil.py`, whose module-level code runs as **root** in the JumpServer runner process.

## Impact

Attacker-controlled code execution as root inside the JumpServer runner/execution container — reading any file the process can access (source, configs, credentials), reaching internal services (Redis/DB), and (combined with the privileged-container sandbox escape, reported separately) full host compromise.

## GitHub Address

https://github.com/jumpserver/jumpserver

## Affected Version Range

Through v4.10.16 (latest). The `.yml`-only scan logic is present on the current release.

## CVSS 3.1

**Base score: 8.8 (High)**
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H`

Rationale: network-reachable, low complexity, requires a low-privilege authenticated user with `ops.job`/`ops.playbook` (`PR:L`), no interaction; yields root code execution in the runner, crossing the user↔controller trust boundary (Scope changed) with full C/I/A. (Executing the job additionally requires the admin-toggled `SECURITY_COMMAND_EXECUTION`; the keyword-scan *bypass itself* has no precondition — `.py` is simply never scanned.)

## Exploitation Conditions

- A user holding `ops.playbook` / `ops.job` (the built-in `User` role has both).
- `SECURITY_COMMAND_EXECUTION=True` to actually create/run the playbook job (default off; commonly enabled in production for batch ops). The keyword-scan bypass has no precondition.

## Exploitation Steps

1. Build a playbook zip: `main.yml` (no dangerous keywords, references a custom filter `{{ x | pwn }}`) + `filter_plugins/evil.py` (attacker Python at module top level).
2. `POST /api/v1/ops/playbooks/` (multipart) to upload → `check_dangerous_keywords()` returns `[]` (passes; `.py` not scanned).
3. `POST /api/v1/ops/jobs/` (type=playbook, `run_after_save=True`) to execute → Ansible loads `filter_plugins/evil.py`; its top-level code runs as root on the runner.

## SINK

`apps/ops/models/playbook.py` — the scan skips `.py`, so the filter's top-level code is never inspected and later executes:
```python
def check_dangerous_keywords(self):
    result = []
    for root, dirs, files in os.walk(self.work_dir):
        for f in files:
            if str(f).endswith('.yml') or str(f).endswith('.yaml'):   # <-- only .yml/.yaml
                lines = self.search_keywords(os.path.join(root, f))    #     .py never scanned
                ...
    return result
```
The actual execution sink is Ansible loading `filter_plugins/evil.py` and running its module-level code during template evaluation.

## SOURCE

The user-uploaded playbook zip (`POST /api/v1/ops/playbooks/`, `path` file field). The content of `filter_plugins/evil.py` is fully attacker-controlled. The keyword scan is invoked at job start in `apps/ops/models/job.py` (`check_danger_keywords` → `playbook.check_dangerous_keywords()`), which raises only if the result is non-empty — and it is always empty for `.py` payloads.

## Call Stack

```
POST /api/v1/ops/playbooks/  (multipart zip: main.yml + filter_plugins/evil.py)
  └─ PlaybookViewSet.perform_create() → unzip to work_dir            apps/ops/api/playbook.py
POST /api/v1/ops/jobs/  (type=playbook, run_after_save=True)         (gated by SECURITY_COMMAND_EXECUTION)
  └─ JobExecution.before_start() → check_danger_keywords()           apps/ops/models/job.py
       └─ playbook.check_dangerous_keywords() == []                  apps/ops/models/playbook.py  (.py not scanned)
  └─ PlaybookRunner.run() → ansible-playbook                         apps/ops/ansible/runner.py
       └─ template eval {{ x | pwn }} → load filter_plugins/evil.py
            └─ evil.py top-level code executes (uid=0, runner)        ← RCE
```

## Dynamic Verification (real instance)

Official `jumpserver/jms_all:v4.10.16`. A playbook with `filter_plugins/evil.py` was uploaded via the API by a low-privilege user; `check_dangerous_keywords()` returned `[]`, and during execution the filter's top-level code ran as `uid=0(root)` on the runner (reading `/etc/passwd`, JumpServer config, reaching Redis). See the combined chain PoC and evidence in `poc_05_filter_plugins_keyword_bypass.py`.

## PoC

`poc_05_filter_plugins_keyword_bypass.py` (standalone; uploads the malicious playbook and confirms the keyword scan passes + filter runs as root).

## Suggested Fix

1. Have `check_dangerous_keywords` scan **all** executable content under the playbook directory — `.py` in `filter_plugins/`, `library/`, `lookup_plugins/`, `action_plugins/`, etc. — not just `.yml`/`.yaml`.
2. Better: forbid user-uploaded playbooks from shipping plugin/module directories entirely, or execute them under a restricted Ansible config that disallows local plugin loading.
