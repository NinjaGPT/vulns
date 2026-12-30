# JumpServer — ansible-runner bwrap Sandbox Escape via `--dev-bind /dev` in an Official `privileged: true` Execution Container → Docker Host Root

## Summary

| Field | Value |
|-------|-------|
| Product | JumpServer (open-source PAM) + bundled ansible-runner + official installer |
| Vendor repository | https://github.com/jumpserver/jumpserver ; installer https://github.com/jumpserver/installer |
| Vulnerability type | CWE-269 (Improper Privilege Management) / container escape — the sandbox binds host block devices while the execution container runs privileged |
| Component | `ansible_runner/config/runner.py` (`--dev-bind /dev`) + `apps/ops/ansible/runner.py` (`PlaybookRunner`, `isolate=True`) + installer `compose/celery.yml` (`privileged: true`) |
| Affected versions | v4.10.16 (latest); the `--dev-bind /dev` behavior and the official `privileged:true` execution container are long-standing |
| Fixed version | Not fixed as of v4.10.16 |
| Privileges required | None additional beyond code execution inside the runner (provided by the `filter_plugins` bypass, reported separately) |
| Architecture | Linux **x86_64** (bwrap starts because `/lib64` exists; arm64 lacks `/lib64` and the runner's bwrap fails to start there) |
| Verification | Dynamically verified end-to-end on x86_64 (`jumpserver/jms_all:v4.10.16`, `--privileged`, Ubuntu 22.04): code in the bwrap sandbox mounted host block device `/dev/sda2` and wrote the host root fs; the recorded `machine-id` matched the host's `/etc/machine-id` exactly. |

## Vulnerability Description

JumpServer executes user playbooks via ansible-runner with process isolation (`PlaybookRunner`, `self.isolate = True` hardcoded). ansible-runner builds the bwrap command line with `--dev-bind /dev dev` (`ansible_runner/config/runner.py`), which binds the **entire `/dev` (writable)** into the sandbox. JumpServer's official deployments run the execution/celery container as **`privileged: true`** by default (`installer/compose/celery.yml`, swarm `docker-compose.yml`, all-in-one `--privileged=true`). In a privileged container, `/dev` exposes the **host's block devices** (`/dev/sda*`, `/dev/vda*`, `/dev/nvme*`) and `/dev/mem`.

Therefore attacker code running inside the sandbox (delivered via the `filter_plugins` keyword-scan bypass) can `mount` a host block device and read/write the entire host root filesystem, `/dev/mem`, or a writable `/proc/sys/kernel/core_pattern` — escaping the container to host context. bwrap provides essentially no isolation against a privileged container: the read-only binds of `/bin`,`/etc`,`/usr` are irrelevant once `/dev` block devices are writable.

## Impact

Full **host** compromise from within the JumpServer execution container: read/write any host file, plant host cron/ssh/systemd persistence, dump host memory. Chained with the runner code execution, a JumpServer user reaches root on the Docker host.

## GitHub Address

https://github.com/jumpserver/jumpserver ; https://github.com/jumpserver/installer

## Affected Version Range

v4.10.16 (latest). The `--dev-bind /dev` runner behavior and the official `privileged:true` execution container are long-standing and present on the current release. Effective on Linux x86_64.

## CVSS 3.1

**Base score: 9.3 (Critical)** *(from runner code-exec to host root)*
`CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H`

Rationale: reachable over the network via the runner code-exec primitive; `AC:H` reflects the x86_64/privileged-container preconditions; result is host-root (Scope changed, full C/I/A of the host and every container on it).

## Exploitation Conditions

- The execution (celery) container runs `privileged: true` — the official installer default.
- The host is Linux x86_64 (`/lib64` present, so ansible-runner's `--ro-bind /lib64` succeeds and bwrap starts).
- Code execution inside the runner (from the `filter_plugins` bypass).

## Exploitation Steps

1. Inside the bwrap sandbox (filter_plugin top-level code, root), enumerate `/dev` for host block devices (`ls /dev | grep -E 'sd|vd|nvme'`).
2. `mount <host block device> /mnt` — the host root filesystem is now mounted.
3. Read host secrets or write persistence (`/mnt/root/.ssh/authorized_keys`, `/mnt/etc/cron.d/x`), or write `/proc/sys/kernel/core_pattern` to a host-side handler.

## SINK

`ansible_runner/config/runner.py` (inside the container, `/opt/py3/lib/python*/site-packages/`), bwrap args:
```python
new_args.extend([
    '--die-with-parent', '--unshare-pid',
    '--dev-bind', '/dev', 'dev',        # <-- entire /dev bound WRITABLE; privileged container => host block devices
    '--proc', '/proc',
    '--ro-bind', '/lib64', '/lib64',    # <-- x86_64 has this path, so bwrap starts
    ...
])
```
Combined with `installer/compose/celery.yml`: `privileged: true`, and `apps/ops/ansible/runner.py` `PlaybookRunner` hardcoding `self.isolate = True`.

## SOURCE

Attacker code executing inside the sandbox (delivered by the `filter_plugins/*.py` keyword-scan bypass): it enumerates `/dev` and `mount`s a host block device.

## Call Stack

```
PlaybookRunner.run()  (isolate=True)                        apps/ops/ansible/runner.py
  └─ ansible_runner interface.run(process_isolation=True, executable='bwrap')
       └─ ansible_runner/config/runner.py assembles bwrap args    (--dev-bind /dev ; --ro-bind /lib64)
            └─ bwrap --dev-bind /dev … ansible-playbook
                 └─ filter_plugins/evil.py (sandbox, uid=0)
                      └─ mount /dev/sda2 /mnt → host root fs read/write   ← host escape
```

## Dynamic Verification (real instance)

x86_64 host (Ubuntu 22.04), official all-in-one image run `--privileged` (matching the installer `celery.yml: privileged: true`). Driving JumpServer's own `PlaybookRunner`:

```
=== filter (uid=0) inside the real bwrap sandbox ===
sandbox block devs: /dev/sda1 /dev/sda2
MOUNTED HOST DISK /dev/sda2 host-machine-id=e1983c511113445883016b091deb2dd3
--- host /etc/machine-id (ground truth) ---
e1983c511113445883016b091deb2dd3        <-- identical => real host reach, not the container fs
```

Confirmed present in the sandbox on x86_64: host block devices `/dev/sda,sda1,sda2` (privileged), `/dev/mem`, writable `/proc/sys/kernel/core_pattern`; `/lib64` present; `bubblewrap 0.11.0`.

## PoC

`poc_06_bwrap_privileged_escape.py` (product-path, x86_64-verified: drives JumpServer's own `PlaybookRunner` → real bwrap → host disk mount; writes a proof file to the host root fs and matches machine-id).

## Suggested Fix

1. **Do not run the execution/celery container as `privileged: true`.** Grant only the minimal capabilities required; if bwrap needs userns, use targeted settings rather than full privilege.
2. Do not bind the whole `/dev`; bind only the specific devices ansible needs (`/dev/null`, `/dev/urandom`, …). Never expose host block devices to the sandbox.
3. Treat bwrap as defense-in-depth only; it is not a security boundary against a privileged container. Combined with fixing the `filter_plugins` bypass, this closes the runner→host path.
