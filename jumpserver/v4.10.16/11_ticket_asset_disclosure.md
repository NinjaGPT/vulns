# JumpServer — Broken Authorization: Asset Name/Address Disclosure via the Ticket API to a User Without `assets.view_asset`

## Summary

| Field | Value |
|-------|-------|
| Product | JumpServer (open-source Privileged Access Management / bastion host) |
| Vendor repository | https://github.com/jumpserver/jumpserver |
| Vulnerability type | CWE-863 (Incorrect Authorization) / CWE-200 (Sensitive Information Exposure) |
| Component | `apps/tickets/api` (apply-command / apply-asset ticket serializers expose the referenced asset name+address without an asset-view check) |
| Affected versions | present through **v4.10.16** (latest) |
| Fixed version | Not fixed as of v4.10.16 |
| Privileges required | Low — a user with only `tickets.view_ticket` (no `assets.view_asset`), related to the ticket as applicant/approver |
| Verification | Dynamically verified on `jumpserver/jms_all:v4.10.16`: an attacker holding only `tickets.view_ticket` (403 on `/api/v1/assets/assets/`) read the referenced asset `SECRET-DB-SERVER(10.66.66.66)` — name + internal address — from the apply-command-ticket record. |

## Vulnerability Description

The ticket API exposes the referenced asset's identity (name and internal IP/address) in the ticket record, gated only by `tickets.view_ticket`. A user related to a ticket (as applicant or approver) who does **not** hold `assets.view_asset` — and who is correctly denied the asset inventory (`GET /api/v1/assets/assets/` → 403) — can still read the exact name and internal address of the asset referenced by the ticket. The ticket serializer does not filter or redact the asset identity based on the requester's asset-view permission.

## Impact

Disclosure of asset names and internal network addresses (topology) to users who are authorized to view tickets but not the asset inventory. This provides internal-network reconnaissance / targeting data for lateral movement against the assets the bastion protects.

## GitHub Address

https://github.com/jumpserver/jumpserver

## Affected Version Range

Through v4.10.16 (latest).

## CVSS 3.1

**Base score: 4.3 (Medium)**
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`

Rationale: network-reachable, low complexity, low-privilege authenticated user (`PR:L`), no interaction; limited confidentiality impact (asset name + internal address), no integrity/availability impact.

## Exploitation Conditions

- The attacker holds `tickets.view_ticket` but not `assets.view_asset`, and is related to a ticket (applicant/approver) that references the target asset.

## Exploitation Steps

1. Authenticate as the low-priv user (web session or AccessKey).
2. Confirm the asset API is blocked: `GET /api/v1/assets/assets/` → 403.
3. `GET /api/v1/tickets/apply-command-tickets/<ticket uuid>/` → 200; the record exposes the referenced asset's name and internal address (e.g. `apply_run_asset: "SECRET-DB-SERVER(10.66.66.66)"`).

## SINK

`apps/tickets/api` — the apply-command/apply-asset ticket serializer includes the referenced asset's name+address (e.g. `apply_run_asset`), returned to any user with `tickets.view_ticket`, with no per-requester asset-view filter.

## SOURCE

The ticket record fields referencing the asset (`apply_run_asset` / asset meta), reachable via `GET /api/v1/tickets/apply-command-tickets/<id>/` with only `tickets.view_ticket`.

## Call Stack

```
GET /api/v1/tickets/apply-command-tickets/<id>/    (attacker holds tickets.view_ticket, NOT assets.view_asset)
  └─ ApplyCommandTicketViewSet.retrieve()          apps/tickets/api
       └─ ticket serializer (exposes apply_run_asset = "<name>(<internal address>)")  → HTTP 200 leak
CONTROL: GET /api/v1/assets/assets/  -> 403 permission_denied  (same user)
```

## Dynamic Verification (real instance)

Official `jumpserver/jms_all:v4.10.16`. Setup (as admin): asset `SECRET-DB-SERVER` address `10.66.66.66`; an ApplyCommandTicket referencing it; attacker `ticketleak` with a custom org role granting ONLY `tickets.view_ticket`, related to the ticket. Attacker via AccessKey:

```
WHOAMI: GET /api/v1/users/profile/ -> username=ticketleak, is_superuser=False   (has assets.view_asset: False)
CONTROL: GET /api/v1/assets/assets/ -> 403 permission_denied
LEAK:    GET /api/v1/tickets/apply-command-tickets/7f8ed14e-.../ -> 200
  apply_run_asset = "SECRET-DB-SERVER(10.66.66.66)"     <-- asset name + internal address leaked
```

## PoC

`poc_11_ticket_asset_disclosure.py` (standalone; AccessKey auth).

## Suggested Fix

1. Redact or permission-filter the referenced asset name/address in ticket serializers based on the requester's `assets.view_asset` permission.
2. Return only the minimum identifiers a ticket viewer needs, and enforce consistent per-user authorization across ticket and asset endpoints.
