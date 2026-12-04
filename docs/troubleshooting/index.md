---
title: Troubleshooting codes
section: troubleshooting
order: 100
version: "1.0"
updated: 2026-11-20
summary: Every Governed Code error code (GC-<AREA>-<NNNN>) by area, with its cause, impact, fix and how to verify it.
---

# Troubleshooting codes

Quditmind Governed Code · status: Production-ready

> Generated from the Governed Code error catalogue (`backend/internal/platform/diag`) by `make docs-errors`. Do not edit by hand; change the catalogue and regenerate.

Every error Governed Code reports carries a code of the form `GC-<AREA>-<NNNN>` and a request ID. API errors return them in `error.error_code` and `error.request_id` (see the API reference, "Errors"); the server log lines of the same error carry `error_code` and `request_id`. Search for the code below, or open **Help → Troubleshooting centre**.

| Area | Page | Codes |
|---|---|---|
| `PLAT` | [Platform](plat.md) | 32 |
| `AUTH` | [Authentication and access](auth.md) | 19 |
| `CONN` | [Connections](conn.md) | 62 |
| `SYNC` | [Synchronisation](sync.md) | 7 |
| `ONB` | [Onboarding and imports](onb.md) | 18 |
| `DISC` | [Discovery](disc.md) | 7 |
| `GRAPH` | [CodeGraph](graph.md) | 5 |
| `TM` | [Threat modelling](tm.md) | 14 |
| `REA` | [Reverse engineering](rea.md) | 17 |
| `SCAN` | [Scanning](scan.md) | 11 |
| `WORK` | [Workers](work.md) | 10 |
| `AI` | [AI](ai.md) | 21 |
| `GATE` | [Security gates](gate.md) | 10 |
| `REM` | [Remediation](rem.md) | 12 |
| `REP` | [Reporting](rep.md) | 5 |
| `MON` | [Monitoring](mon.md) | 8 |

Areas without codes yet: . Their modules are planned; codes are added with them.

## Confirmed and probable causes

A cause is **confirmed** when the check that raised the error proves it (for example a rejected API token). Otherwise Governed Code lists **probable causes**, most likely first; work through them in order. **Troubleshoot with AI** is offered for codes marked "AI help: offered"; it sends only the code, the redacted message and non-secret context, and the catalogue steps below always remain available.
