---
title: 'FortiGate Cloud API: behavior the vendor docs do not cover'
category: connectors
status: reference
source: live-verified
topics:
- fortigate-cloud
- forticloud
- api
- undocumented-api
- auto-backup
- cli-scripts
- report-schedules
summary: 'How the FortiGate Cloud public API (api.fortigate.forticloud.com/forticloudapi/v1, API token) differs
  from what the FortiGate Cloud console sends (/api/v2, console session), found by doing each action in the
  console and comparing the requests with the connector''s.'
---

# FortiGate Cloud API: behavior the vendor docs do not cover

Each finding below comes from doing the action in the FortiGate Cloud console, recording the request the
console sent, and sending the same request through the connector (public API, IAM API user token).

The console talks to `/api/v2/...` on the regional management host with the signed-in session. The
connector talks to `/forticloudapi/v1/...` with an API token. The bodies are mostly the same; the
behavior is not.

## Config auto backup: the body must be complete

| | Request | Result |
|---|---|---|
| Console | `POST /api/v2/devices/config/setting` `{"enable":true,"backupOption":"PERDAY","alert":false,"alertLang":"en_US","alertEmails":"","sns":["<sn>"]}` | 204, saved |
| Public API, full body | `PUT /devices/<sn>/configbackups/setting` with `enable`, `backupOption`, `alert`, `alertLang`, `alertEmails` | 200, read back matches |
| Public API, partial body | the same PUT with only `enable`, or `enable` + `backupOption`, or without `alert` or `alertLang` | **HTTP 500 internal_error** |

`backupOption`, `alert` and `alertLang` are all required, although the API documents them as optional.
`backupOption` values: `PERSESSION`, `PERDAY`, `PERWEEK`. A disabled device reads back
`{"enable": false, "backupOption": null}`.

The connector's Update Auto Backup Setting fills the fields left out the way the console does: the
device's current enable state and interval, alerts off, `en_US`.

The console shows "FortiManagement Cloud Standard subscription required" on the Revisions page, but the
setting saves without it. The earlier HTTP 500 was the partial body, not the subscription.

## CLI script runs and cancels: HTTP 500 on the public API

| | Request | Result |
|---|---|---|
| Console run | `POST /api/v2/tasks/script/schedule` `{"sns":["<sn>"],"immediate":true,"targetScript":{"oid":<oid>,"name":"<name>"}}` | 200 `{"successDevs":["<sn>"],"conflictDevs":[],"otherInvalidDevs":[]}`; the run succeeds and its output is readable |
| Public API run | `POST /tasks/script/schedule`, the identical body | **HTTP 500**; the run is stored as `SCHEDULED` and never starts |
| Console cancel | `PUT /api/v2/tasks/cancel` `{"taskOids":[<task oid>]}` | 200 |
| Public API cancel | `PUT /tasks/cancel`, the identical body | **HTTP 500** |

Same script, same device, same body, a minute apart. The connector's request is correct; the defect is
on the FortiGate Cloud side. Run CLI Script names any run the 500 left `SCHEDULED`; cancel those in the
console under CLI Scripts > Script Tasks.

Reading works on the public API: listing scripts and tasks (`GET /tasks/script`), and reading a finished
run's output.

## Report configurations: not listable on the public API

The console lists report configurations with
`GET /api/v2/report/unified/configs?folder=0&siteChooserType=FOLDER` and the scheduled reports with
`GET /api/v2/report/unified/schedules?folder=0&startIndex=0&endIndex=49`. Neither exists on the public API
(`/report/unified/configs` answers 404), and the console never shows a configuration's id.

The built-in reports have fixed ids (`defaultFlag: true`). The ones a device schedule can use
(`reportScope: FORTIGATE_DEVICE`):

| Id | Report |
|---|---|
| 2661494 | Summary Report |
| 2661495 | Web Activity Report |
| 2661496 | Cyber Threat Assessment Report |
| 2661497 | High Bandwidth Application Usage Report |
| 2661498 | 360 Degree Activities Report |
| 2661499 | FSBP Report |
| 2661500 | DNS Report |
| 2661501 | What is New Weekly Report |
| 2661502 | VPN Report |
| 2661503 | Admin and System Events Report |
| 10110859 | WIFI Report |
| 10110860 | User Top 500 Websites by Bandwidth Report |
| 10110861 | Top 20 Category and Websites Report |
| 10110862 | Top 20 Category and Websites (Bandwidth) Report |
| 10110863 | Top 20 Categories and Applications (Bandwidth) Report |
| 10110864 | Top 20 Categories and Applications (Session) Report |
| 10110865 | Top 500 Sessions by Bandwidth Report |
| 10110866 | Bandwidth and Applications Report |
| 10110867 | User Security Analysis Report |
| 10110868 | SaaS Application Usage Report |
| 10110869 | Detailed Application Usage and Risk |
| 10110870 | User Top 500 Websites by Session Report |
| 10110871 | Application Risk and Control Report |
| 10110872 | Security Analysis Report |
| 10110873 | Threat Report |
| 10110874 | User Detailed Browsing Report |
| 10110875 | Security Events and Incidents Summary Report |
| 10110877 | Cyber-Bullying Indicators Report |
| 10110878 | Self-Harm and Risk Indicators Report |
| 10110879 | ZTNA Report |

The Reporting playbook offers these by name. A custom report still needs its id; read it from the
console's own configs call.

## Report schedules: the add reply has no id

`POST /devices/<sn>/reportschedules` with `{"configOid":<id>,"scheduleType":"daily|weekly|monthly","emailFlag":false}`
answers with a JSON body `{"location": "<url>"}` whose URL ends in the new schedule's id; there is no
`oid`. Take the id from the end of `location`. A schedule the connector adds shows in the console's Scheduled Reports
list exactly as set (report, interval, device, vdom `root`).

## FortiOS proxy paths that work

Through `fos_api_call` (`/fgt/<sn>/api/v2/...`), on a FortiGate with a live cloud tunnel:
`monitor/router/lookup?destination=<ip>`, `monitor/network/arp`, `monitor/firewall/sessions`
(entries under `results.details`), `monitor/user/banned`. Writes through the proxy need a paid FortiGate
Cloud subscription on the device; a BASIC device answers 403 `permission_deny`.
