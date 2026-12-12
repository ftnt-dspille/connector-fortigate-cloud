#### 1.4.2

##### What's Changed

- Contain: Block IP and Triage read the policy names and count from the policy list's `results`. Block had reported a confirmed block as not found, and Triage counted the reply's fields as policies.
- **Cross-product use-case playbooks** in "Sample - FortiGate Cloud - 1.4.2":
  - Respond: Enrich Alert IP and Contain Across Fleet - scores the alert's IP with FortiGuard IOC and
    VirusTotal; when malicious, quarantines it for a set time on every FortiGate with a live cloud tunnel,
    reads each banned list back and comments the verdict and per-device result on the alert.
  - Respond: Isolate Endpoint and Quarantine on FortiGate - isolates the host in FortiEDR and quarantines its
    IP on the FortiGates, then reads both back. Release: Unisolate Endpoint and Lift Quarantine undoes both.
  - Change: Backup and Firmware Readiness with Change Approval - gathers readiness evidence, opens a
    ServiceNow change, waits for approval, turns config auto backup on and records the read-back.
  - Audit: Fleet Compliance Drift Report - offline devices, auto backup off, any-to-any accept policies and
    mixed FortiOS versions across the fleet; raises one alert and emails the report.
- **Job playbooks** so no one has to chain operations: Run CLI Commands and Get Output (temporary script,
  run, output, cleanup), Script Run History and Output, Create or Delete a Firewall Address (with
  read-back and duplicate guard), Schedule or Remove a Device Report, Add a FortiGate to FortiGate Cloud,
  and Where Is This IP on the FortiGate (route, ARP, sessions, banned; read-only). Every connector
  operation is now used by at least one sample playbook.
- **Update Auto Backup Setting** no longer fails with HTTP 500 when only some fields are given: FortiGate
  Cloud rejects a body without backupOption, alert and alertLang, so the connector now fills them the way
  the console does (current interval, alerts off, en_US). The backup playbooks now turn auto backup on.
- **Schedule or Remove a Device Report** picks the report by name from the built-in FortiGate Cloud
  reports (the API cannot list report configurations); a custom report still takes its id.
- Every sample playbook decision now renders a strict true or false, so a value that renders empty no
  longer fails the run.
- **Run CLI Script**: when FortiGate Cloud stores a run but fails to start it (HTTP 500), the error now names
  the runs it left Scheduled so they can be cancelled in the console.

#### 1.4.1

##### What's Changed

- **Operation output schemas**: every operation now declares an `output_schema`, so the
  playbook field picker can map response fields without a sample run. The schemas were
  derived from live FortiGate Cloud and FortiOS responses and the connector's own typed
  result models.
- **Sample use-case playbooks**: a playbook collection, "Sample - FortiGate Cloud - 1.4.1", ships in
  `playbooks/`. Each playbook chains several operations and ends with a summary an analyst can act on:
  Contain: Block IP on FortiGate (device check, block, policy read-back), Contain: Quarantine IP on
  FortiGate (quarantine for a set time, banned-list read-back), Release: Clear False Positive IP
  (lift quarantine and remove block policy only when the IP is listed, then verify), Backup: Enforce
  Config Auto Backup (enable only when off, then read back), Audit: Fleet Backup and Connection Posture
  (read-only fleet sweep), Triage: Device Status and Policies (read-only), and Diagnose: Run CLI Script
  and Read Output (runs a stored script only when it exists).

#### 1.4.0

##### What's Changed

- **CLI scripts**: new operations to store, list and delete CLI scripts in the
  FortiGate Cloud account (List CLI Scripts, Create CLI Script, Delete CLI
  Script).
- **Run a script and get its output**: Run CLI Script runs a stored script on
  one or more FortiGates immediately. By default it waits until each device
  finishes and returns the device's status and CLI output; with Wait For
  Results cleared it returns as soon as FortiGate Cloud accepts the run.
  Devices FortiGate Cloud reports as busy or invalid are listed in the result
  rather than raised; a serial number that is not in the account makes
  FortiGate Cloud reject the whole call, and the error names the serial. List CLI Script Runs and Get CLI Script Output read
  earlier runs back.
- **Firmware upgrade jobs**: List Firmware Upgrades reads the account's
  upgrade jobs. It is read-only; the connector does not start or change
  firmware upgrades.
- **Typed parameters and responses**: every operation's parameters are
  validated by pydantic models, and responses the orchestrations branch on are
  parsed into typed models, so a malformed vendor reply fails with a clear
  error instead of being read as empty. pydantic is now a dependency.
- **Fix**: Block IP read the new policy's id from the wrong place in the
  FortiGate Cloud reply and failed after creating the policy.

##### Notes

- The script, script-run and firmware-upgrade calls are served by FortiGate
  Cloud but are not part of its published API specification. Their request
  shapes were captured from the product and verified live, so they may change
  without notice.
- Run CLI Script executes real commands on the device. Run only scripts you
  trust.
- Provisioning a new FortiGate into FortiGate Cloud (and authorizing it) is
  not available through this API: FortiGate Cloud's provisioning calls need a
  signed-in browser session and are not reachable with the IAM API user. Use
  the FortiZTP connector to send a FortiGate to FortiGate Cloud and authorize
  it, then manage it with this connector.

#### 1.3.0

##### What's Changed

- **Region selection with a Custom override**: the configuration's Region is a
  select of the documented FortiGate Cloud endpoints — Global (default), US, EU
  and Japan — plus a Custom entry that requires the Server URL field, for
  accounts or environments reached through a host that is not one of the four
  published regions.
- **Token renewal via refresh_token**: the FortiCloud IAM endpoint issues a
  refresh token alongside every grant. The connector now renews an expired
  access token with a refresh grant — which carries no account password — and
  only falls back to a password grant when the refresh token is rejected. This
  keeps long playbook runs away from the invalid_grant lockout that repeated
  password grants can trigger.
- **A rejected token is dropped from the cache**: when FortiGate Cloud answers
  401 for a cached token, the connector discards it so the next operation
  re-authenticates instead of retrying the same dead token.

##### Notes

- Verified against the vendor's device and FortiOS-proxy API specifications:
  all ten documented device calls (devices, report schedules, config backup
  settings, management toggle) and the four FortiOS-proxy verbs are available
  as operations, and the base URL, auth grant and bearer-header shapes match
  the specification.
- FortiOS proxy operations require the device to be provisioned to FortiGate
  Cloud with management enabled and the management tunnel online; the
  Update Device Management operation toggles management on the device.

#### 1.2.0

##### What's Added

A second containment style alongside the policy flow: the FortiOS **Quarantine
Monitor** (runtime IP bans), exposed through FortiGate Cloud as three curated
operations:

- **Quarantine IP**: bans one or more IPv4 addresses in a single call. Each
  ban carries its own expiry (`1 Hour` … `1 Month`, a custom duration in
  seconds, or `Never`), touches no address objects or policies, and reverts on
  its own when it expires. Idempotent: already-banned addresses are reported,
  not re-banned.
- **Unquarantine IP**: releases bans; addresses that are not banned are
  reported as such instead of erroring.
- **List Banned IPs**: the current Quarantine Monitor entries, passed through
  verbatim (`ip_address`, `expiry`, `created`, `cause`).

Unlike Block IP / Unblock IP, a Quarantine IP that a playbook fails to clean
up cannot leave the device blocked permanently — the ban expires (and, unless
the device's banned-IP persistency is enabled, does not survive a reboot).

##### Notes

- The ban request is sent JSON-encoded with a form-urlencoded Content-Type —
  the wire shape proven live by the FortiGate v2 connector; the proxy's pass
  through of that shape is exercised by the live quarantine tests.
- The Quarantine Monitor maps to the FortiOS REST endpoints
  `monitor/user/banned/add_users`, `/select` and `/clear_users` (CLI:
  `diagnose user banned-ip`).

#### 1.1.0

##### What's Added

Seven curated operations that run FortiOS API calls on a cloud-managed FortiGate
through the FortiGate Cloud proxy, so playbooks no longer have to assemble
FortiOS paths themselves:

- **Get FortiGate System Status**: hostname, model, firmware, serial, VDOM and
  resource use of a managed FortiGate, retrieved through FortiGate Cloud.
- **List Firewall Addresses** and **List Firewall Policies**: the device's
  address objects and policies, in policy order, with limit/offset pagination.
- **Create Firewall Address** and **Delete Firewall Address**: manage address
  objects remotely; the IP accepts a single IPv4 address (a /32 object) or a
  CIDR network.
- **Block IP**: containment flow that creates (or reuses) an `FSR-BLOCK-<ip>`
  address object and a deny policy matching only that address, then moves the
  policy to the top of the policy order. Traffic to or from other hosts is not
  affected. Idempotent.
- **Unblock IP**: removes exactly the objects Block IP created, and keeps the
  address object if a policy the connector did not create still references it.
  Idempotent.

##### Notes

- The curated reads work on free FortiGate Cloud accounts. The writes, including
  Block IP and Unblock IP, require a paid FortiGate; an unentitled device
  answers `403 permission_deny` before the management tunnel is consulted.
- Block IP / Unblock IP only ever touch objects named `FSR-BLOCK-<ip>` (dots
  replaced with underscores). Unblock IP is safe to run at any time: objects
  that are already absent are reported, not treated as errors.
- FortiGate Cloud has been renamed FortiManagement Cloud. Hosts, API paths and
  the `fortigatecloud` client id are unchanged, and this connector keeps its
  `fortigate-cloud` name so existing deployments upgrade in place.

#### 1.0.0

##### What's Added

Initial release of the FortiGate Cloud connector, with 12 operations:

- **Devices**: Get Devices, Get Device, Add Device, Update Device Management.
- **Report schedules**: Get Report Schedules, Get Report Schedule, Add or Update Report Schedule, Delete Report Schedule.
- **Configuration backup**: Get Config Auto Backup Setting, Update Config Auto Backup Setting.
- **Call FortiOS API**: proxies a FortiOS API call to a managed FortiGate through FortiGate Cloud. The FortiGate must be deployed to FortiGate Cloud with configuration management enabled and its management tunnel online. Only the GET method is available on free FortiGate Cloud accounts; POST, PUT and DELETE require a paid FortiGate.
- **Generic API Call**: makes an arbitrary call to the FortiGate Cloud API, for endpoints the connector does not expose as a dedicated action.

##### Notes

- Authentication uses a FortiCloud IAM API user (API ID + password) with the `fortigatecloud` client ID. The IAM API user must be granted Admin permissions for FortiGate Cloud. Permissions are granted per-user, so an API user without the FortiGate Cloud Admin permission authenticates but is then rejected by the API.
- A device is only visible from the region it was provisioned into. Select the matching region, or override it with an explicit Server URL.
