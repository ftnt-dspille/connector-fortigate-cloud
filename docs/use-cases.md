---
title: 'FortiGate Cloud connector: use-case playbooks and their proof runs'
category: connectors
status: reference
source: live-verified
topics:
- fortigate-cloud
- use-cases
- playbooks
- cli-scripts
- report-schedules
- firewall-address
- auto-backup
- quarantine
- fortiedr
- change-approval
summary: 'Every sample playbook in "Sample - FortiGate Cloud": what it chains, what to give it, and a
  screenshot of a real run with the summary it wrote, for both a working case and a refused one.'
---

# FortiGate Cloud connector: use-case playbooks and their proof runs

The connector ships the collection "Sample - FortiGate Cloud - <version>". Each playbook does one job end
to end, so nobody has to chain the operations themselves. Every playbook writes a plain-language
`summary` variable that says what it changed and what it read back.

The pictures below are real runs on a lab FortiSOAR against a lab FortiGate Cloud account. For each
run: the run graph with its status, then the step that wrote the summary, open on its OUTPUT tab. Runs
that are meant to refuse (a bad id, a missing input) show that too.

Serial numbers, a private address and the policy names in the pictures were replaced with examples.



## Job playbooks: the connector's own operations, chained

### Diagnose: Run CLI Commands and Get Output

Chains create_script, run_script, the run's output and delete_script. Give one or more serial numbers
and the CLI commands. The temporary script is always deleted, whatever happens.

FortiGate Cloud's public API refuses to start script runs (HTTP 500, the same request succeeds in the
console; see [api-notes.md](api-notes.md#cli-script-runs-and-cancels-http-500-on-the-public-api)). The
playbook reports that, names any run left Scheduled, and still removes its script.

Refused by FortiGate Cloud, script cleaned up:

![Run refused by FortiGate Cloud](img/cli-run-refused-run.png)
![Summary: the run did not start, the temporary script was deleted](img/cli-run-refused-summary.png)

Missing input, nothing run:

![Run with missing input, stopped at the input check](img/cli-missing-input-run.png)
![Missing input](img/cli-missing-input-summary.png)

### Diagnose: Script Run History and Output

Chains list_script_tasks and the output of each finished run. Give a serial number and optionally how
many runs.

![Run graph: history with CLI output](img/history-output-run.png)
![History with CLI output](img/history-output-summary.png)

![Run graph: a device with no finished runs](img/history-none-run.png)
![A device with no runs](img/history-none-summary.png)

### Objects: Create or Delete a Firewall Address

Chains list, create or delete, and a fresh list to confirm. Refuses to create a duplicate and says so
when there is nothing to delete.

![Run graph: address created and confirmed](img/address-create-run.png)
![Created and confirmed](img/address-create-summary.png)

![Run graph: duplicate refused](img/address-duplicate-run.png)
![Duplicate refused](img/address-duplicate-summary.png)

![Run graph: address deleted and confirmed gone](img/address-delete-run.png)
![Deleted and confirmed gone](img/address-delete-summary.png)

![Run graph: nothing to delete](img/address-delete-again-run.png)
![Nothing to delete](img/address-delete-again-summary.png)

### Reporting: Schedule or Remove a Device Report

Actions: list, add, remove. For add, pick one of the built-in FortiGate Cloud reports by name (a custom
report takes its configuration id) and the schedule; the playbook reads the new schedule back. Remove
takes a schedule id from list and confirms it is gone.

![Report added by name and read back](img/report-add-by-name-run.png)
![Summary of the add](img/report-add-by-name-summary.png)

![Run graph: listing the device's schedules](img/report-list-run.png)
![List of schedules](img/report-list-summary.png)

![Run graph: schedule removed](img/report-remove-run.png)
![Schedule removed and confirmed gone](img/report-remove-summary.png)

![Run graph: unknown report id rejected](img/report-bad-id-run.png)
![Unknown report id rejected](img/report-bad-id-summary.png)

![Run graph: unknown schedule id, nothing removed](img/report-remove-unknown-run.png)
![Unknown schedule id: nothing removed](img/report-remove-unknown-summary.png)

### Onboard: Add a FortiGate to FortiGate Cloud

Chains add_device, optionally update_device_management, then get_device. Give the serial number and the
FortiGate Cloud key from the device's registration.

![Run graph: onboarding with a wrong key](img/onboard-bad-key-run.png)
![A wrong key is rejected with FortiGate Cloud's reason](img/onboard-bad-key-summary.png)

### Investigate: Where Is This IP on the FortiGate

Read-only. Chains the device record, then through the FortiOS proxy: route lookup, ARP, live sessions and
the quarantine (banned) list.

![Run graph: investigating an IP](img/investigate-ip-run.png)
![Route, ARP, sessions and banned status for an IP](img/investigate-ip-summary.png)

## Single-product playbooks

### Backup: Enforce Config Auto Backup

Turns config auto backup on (per session, alert on failure) when it is off, and verifies it.

![Run graph: auto backup was off, turned on](img/backup-enable-run.png)
![Was off, turned on, verified](img/backup-enable-summary.png)

![Run graph: auto backup already on](img/backup-already-on-run.png)
![Already on, no change](img/backup-already-on-summary.png)

## Cross-product playbooks

### Respond: Enrich Alert IP and Contain Across Fleet

Uses FortiGuard IOC and VirusTotal. A malicious IP is quarantined for a set time on every FortiGate with
a live cloud tunnel and a paid subscription, and each banned list is read back. Read-only devices and
offline devices are listed, not touched.

![Run graph: malicious IP contained](img/contain-malicious-run.png)
![Malicious: contained and confirmed](img/contain-malicious-summary.png)

![Run graph: benign IP, nothing changed](img/contain-benign-run.png)
![Benign: nothing changed](img/contain-benign-summary.png)

### Respond: Isolate Endpoint and Quarantine on FortiGate / Release: Unisolate Endpoint and Lift Quarantine

Uses FortiEDR. Isolates the host and quarantines its IP on the FortiGates, then reads both back. The
release playbook undoes both.

![Run graph: endpoint isolated and quarantined](img/isolate-endpoint-run.png)
![Isolated and quarantined](img/isolate-endpoint-summary.png)

![Run graph: endpoint released](img/release-endpoint-run.png)
![Released](img/release-endpoint-summary.png)

### Change: Backup and Firmware Readiness with Change Approval

Gathers readiness evidence, optionally opens a ServiceNow change, waits for an approver, turns config
auto backup on and records the read-back.

![Approved: auto backup confirmed on](img/change-approved-run.png)
![Approved summary](img/change-approved-summary.png)

![Run graph: cancelled by the approver](img/change-cancelled-run.png)
![Cancelled by the approver: nothing changed](img/change-cancelled-summary.png)

### Audit: Fleet Compliance Drift Report

Read-only. Offline devices, auto backup off, any-to-any accept policies and mixed FortiOS versions
across the fleet; raises one alert and emails the report.

![Run graph: fleet audit](img/audit-fleet-run.png)
![Fleet findings](img/audit-fleet-summary.png)
