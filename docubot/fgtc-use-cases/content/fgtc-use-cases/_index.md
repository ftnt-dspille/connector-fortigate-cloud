---
title: "FortiGate Cloud connector use cases"
weight: 1
---

Proof runs of the FortiGate Cloud sample playbooks on the lab box: each run, then the step that wrote its summary.

<!-- step: fuc01-01-contain-malicious -->
## Respond: Enrich Alert IP and Contain Across Fleet (contain-malicious)

The alert IP scored malicious on FortiGuard and VirusTotal, so the playbook quarantined it for one hour on the reachable FortiGate and listed the devices it could not reach.

![contain-malicious-run](contain-malicious-run.png?height=600px)
![contain-malicious-summary](contain-malicious-summary.png?height=600px)

<!-- step: fuc01-02-contain-benign -->
## Respond: Enrich Alert IP and Contain Across Fleet (contain-benign)

The same playbook on a benign IP scored below the thresholds, took the Report Benign branch, and changed no FortiGate.

![contain-benign-run](contain-benign-run.png?height=600px)
![contain-benign-summary](contain-benign-summary.png?height=600px)

<!-- step: fuc01-03-isolate-endpoint -->
## Respond: Isolate Endpoint and Quarantine on FortiGate (isolate-endpoint)

The playbook found the endpoint in FortiEDR, isolated it, and quarantined its FortiGate for one hour. The summary confirms both states and gives the undo step.

![isolate-endpoint-run](isolate-endpoint-run.png?height=600px)
![isolate-endpoint-summary](isolate-endpoint-summary.png?height=600px)

<!-- step: fuc01-04-release-endpoint -->
## Release: Unisolate Endpoint and Lift Quarantine (release-endpoint)

The release run reverses the isolation and lifts the FortiGate quarantine. The summary confirms the endpoint is no longer isolated and the quarantine is gone.

![release-endpoint-run](release-endpoint-run.png?height=600px)
![release-endpoint-summary](release-endpoint-summary.png?height=600px)

<!-- step: fuc01-05-change-approved -->
## Change: Backup and Firmware Readiness with Change Approval (change-approved)

The run read the FortiGate's auto backup setting, took a backup, and checked for pending firmware jobs. The summary reports the device ready for the 7.6.10 upgrade and says no change was opened yet.

![change-approved-run](change-approved-run.png?height=600px)
![change-approved-summary](change-approved-summary.png?height=600px)

<!-- step: fuc01-06-change-cancelled -->
## Change: Backup and Firmware Readiness with Change Approval (change-cancelled)

When the approver cancelled the change request, the playbook took the Report Cancelled branch and left the FortiGate unchanged.

![change-cancelled-run](change-cancelled-run.png?height=600px)
![change-cancelled-summary](change-cancelled-summary.png?height=600px)

<!-- step: fuc01-07-audit-fleet -->
## Audit: Fleet Compliance Drift Report (audit-fleet)

The audit lists the fleet, checks each reachable device for auto backup and risky policies, and raises an alert when findings exist. The summary counts devices, reachable devices and findings.

![audit-fleet-run](audit-fleet-run.png?height=600px)
![audit-fleet-summary](audit-fleet-summary.png?height=600px)

<!-- step: fuc01-08-backup-enable -->
## Backup: Enforce Config Auto Backup (backup-enable)

The device had auto backup off. The playbook turned it on, read the setting back, and confirmed it is now on.

![backup-enable-run](backup-enable-run.png?height=600px)
![backup-enable-summary](backup-enable-summary.png?height=600px)

<!-- step: fuc01-09-backup-already-on -->
## Backup: Enforce Config Auto Backup (backup-already-on)

The same playbook on a device that already had auto backup on skipped the enable step and reported that no change was made.

![backup-already-on-run](backup-already-on-run.png?height=600px)
![backup-already-on-summary](backup-already-on-summary.png?height=600px)

<!-- step: fuc01-10-cli-run-refused -->
## Diagnose: Run CLI Commands and Get Output (cli-run-refused)

FortiGate Cloud refused to run the temporary script. The run finished with an error, the summary names the cause, and the playbook deleted the temporary script.

![cli-run-refused-run](cli-run-refused-run.png?height=600px)
![cli-run-refused-summary](cli-run-refused-summary.png?height=600px)

<!-- step: fuc01-11-cli-missing-input -->
## Diagnose: Run CLI Commands and Get Output (cli-missing-input)

The run started without a serial number or a CLI command, so nothing ran. The Have Input decision sent it to Report Missing Input.

![cli-missing-input-run](cli-missing-input-run.png?height=600px)
![cli-missing-input-summary](cli-missing-input-summary.png?height=600px)

<!-- step: fuc01-12-history-output -->
## Diagnose: Script Run History and Output (history-output)

The playbook listed the device's finished script runs and read the output of the newest ones. The summary shows the output of the two newest runs.

![history-output-run](history-output-run.png?height=600px)
![history-output-summary](history-output-summary.png?height=600px)

<!-- step: fuc01-13-history-none -->
## Diagnose: Script Run History and Output (history-none)

On a device with no finished script runs, the playbook took the Report No Runs branch and reported that none were found.

![history-none-run](history-none-run.png?height=600px)
![history-none-summary](history-none-summary.png?height=600px)

<!-- step: fuc01-14-address-create -->
## Objects: Create or Delete a Firewall Address (address-create)

The run created a test firewall address and read it back to confirm it exists on the FortiGate.

![address-create-run](address-create-run.png?height=600px)
![address-create-summary](address-create-summary.png?height=600px)

<!-- step: fuc01-15-address-duplicate -->
## Objects: Create or Delete a Firewall Address (address-duplicate)

The run found the test address already present and did not create it again. The summary asks for another name or a delete first.

![address-duplicate-run](address-duplicate-run.png?height=600px)
![address-duplicate-summary](address-duplicate-summary.png?height=600px)

<!-- step: fuc01-16-address-delete -->
## Objects: Create or Delete a Firewall Address (address-delete)

The run deleted the test address and confirmed it is gone from the FortiGate.

![address-delete-run](address-delete-run.png?height=600px)
![address-delete-summary](address-delete-summary.png?height=600px)

<!-- step: fuc01-17-address-delete-again -->
## Objects: Create or Delete a Firewall Address (address-delete-again)

Deleting the address a second time found nothing to remove. The Report Absent step says so and changes nothing.

![address-delete-again-run](address-delete-again-run.png?height=600px)
![address-delete-again-summary](address-delete-again-summary.png?height=600px)

<!-- step: fuc01-18-report-add-by-name -->
## Reporting: Schedule or Remove a Device Report (report-add-by-name)

The run added a daily schedule for a named device report, read it back, and confirmed the schedule ID.

![report-add-by-name-run](report-add-by-name-run.png?height=600px)
![report-add-by-name-summary](report-add-by-name-summary.png?height=600px)

<!-- step: fuc01-19-report-list -->
## Reporting: Schedule or Remove a Device Report (report-list)

The run listed the device's report schedules, with the report name, frequency and VDOM for each.

![report-list-run](report-list-run.png?height=600px)
![report-list-summary](report-list-summary.png?height=600px)

<!-- step: fuc01-20-report-remove -->
## Reporting: Schedule or Remove a Device Report (report-remove)

The run removed a report schedule by ID and confirmed the schedule is gone.

![report-remove-run](report-remove-run.png?height=600px)
![report-remove-summary](report-remove-summary.png?height=600px)

<!-- step: fuc01-21-report-bad-id -->
## Reporting: Schedule or Remove a Device Report (report-bad-id)

FortiGate Cloud rejected the report ID, so no schedule was added. The run finished with an error and the summary explains how to find the right ID.

![report-bad-id-run](report-bad-id-run.png?height=600px)
![report-bad-id-summary](report-bad-id-summary.png?height=600px)

<!-- step: fuc01-22-report-remove-unknown -->
## Reporting: Schedule or Remove a Device Report (report-remove-unknown)

The schedule ID did not exist on the device. The run took the Report No Schedule branch and removed nothing.

![report-remove-unknown-run](report-remove-unknown-run.png?height=600px)
![report-remove-unknown-summary](report-remove-unknown-summary.png?height=600px)

<!-- step: fuc01-23-onboard-bad-key -->
## Onboard: Add a FortiGate to FortiGate Cloud (onboard-bad-key)

FortiGate Cloud rejected the onboarding key, so the FortiGate was not added. The run finished with an error and the summary lists the likely causes.

![onboard-bad-key-run](onboard-bad-key-run.png?height=600px)
![onboard-bad-key-summary](onboard-bad-key-summary.png?height=600px)

<!-- step: fuc01-24-investigate-ip -->
## Investigate: Where Is This IP on the FortiGate (investigate-ip)

The run looked up the IP on the FortiGate's routing table, ARP table and live sessions, and checked the banned list. The summary gives the route, the port, the MAC address, and whether the IP is banned.

![investigate-ip-run](investigate-ip-run.png?height=600px)
![investigate-ip-summary](investigate-ip-summary.png?height=600px)
