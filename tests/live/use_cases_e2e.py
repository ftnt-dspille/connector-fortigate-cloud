"""
End-to-end proof for the use-case playbook collection "Sample - FortiGate Cloud - <version>".

Runs the playbooks on a live FortiSOAR whose connector configuration points at a FortiGate
Cloud account, then checks each run's summary against what the cloud account and the device
actually report. The device is discovered from the account (get_devices), so no serial is
stored in this file.

A case passes when the run ended in a state the playbook is designed for and the summary
says what the account shows. Runs ending "finished with error" are expected when a step
failed and the playbook carried on (ignore_errors); the failing step is named in the check.
Every object the run creates (a CLI script, a block address/policy, a quarantine) is removed
at the end; the backup setting is reverted to the value it had before the run.

Usage:
    python tests/live/use_cases_e2e.py --fsr-alias <pyfsr registry alias> \
        [--config "Lab FortiGate Cloud (US)"] [--sn <serial>] \\
        [--only "Triage: Device Status and Policies,..."]

The device is used as-is: with the tunnel up the block, quarantine and backup cases take the
positive path; with the tunnel down they prove the error branches.
"""
import argparse
import os
import sys
import time
import warnings

warnings.filterwarnings("ignore")
from pyfsr.instances import InstanceRegistry  # noqa: E402

COLLECTION_PREFIX = "Sample - FortiGate Cloud"
CONNECTOR = "fortigate-cloud"
TEST_IP = "192.0.2.10"          # TEST-NET-1, never routed
E2E_SCRIPT = "soar-e2e-status"


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)


def text_of(steps):
    out = []
    for s in steps.values():
        res = s.get("result") if isinstance(s, dict) else None
        if isinstance(res, dict) and isinstance(res.get("summary"), str):
            out.append(res["summary"])
    return "\n".join(out)


class Ctx:
    def __init__(self, a, fsr):
        self.a, self.fsr = a, fsr
        self.uuids = {}
        self.sn = None
        self.tunnel_up = None
        self.created_scripts = []
        self.cleanup_ips = []        # (kind, ip) to unblock / unquarantine
        self.backup_was_on = None

    def op(self, opname, **params):
        return self.fsr.connectors.execute(CONNECTOR, opname, config=self.a.config, params=params).data

    def run(self, name, **env):
        self.fsr.system_settings.set_playbook_debug_logging(True)
        r = self.fsr.playbooks.run_and_wait(playbook_uuid=self.uuids[name], env=env, timeout=self.a.timeout)
        e = self.fsr.playbooks.run_env(r.pk)
        steps = {k: {"status": v.status, "result": v.result} for k, v in (e.steps or {}).items()}
        return r, steps

    def step(self, steps, key):
        s = steps.get(key) or {}
        return s.get("status"), s.get("result")


def run_ok_or_expected_error(r, steps, expected_error_step):
    """Accept 'finished', or 'finished with error' only when the failing step is the expected ignored one."""
    if r.status == "finished":
        return
    failed = [k for k, v in steps.items() if "error" in str(v.get("status", "")).lower()]
    check(r.status == "finished with error" and failed and all(f == expected_error_step for f in failed),
          f"run {r.pk} ended {r.status}; failed steps {failed}")


# ---------------------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------------------

def c_triage(c):
    r, s = c.run("Triage: Device Status and Policies", sn=c.sn)
    t = text_of(s)
    check(r.status in ("finished", "finished with error"), f"run {r.pk} {r.status}")
    check(f"Triage of {c.sn}" in t and "Cloud record: found" in t, f"summary: {t[:300]}")
    expect = "answered" if c.tunnel_up else "no answer"
    check(expect in t, f"tunnel {'up' if c.tunnel_up else 'down'} but summary says: {t[:400]}")
    return "device found in account; status " + ("answered" if c.tunnel_up else "no answer (tunnel down)")


def c_audit(c):
    r, s = c.run("Audit: Fleet Backup and Connection Posture")
    check(r.status in ("finished", "finished with error"), f"run {r.pk} {r.status}")
    t = text_of(s)
    devs = c.op("get_devices") or []
    check(f"{len(devs)} FortiGate(s) in the account" in t, f"expected {len(devs)} devices: {t[:300]}")
    check(c.sn in t, f"device {c.sn} not in fleet summary: {t[:300]}")
    check("config auto backup" in t, f"no backup status in summary: {t[:300]}")
    return f"{len(devs)} device(s) listed with backup status"


def c_block(c):
    r, s = c.run("Contain: Block IP on FortiGate", sn=c.sn, ip=TEST_IP, comment="soar-e2e block")
    t = text_of(s)
    if c.tunnel_up:
        run_ok_or_expected_error(r, s, None)
        check("confirmed on device" in t or "already existed" in t, f"block not confirmed: {t[:400]}")
        c.cleanup_ips.append(("unblock", TEST_IP))
        return "block applied and read back on device"
    run_ok_or_expected_error(r, s, "Block IP")
    check("Block not applied" in t, f"tunnel down, expected error branch: {t[:300]}")
    return "tunnel down: block error branch taken, device not changed"


def c_quarantine(c):
    r, s = c.run("Contain: Quarantine IP on FortiGate", sn=c.sn, ip=TEST_IP, time_to_live="1 Hour")
    t = text_of(s)
    if c.tunnel_up:
        run_ok_or_expected_error(r, s, None)
        check("quarantined" in t, f"quarantine summary: {t[:300]}")
        c.cleanup_ips.append(("unquarantine", TEST_IP))
        return "IP quarantined and read back"
    run_ok_or_expected_error(r, s, "Quarantine")
    check("Quarantine not applied" in t, f"tunnel down, expected error branch: {t[:300]}")
    return "tunnel down: quarantine error branch taken"


def c_release(c):
    # The quarantine case runs first, so the IP is normally banned here: read it rather than assume.
    banned = c.tunnel_up and TEST_IP in str(c.op("list_banned_ips", sn=c.sn))
    r, s = c.run("Release: Clear False Positive IP", sn=c.sn, ip=TEST_IP)
    t = text_of(s)
    if c.tunnel_up:
        if banned:
            check("quarantine lifted" in t, f"IP was banned, expected the lift: {t[:300]}")
        else:
            check("nothing to lift" in t, f"IP not banned, expected no quarantine lift: {t[:300]}")
        check("no longer on the banned list" in t, f"verification: {t[:300]}")
        gone = TEST_IP not in str(c.op("list_banned_ips", sn=c.sn))
        check(gone, "IP still on the device's banned list after the release")
        done = "quarantine lifted" if banned else "IP not banned: nothing lifted"
        return done + ", banned list re-read clear"
    run_ok_or_expected_error(r, s, "Read Banned List")
    check("Nothing changed" in t, f"tunnel down, expected unreadable branch: {t[:300]}")
    return "tunnel down: banned list unreadable, nothing changed"


def c_backup(c):
    r, s = c.run("Backup: Enforce Config Auto Backup", sn=c.sn)
    t = text_of(s)
    check("Config auto backup" in t, f"backup summary: {t[:300]}")
    now = c.op("get_auto_backup_setting", sn=c.sn) or {}
    if c.backup_was_on:
        check("already ON" in t, f"device already ON, summary: {t[:300]}")
        return "already ON: no change"
    if now.get("enable") is True:
        run_ok_or_expected_error(r, s, None)
        check("Verification: the device now reports auto backup ON" in t, f"verification text: {t[:300]}")
        return "auto backup enabled and read back ON"
    # the device refused the change (tunnel down): the playbook must say so and change nothing
    run_ok_or_expected_error(r, s, "Enable Backup")
    check("Verification FAILED" in t, f"refused change not reported as failed: {t[:300]}")
    return "device refused the enable: playbook reported verification FAILED, state unchanged"


def c_diagnose_missing(c):
    r, s = c.run("Diagnose: Run CLI Script and Read Output", sn=c.sn, script_name="soar-e2e-no-such-script")
    t = text_of(s)
    check("No stored CLI script named" in t, f"expected missing-script branch: {t[:300]}")
    return "missing script reported, nothing run"


def c_diagnose_run(c):
    c.op("create_script", name=E2E_SCRIPT, script="get system status", description="soar e2e probe")
    c.created_scripts.append(E2E_SCRIPT)
    r, s = c.run("Diagnose: Run CLI Script and Read Output", sn=c.sn, script_name=E2E_SCRIPT)
    t = text_of(s)
    check("Script " + E2E_SCRIPT + " on " + c.sn in t or "did not return a result" in t,
          f"diagnose summary: {t[:300]}")
    return "script created, run and summarised: " + t.splitlines()[0][:120]


CASES = [
    ("Triage: Device Status and Policies", c_triage),
    ("Audit: Fleet Backup and Connection Posture", c_audit),
    ("Contain: Block IP on FortiGate", c_block),
    ("Contain: Quarantine IP on FortiGate", c_quarantine),
    ("Release: Clear False Positive IP", c_release),
    ("Backup: Enforce Config Auto Backup", c_backup),
    ("Diagnose: Run CLI Script and Read Output", c_diagnose_missing),
    ("Diagnose: Run CLI Script and Read Output (stored script)", c_diagnose_run),
]


def cleanup(c):
    for kind, ip in c.cleanup_ips:
        try:
            if kind == "unblock":
                c.op("unblock_ip", sn=c.sn, ip=ip)
            else:
                c.op("unquarantine_ip", sn=c.sn, ips=ip)
        except Exception as e:  # noqa: BLE001
            print(f"cleanup {kind} {ip}: {type(e).__name__}: {str(e)[:150]}")
    for name in c.created_scripts:
        try:
            scripts = c.op("list_scripts") or []
            for sc in scripts:
                if sc.get("name") == name:
                    c.op("delete_script", oid=sc["oid"])
        except Exception as e:  # noqa: BLE001
            print(f"cleanup script {name}: {type(e).__name__}: {str(e)[:150]}")
    if c.backup_was_on is False:
        now = c.op("get_auto_backup_setting", sn=c.sn) or {}
        if now.get("enable") is True:      # the run turned it on: put back the OFF state it found
            c.op("update_auto_backup_setting", sn=c.sn, enable=False)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--fsr-alias", required=True)
    p.add_argument("--config", default="Lab FortiGate Cloud (US)")
    p.add_argument("--only")
    p.add_argument("--sn", help="FortiGate serial to test (default: $FGC_TEST_SN, else the first)")
    p.add_argument("--timeout", type=int, default=240)
    a = p.parse_args()
    fsr = InstanceRegistry.load().client(a.fsr_alias)
    c = Ctx(a, fsr)
    cols = fsr.get("/api/3/workflow_collections", params={"name$like": f"{COLLECTION_PREFIX}%", "$limit": 10})
    newest = sorted(cols["hydra:member"], key=lambda x: x["name"])
    check(newest, "sample collection not installed")
    wfs = fsr.get("/api/3/workflows", params={"collection": newest[-1]["@id"], "$limit": 100,
                                              "$export": "false", "$fields": "name,uuid"})
    c.uuids = {w["name"]: w["uuid"] for w in wfs["hydra:member"]}
    devs = c.op("get_devices") or []
    check(devs, "no FortiGate in the FortiGate Cloud account")
    # An account can hold devices the API user may read but not change: name the one to test.
    want = a.sn or os.environ.get("FGC_TEST_SN")
    dev = next((d for d in devs if d.get("sn") == want), None) if want else devs[0]
    check(dev, f"device {want} is not in the FortiGate Cloud account")
    c.sn = dev["sn"]
    c.tunnel_up = bool(dev.get("tunnelAlive"))
    bk = c.op("get_auto_backup_setting", sn=c.sn)
    c.backup_was_on = bool(bk and bk.get("enable"))
    print(
        f"collection {newest[-1]['name']}: {len(c.uuids)} playbooks; device tunnel "
        f"{'up' if c.tunnel_up else 'down'}; backup before run {'ON' if c.backup_was_on else 'OFF'}",
        flush=True,
    )
    only = {x.strip() for x in a.only.split(",")} if a.only else None
    results = []
    try:
        for name, fn in CASES:
            key = name.replace(" (stored script)", "")
            if only and name not in only and key not in only:
                continue
            t0 = time.time()
            try:
                ev = fn(c)
                results.append((name, "PASS", f"{ev} [{time.time() - t0:.0f}s]"))
            except Exception as e:  # noqa: BLE001
                results.append((name, "FAIL", f"{type(e).__name__}: {e}"[:500]))
            print(f"{results[-1][1]:<5} {name}: {results[-1][2]}", flush=True)
    finally:
        cleanup(c)
        fsr.system_settings.set_playbook_debug_logging(False)
    fails = [r for r in results if r[1] == "FAIL"]
    print(f"\n{sum(r[1] == 'PASS' for r in results)} passed, {len(fails)} failed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
