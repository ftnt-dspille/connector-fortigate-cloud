""" Copyright start
  Copyright (C) 2008 - 2026 Fortinet Inc.
  All rights reserved.
  FORTINET CONFIDENTIAL & FORTINET PROPRIETARY SOURCE CODE
  Copyright end """

from typing import Any

from .make_rest_api_call import MakeRestApiCall
from .models import (
    AddDeviceParams,
    AddReportScheduleParams,
    GetDevicesParams,
    ListFirmwareUpgradesParams,
    ReportScheduleParams,
    SnParams,
    UpdateAutoBackupParams,
    UpdateDeviceManagementParams,
    parse_params,
)


def _client(config: dict[str, Any]) -> MakeRestApiCall:
    return MakeRestApiCall(config=config)


def _body(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Request body from (wire key, value) pairs, leaving out unset values."""
    return {key: value for key, value in pairs if value not in (None, "")}


def get_devices(config: dict[str, Any], params: dict[str, Any]) -> Any:
    p = parse_params(GetDevicesParams, params)
    query = _body([("limit", p.limit), ("offset", p.offset), ("sort", p.sort)])
    return _client(config).make_request(endpoint="/devices", method="GET", params=query)


def get_device(config: dict[str, Any], params: dict[str, Any]) -> Any:
    p = parse_params(SnParams, params)
    return _client(config).make_request(endpoint="/devices/{0}".format(p.sn), method="GET")


def add_device(config: dict[str, Any], params: dict[str, Any]) -> Any:
    p = parse_params(AddDeviceParams, params)
    return _client(config).make_request(
        endpoint="/devices", method="POST", json_data={"deviceKey": p.device_key}
    )


def update_device_management(config: dict[str, Any], params: dict[str, Any]) -> Any:
    p = parse_params(UpdateDeviceManagementParams, params)
    data: dict[str, Any] = {"management": p.management}
    # Enabling management requires the FortiGate's own admin credentials;
    # disabling does not, so only forward them when they were supplied.
    data.update(_body([
        ("username", p.username),
        ("password", p.password),
        ("forcePasswordChange", p.force_password_change),
    ]))
    return _client(config).make_request(
        endpoint="/devices/{0}/management".format(p.sn), method="PUT", json_data=data
    )


def get_report_schedules(config: dict[str, Any], params: dict[str, Any]) -> Any:
    p = parse_params(SnParams, params)
    return _client(config).make_request(
        endpoint="/devices/{0}/reportschedules".format(p.sn), method="GET"
    )


def get_report_schedule(config: dict[str, Any], params: dict[str, Any]) -> Any:
    p = parse_params(ReportScheduleParams, params)
    return _client(config).make_request(
        endpoint="/devices/{0}/reportschedules/{1}".format(p.sn, p.oid), method="GET"
    )


def add_report_schedule(config: dict[str, Any], params: dict[str, Any]) -> Any:
    p = parse_params(AddReportScheduleParams, params)
    data: dict[str, Any] = {"configOid": p.config_oid}
    data.update(_body([
        ("oid", p.oid),
        ("scheduleType", p.schedule_type),
        ("vdom", p.vdom),
        ("email", p.email),
        ("emailFlag", p.email_flag),
    ]))
    return _client(config).make_request(
        endpoint="/devices/{0}/reportschedules".format(p.sn), method="POST", json_data=data
    )


def delete_report_schedule(config: dict[str, Any], params: dict[str, Any]) -> Any:
    p = parse_params(ReportScheduleParams, params)
    return _client(config).make_request(
        endpoint="/devices/{0}/reportschedules/{1}".format(p.sn, p.oid), method="DELETE"
    )


def get_auto_backup_setting(config: dict[str, Any], params: dict[str, Any]) -> Any:
    p = parse_params(SnParams, params)
    return _client(config).make_request(
        endpoint="/devices/{0}/configbackups/setting".format(p.sn), method="GET"
    )


def update_auto_backup_setting(config: dict[str, Any], params: dict[str, Any]) -> Any:
    """FortiGate Cloud answers HTTP 500 unless the body carries enable, backupOption, alert and
    alertLang together (its console always sends all of them). Values left out are filled the
    way the console fills them: the device's current enable state and interval, alerts off,
    alert language en_US."""
    p = parse_params(UpdateAutoBackupParams, params)
    fgc = _client(config)
    endpoint = "/devices/{0}/configbackups/setting".format(p.sn)
    current: dict[str, Any] = {}
    if p.enable is None or not p.backup_option:
        reply = fgc.make_request(endpoint=endpoint, method="GET")
        current = reply if isinstance(reply, dict) else {}
    data = {
        "enable": p.enable if p.enable is not None else bool(current.get("enable")),
        "backupOption": p.backup_option or current.get("backupOption") or "PERDAY",
        "alert": p.alert if p.alert is not None else False,
        "alertLang": p.alert_lang or "en_US",
        "alertEmails": p.alert_emails or "",
    }
    return fgc.make_request(endpoint=endpoint, method="PUT", json_data=data)


def list_firmware_upgrades(config: dict[str, Any], params: dict[str, Any]) -> Any:
    """List firmware upgrade jobs in the FortiGate Cloud account. Read-only:
    this connector does not start or change firmware upgrades."""
    p = parse_params(ListFirmwareUpgradesParams, params)
    query = {} if p.folder is None else {"folder": p.folder}
    return _client(config).make_request(endpoint="/upgrade", method="GET", params=query)
