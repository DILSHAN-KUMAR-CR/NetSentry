"""Operator-bound read-only cloud adapters. No customer-supplied URLs or credentials."""

from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.dialects.postgresql import insert as pg_insert

from .db import audit
from .models import Asset, Setting
from .workspaces import require, scoped_db, wid
from .telemetry import Observation, ingest

router = APIRouter(prefix="/api/cloud")
Provider = Literal["aws", "azure", "gcp"]


def now_utc():
    return datetime.now(UTC)


def configuration(workspace_id, provider):
    path = os.getenv("NETSENTRY_CLOUD_BINDINGS")
    if not path:
        return None
    try:
        binding = json.loads(Path(path).read_text(encoding="utf-8"))[str(workspace_id)].get(provider)
    except KeyError:
        return None
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        raise HTTPException(503, "Cloud binding configuration is invalid.") from exc
    if binding is not None and not isinstance(binding, dict):
        raise HTTPException(503, "Invalid workspace provider binding.")
    return binding


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def stamp(value):
    if isinstance(value, (int, float)):
        return value
    return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()


def optional_int(v):
    return None if v in (None, "", "-") else int(v)


def normalize(provider, row):
    if provider == "aws":
        fields = row["message"].split()
        if len(fields) != 14 or fields[0] != "2":
            raise ValueError("Expected standard VPC v2 flow log")
        _, _, resource, src, dst, sp, dp, proto, n, byte, start, _, action, status = fields
        if status in ("NODATA", "SKIPDATA"):
            return None
        if status != "OK":
            raise ValueError("Invalid log status")
        return Observation(
            event_id=row["eventId"],
            observed=int(start),
            src=src,
            dst=dst,
            sport=optional_int(sp),
            dport=optional_int(dp),
            protocol=proto,
            packets=optional_int(n),
            byte_count=optional_int(byte),
            resource=resource,
            rejected=action == "REJECT",
        )
    if provider == "azure":
        direction = {"I": "inbound", "O": "outbound"}.get(row.get("FlowDirection"), "unknown")
        # Traffic Analytics aggregates may omit source port, byte or packet fields.
        return Observation(
            event_id=fingerprint(row),
            observed=stamp(row["TimeGenerated"]),
            src=row["SrcIp"],
            dst=row["DestIp"],
            sport=optional_int(row.get("SrcPort")),
            dport=optional_int(row.get("DestPort")),
            protocol=str(row.get("L4Protocol") or "unknown"),
            byte_count=optional_int(row.get("BytesSrcToDest")),
            packets=optional_int(row.get("PacketsSrcToDest")),
            resource=str(row.get("_ResourceId") or "")[:256],
            direction=direction,
            rejected={"D": True, "A": False}.get(row.get("FlowStatus")),
        )
    payload = row["jsonPayload"]
    c = payload["connection"]
    return Observation(
        event_id=fingerprint([row.get("logName"), row.get("insertId"), row["timestamp"], c]),
        observed=stamp(payload.get("start_time", row["timestamp"])),
        src=c["src_ip"],
        dst=c["dest_ip"],
        sport=optional_int(c.get("src_port")),
        dport=optional_int(c.get("dest_port")),
        protocol=str(c["protocol"]),
        byte_count=optional_int(payload.get("bytes_sent")),
        packets=optional_int(payload.get("packets_sent")),
        resource=str(row.get("resource", {}).get("labels", {}).get("subnetwork_id", "")),
    )


def aws_client(binding, service):
    import boto3
    from botocore.config import Config

    role = binding["role_arn"]
    if not re.fullmatch(r"arn:aws(?:-us-gov|-cn)?:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+", role):
        raise ValueError("Invalid role ARN")
    session = boto3.Session(region_name=binding["region"], profile_name=binding.get("profile"))
    opts = Config(connect_timeout=4, read_timeout=12, retries={"max_attempts": 1})
    args = {"RoleArn": role, "RoleSessionName": "NetSentryReadOnly"}
    if binding.get("external_id"):
        args["ExternalId"] = binding["external_id"]
    secret = session.client("sts", config=opts).assume_role(**args)["Credentials"]
    return session.client(
        service,
        aws_access_key_id=secret["AccessKeyId"],
        aws_secret_access_key=secret["SecretAccessKey"],
        aws_session_token=secret["SessionToken"],
        config=opts,
    )


AWS_TYPES = {
    "vpcs": ("describe_vpcs", "Vpcs", "VpcId", "CidrBlock"),
    "subnets": ("describe_subnets", "Subnets", "SubnetId", "CidrBlock"),
    "instances": ("describe_instances", "Reservations", "InstanceId", "PrivateIpAddress"),
    "security_groups": ("describe_security_groups", "SecurityGroups", "GroupId", "GroupName"),
    "network_acls": ("describe_network_acls", "NetworkAcls", "NetworkAclId", "VpcId"),
    "traffic_mirroring": (
        "describe_traffic_mirror_sessions",
        "TrafficMirrorSessions",
        "TrafficMirrorSessionId",
        "NetworkInterfaceId",
    ),
    "flow_logs": ("describe_flow_logs", "FlowLogs", "FlowLogId", "ResourceId"),
    "cloudtrail": ("lookup_events", "Events", "EventId", "EventName"),
}
AZ_TYPES = {
    "virtual_networks": "microsoft.network/virtualnetworks",
    "subnets": "microsoft.network/virtualnetworks",
    "security_groups": "microsoft.network/networksecuritygroups",
    "network_watchers": "microsoft.network/networkwatchers",
    "log_analytics": "microsoft.operationalinsights/workspaces",
}
GCP_TYPES = {"vpcs": "networks", "subnets": "subnetworks", "firewalls": "firewalls", "instances": "instances"}
TYPES = {"aws": AWS_TYPES, "azure": AZ_TYPES, "gcp": GCP_TYPES}


def inventory(provider, binding, kind, cursor):
    if kind not in TYPES[provider]:
        raise ValueError("Unknown resource type")
    if provider == "aws":
        cmd, field, key, detail = AWS_TYPES[kind]
        api = aws_client(binding, "cloudtrail" if kind == "cloudtrail" else "ec2")
        args = {"MaxResults": 50}
        if cursor:
            args["NextToken"] = cursor
        page = getattr(api, cmd)(**args)
        items = page.get(field, [])
        if kind == "instances":
            items = [i for r in items for i in r.get("Instances", [])]
        return [{"id": i[key], "detail": str(i.get(detail, ""))} for i in items], page.get("NextToken")
    if provider == "azure":
        from azure.identity import DefaultAzureCredential
        from azure.mgmt.resourcegraph import ResourceGraphClient
        from azure.mgmt.resourcegraph.models import QueryRequest, QueryRequestOptions

        query = "Resources | where type =~ '" + AZ_TYPES[kind] + "'"
        if kind == "subnets":
            query += " | mv-expand subnet=properties.subnets | project id=tostring(subnet.id), detail=tostring(subnet.properties.addressPrefix)"
        else:
            query += " | project id, detail=location"
        with DefaultAzureCredential() as cred, ResourceGraphClient(cred) as client:
            page = client.resources(
                QueryRequest(
                    subscriptions=[binding["subscription"]],
                    query=query,
                    options=QueryRequestOptions(
                        top=100, skip_token=cursor or None, result_format="objectArray"
                    ),
                )
            )
            return page.data, page.skip_token
    from googleapiclient.discovery import build
    from google.auth import default

    cred, _ = default(scopes=["https://www.googleapis.com/auth/cloud-platform.read-only"])
    api = build("compute", "v1", credentials=cred, cache_discovery=False)
    try:
        args = {"project": binding["project"], "maxResults": 100}
        if cursor:
            args["pageToken"] = cursor
        service = getattr(api, GCP_TYPES[kind])()
        aggregated = kind in {"instances", "subnets"}
        page = (service.aggregatedList(**args) if aggregated else service.list(**args)).execute(num_retries=1)
        items = page.get("items", {} if aggregated else [])
        if aggregated:
            items = [i for v in items.values() for i in v.get(GCP_TYPES[kind], [])]
        return [{"id": r["selfLink"], "detail": r.get("ipCidrRange", r["name"])} for r in items], page.get(
            "nextPageToken"
        )
    finally:
        api.close()


def flow_page(provider, binding, cursor):
    start, end = binding["_window"]
    if provider == "aws":
        args = {
            "startTime": int(start * 1000),
            "endTime": int(end * 1000),
            "logGroupName": binding["log_group"],
            "limit": 100,
        }
        if cursor:
            args["nextToken"] = cursor
        page = aws_client(binding, "logs").filter_log_events(**args)
        return page.get("events", []), page.get("nextToken")
    if provider == "azure":
        from azure.identity import DefaultAzureCredential
        from azure.monitor.query import LogsQueryClient

        # Stable keyset pagination over unique rows within a bounded lookback.
        key = cursor or ""
        if key and not re.fullmatch(r"[0-9a-f]{64}", key):
            raise ValueError("Invalid cursor")
        query = (
            "NTANetAnalytics | where isnotempty(SrcIp) and isnotempty(DestIp) "
            "| extend _key=hash_sha256(tostring(pack_array(TimeGenerated,SrcIp,DestIp,DestPort,L4Protocol,FlowDirection,FlowStatus,_ResourceId,BytesSrcToDest,PacketsSrcToDest))) | where _key > '"
            + key
            + "' | order by _key asc | take 101"
        )
        with DefaultAzureCredential() as cred, LogsQueryClient(cred) as client:
            result = client.query_workspace(
                binding["log_workspace"],
                query,
                timespan=(datetime.fromtimestamp(start, UTC), datetime.fromtimestamp(end, UTC)),
            )
            if "partial" in str(result.status).lower():
                raise ValueError("Partial query result")
            table = result.tables[0]
            rows = [dict(zip(table.columns, row)) for row in table.rows]
            return rows[:100], str(rows[99]["_key"]) if len(rows) > 100 else None
    from googleapiclient.discovery import build
    import google.auth

    cred, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/logging.read"])
    api = build("logging", "v2", credentials=cred, cache_discovery=False)
    try:
        body = {
            "resourceNames": ["projects/" + binding["project"]],
            "filter": 'log_id("compute.googleapis.com/vpc_flows") AND timestamp >= "'
            + datetime.fromtimestamp(start, UTC).isoformat()
            + '" AND timestamp < "'
            + datetime.fromtimestamp(end, UTC).isoformat()
            + '"',
            "pageSize": 100,
            "orderBy": "timestamp asc",
        }
        if cursor:
            body.update(pageToken=cursor)
        result = api.entries().list(body=body).execute(num_retries=1)
        return result.get("entries", []), result.get("nextPageToken")
    finally:
        api.close()


def run(func, *args):
    # Provider exceptions often include account IDs, endpoints and request headers.
    try:
        return func(*args)
    except ImportError as exc:
        raise HTTPException(503, "Install the optional SDK for this provider.") from exc
    except Exception as exc:
        raise HTTPException(
            502, "Provider request failed. Check the read-only identity, binding and telemetry permissions."
        ) from exc


@router.get("")
def status(user=Depends(require("integrations.manage")), db=Depends(scoped_db)):
    rows = []
    for p in TYPES:
        state = db.get(Setting, (wid(db), "cloud_state_" + p))
        rows.append(
            {
                "provider": p,
                "configured": bool(configuration(wid(db), p)),
                "resources": list(TYPES[p]),
                "last_sync": state.value if state else None,
            }
        )
    return rows


@router.get("/{provider}/inventory")
def resources(
    provider: Provider,
    kind: str,
    cursor: str = Query("", max_length=4096),
    user=Depends(require("integrations.manage")),
    db=Depends(scoped_db),
):
    binding = configuration(wid(db), provider)
    if not binding:
        raise HTTPException(409, "Provider not configured for this workspace.")
    if kind not in TYPES[provider]:
        raise HTTPException(422, "Unsupported resource type.")
    rows, token = run(inventory, provider, binding, kind, cursor)
    audit(db, user.id, "cloud.inventory", provider + "/" + kind)
    db.commit()
    return {"items": rows, "next": token}


@router.post("/{provider}/sync")
def sync(provider: Provider, user=Depends(require("integrations.manage")), db=Depends(scoped_db)):
    binding = configuration(wid(db), provider)
    if not binding:
        raise HTTPException(409, "Provider not configured for this workspace.")
    key = "cloud_sync_" + provider
    checkpoint = db.get(Setting, (wid(db), key))
    signature = fingerprint(binding)
    cursor = (
        checkpoint.value.get("cursor")
        if checkpoint and checkpoint.value.get("binding") == signature
        else None
    )
    now = now_utc().timestamp()
    previous = checkpoint.value if checkpoint and checkpoint.value.get("binding") == signature else {}
    window = previous.get("window") if cursor else None
    if not window:
        start = min(float(previous.get("completed", now - 86400)), now)
        window = [max(0, start - 300), min(now, start + 86400)]
    try:
        rows, token = run(flow_page, provider, {**binding, "_window": window}, cursor)
    except HTTPException:
        db.merge(
            Setting(
                workspace_id=wid(db),
                key="cloud_state_" + provider,
                value={"at": now_utc().timestamp(), "status": "failed"},
            )
        )
        audit(db, user.id, "cloud.sync.failed", provider)
        db.commit()
        raise
    # Claim the checkpoint after the network read. A slower request cannot
    # roll a newer cursor backwards, and no DB write lock spans a provider call.
    value = {
        "cursor": token,
        "binding": signature,
        "window": window,
        "completed": previous.get("completed", window[0]) if token else window[1],
        "generation": uuid.uuid4().hex,
    }
    if checkpoint is None:
        insert = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
        claim = (
            insert(Setting)
            .values(workspace_id=wid(db), key=key, value=value)
            .on_conflict_do_nothing(index_elements=["workspace_id", "key"])
            .returning(Setting.key)
        )
    else:
        generation = checkpoint.value.get("generation")
        claim = (
            update(Setting)
            .where(
                Setting.workspace_id == wid(db),
                Setting.key == key,
                Setting.value["generation"].as_string() == generation,
            )
            .values(value=value)
            .returning(Setting.key)
        )
    if db.scalar(claim) is None:
        raise HTTPException(409, "Another sync advanced this cursor. Refresh before retrying.")
    accepted = invalid = missing = 0
    for row in rows:
        try:
            obs = normalize(provider, row)
        except (
            KeyError,
            ValueError,
            TypeError,
            AttributeError,
            OSError,
            OverflowError,
            IndexError,
            ValidationError,
        ):
            invalid += 1
            continue
        if obs is None:
            missing += 1
            continue
        asset = (
            db.scalar(
                select(Asset.id)
                .where(
                    Asset.workspace_id == wid(db), Asset.provider == provider, Asset.resource == obs.resource
                )
                .order_by(Asset.id)
                .limit(1)
            )
            if obs.resource
            else None
        )
        accepted += ingest(db, [obs], provider, asset_id=asset, scope=signature)
    state = {
        "at": now_utc().timestamp(),
        "status": "degraded" if invalid or missing else "connected" if rows else "no telemetry",
        "accepted": accepted,
        "invalid": invalid,
        "unavailable": missing,
        "duplicates": len(rows) - invalid - missing - accepted,
        "analysis_state": "analysis_failed"
        if invalid
        else "unavailable"
        if missing or not rows
        else "evaluated",
        "more": bool(token),
    }
    db.merge(Setting(workspace_id=wid(db), key="cloud_state_" + provider, value=state))
    audit(db, user.id, "cloud.sync", f"{provider} / {accepted} accepted")
    db.commit()
    return state
