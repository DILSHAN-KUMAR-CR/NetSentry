"""External adapters receive only explicit, bounded inputs and never execute model output."""

import asyncio
from email.utils import parsedate_to_datetime
import ipaddress
import os
import time
from urllib.parse import urlsplit
import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from .cases import lookup
from .db import audit
from .models import Alert, Intel, Setting
from .workspaces import require, scoped_db, wid
from .security import current

router = APIRouter(prefix="/api", dependencies=[Depends(current)])
intel_lock = asyncio.Lock()


class Consent(BaseModel):
    external: bool = False


def retry_delay(value):
    try:
        return max(60, int(value))
    except (TypeError, ValueError):
        try:
            return max(60, int(parsedate_to_datetime(value).timestamp() - time.time()))
        except (TypeError, ValueError, OverflowError):
            return 86400


PROTOCOL_CONTEXT = {
    "port_fanout": "An initial TCP SYN requests a connection. Distinct destination ports are counted per source and peer.",
    "syn_burst": "TCP SYN packets start connection attempts. Retransmissions can increase the observed count.",
    "frequency": "The current SYN count is compared with three preceding observed minute windows.",
    "resets": "TCP RST packets terminate or refuse a connection. They can also follow expected health checks.",
    "byte_volume": "The byte total is the captured frame length for decoded IP traffic sent by this address.",
    "protocol_mix": "This rule measures the share of the source's decoded packets classified as ICMP.",
    "dns_labels": "The DNS question contained a label at least 45 bytes long. The original question is discarded.",
}


def explanation(alert):
    ev = alert.evidence
    return {
        "findings": [
            alert.summary,
            PROTOCOL_CONTEXT[alert.rule],
            f"Observed {ev['observed']} against a threshold of {ev['threshold']} ({ev['measure']}).",
            f"The observation covers {ev['window_seconds']} seconds of imported traffic.",
        ],
        "investigation": [
            alert.recommendation,
            "Correlate the capture time with endpoint and application records.",
        ],
        "hypothesis": "Expected application activity, maintenance, or an unexpected process could produce this pattern.",
        "mode": "deterministic",
        "provider_note": None,
    }


async def get_json(method, url, **kwargs):
    async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
        async with client.stream(method, url, **kwargs) as response:
            response.raise_for_status()
            content = bytearray()
            async for part in response.aiter_bytes():
                content.extend(part)
                if len(content) > 65536:
                    raise ValueError("Provider response too large")
            import json

            return json.loads(content)


@router.post("/alerts/{aid}/explain", dependencies=[Depends(require("ai.analyze"))])
async def explain(aid: int, body: Consent, user=Depends(current), db=Depends(scoped_db)):
    alert = lookup(db, Alert, aid)
    result = explanation(alert)
    if not body.external:
        return result
    url = os.getenv("LLM_ENDPOINT", "")
    key = os.getenv("LLM_API_KEY", "")
    if urlsplit(url).scheme != "https" or not key or not os.getenv("LLM_MODEL"):
        result["provider_note"] = "External model unavailable. Local analysis returned."
        return result
    prompt = f"Rule {alert.rule}. Observed {alert.evidence['observed']}, threshold {alert.evidence['threshold']}. Suggest one plausible defensive hypothesis in plain text. Avoid attributing intent."
    audit(db, user.id, "model.request", f"Alert {aid}; aggregate rule values only")
    db.commit()
    try:
        data = await get_json(
            "POST",
            url,
            headers={"Authorization": "Bearer " + key},
            json={
                "model": os.environ["LLM_MODEL"],
                "messages": [{"role": "user", "content": prompt}],
                "max_tokens": 180,
            },
        )
        answer = data["choices"][0]["message"]["content"]
        if not isinstance(answer, str) or not answer.strip():
            raise ValueError("Invalid model output")
        result.update(hypothesis=answer[:2000], mode="external hypothesis")
    except (httpx.HTTPError, KeyError, IndexError, TypeError, ValueError):
        result["provider_note"] = "Provider request failed. Local analysis returned."
    return result


@router.post("/intelligence/{ip}", dependencies=[Depends(require("intel.lookup"))])
async def reputation(ip: str, body: Consent, user=Depends(current), db=Depends(scoped_db)):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise HTTPException(422, "Enter a valid IPv4 or IPv6 address.") from exc
    ip = str(address)
    public = address.is_global and not address.is_multicast and not address.is_reserved
    base = {
        "ip": ip,
        "scope": "globally routable" if public else "non-global",
        "source": "local classification",
        "score": None,
        "as_of": time.time(),
        "note": "Reputation is context for investigation.",
    }
    if not body.external or not public or not os.getenv("ABUSEIPDB_KEY"):
        return base
    async with intel_lock:
        cached = db.get(Intel, (wid(db), ip))
        if cached and cached.at > time.time() - 86400:
            return {**cached.result, "source": "AbuseIPDB (cached)"}
        last = db.get(Setting, (wid(db), "intel_next"))
        if last and last.value > time.time():
            return {**base, "note": "Provider cooldown active. Local classification returned."}
        if last is None:
            last = Setting(workspace_id=wid(db), key="intel_next", value=0)
            db.add(last)
        last.value = time.time() + 15
        audit(db, user.id, "intel.request", "One approved public IP")
        db.commit()
        try:
            data = await get_json(
                "GET",
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": os.environ["ABUSEIPDB_KEY"], "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 30},
            )
            score = int(data["data"]["abuseConfidenceScore"])
            if not 0 <= score <= 100:
                raise ValueError("Invalid score")
            result = {**base, "source": "AbuseIPDB", "score": score}
            db.merge(Intel(workspace_id=wid(db), ip=ip, at=time.time(), result=result))
            db.commit()
            return result
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 429:
                last.value = time.time() + retry_delay(exc.response.headers.get("Retry-After", "86400"))
                db.commit()
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            pass
        return {**base, "note": "Provider unavailable. Local classification returned."}


@router.post("/indicators/{key}/enrich")
async def indicator_context(
    key: int, body: Consent, user=Depends(require("intel.lookup")), db=Depends(scoped_db)
):
    from sqlalchemy import select
    from urllib.parse import quote
    from .models import Indicator

    row = db.scalar(select(Indicator).where(Indicator.id == key, Indicator.workspace_id == wid(db)))
    if not row:
        raise HTTPException(404, "Indicator not found.")
    result = {
        "kind": row.kind,
        "source": row.source,
        "confidence": row.confidence,
        "expires": row.expires,
        "expired": row.expires <= time.time(),
        "provider": "local",
        "verdict_counts": None,
    }
    if not body.external:
        return result
    if row.kind == "ip":
        result["ip_reputation"] = await reputation(row.value, body, user, db)
        return result
    if row.kind == "domain" and (
        "." not in row.value
        or row.value.endswith(
            (".local", ".internal", ".localhost", ".test", ".invalid", ".example", ".home.arpa")
        )
    ):
        raise HTTPException(422, "Local domain enrichment is restricted to offline context.")
    token = os.getenv("VIRUSTOTAL_API_KEY")
    if not token:
        return {**result, "provider": "VirusTotal unconfigured"}
    category = "domains" if row.kind == "domain" else "files"
    audit(db, user.id, "intel.external", f"VirusTotal / {row.kind} / indicator {row.id}")
    db.commit()
    try:
        data = await get_json(
            "GET",
            "https://www.virustotal.com/api/v3/" + category + "/" + quote(row.value, safe=""),
            headers={"x-apikey": token},
        )
        counts = data["data"]["attributes"]["last_analysis_stats"]
        result["verdict_counts"] = {
            k: int(counts[k]) for k in ("malicious", "suspicious", "harmless", "undetected") if k in counts
        }
        result["provider"] = "VirusTotal"
    except (httpx.HTTPError, KeyError, TypeError, ValueError):
        result["provider"] = "VirusTotal unavailable"
    return result
