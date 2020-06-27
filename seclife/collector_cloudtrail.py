import logging
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set

import boto3
from botocore.exceptions import ClientError

from seclife.models import InventoryItem

logger = logging.getLogger(__name__)

EVENT_NAMES = ["GetSecretValue", "GetParameter"]
DEFAULT_LOOKBACK_DAYS = 90


def _lookup_events(
    session: boto3.Session,
    region: str,
    event_name: str,
    start_time: datetime,
    end_time: datetime,
) -> List[dict]:
    client = session.client("cloudtrail", region_name=region)
    events: List[dict] = []
    kwargs = {
        "LookupAttributes": [
            {"AttributeKey": "EventName", "AttributeValue": event_name}
        ],
        "StartTime": start_time,
        "EndTime": end_time,
    }
    while True:
        resp = client.lookup_events(**kwargs)
        events.extend(resp.get("Events", []))
        token = resp.get("NextToken")
        if not token:
            break
        kwargs["NextToken"] = token
    return events


def _extract_resource_name(event: dict) -> Optional[str]:
    for resource in event.get("Resources", []):
        name = resource.get("ResourceName")
        if name:
            return str(name)
    return None


def _extract_principal(event: dict) -> Optional[str]:
    username = event.get("Username")
    if username:
        return str(username)
    return None


def collect_cloudtrail_signals(
    session: boto3.Session,
    items: List[InventoryItem],
    regions: List[str],
    lookback_days: int = DEFAULT_LOOKBACK_DAYS,
) -> List[InventoryItem]:
    end_time = datetime.utcnow()
    start_time = end_time - timedelta(days=lookback_days)

    access_map: Dict[str, datetime] = {}
    principals_map: Dict[str, Set[str]] = defaultdict(set)

    for region in regions:
        for event_name in EVENT_NAMES:
            try:
                events = _lookup_events(
                    session, region, event_name, start_time, end_time
                )
            except ClientError as exc:
                logger.warning(
                    "CloudTrail lookup failed for %s in %s: %s",
                    event_name,
                    region,
                    exc,
                )
                continue
            except Exception as exc:
                logger.warning(
                    "CloudTrail lookup failed for %s in %s: %s",
                    event_name,
                    region,
                    exc,
                )
                continue

            for event in events:
                resource_name = _extract_resource_name(event)
                if not resource_name:
                    continue
                event_time = event.get("EventTime")
                if event_time and isinstance(event_time, datetime):
                    naive = event_time.replace(tzinfo=None)
                    existing = access_map.get(resource_name)
                    if existing is None or naive > existing:
                        access_map[resource_name] = naive
                principal = _extract_principal(event)
                if principal:
                    principals_map[resource_name].add(principal)

    for item in items:
        keys_to_check = [item.name]
        if item.aws_metadata and item.aws_metadata.arn:
            keys_to_check.append(item.aws_metadata.arn)

        for key in keys_to_check:
            if key in access_map:
                ts = access_map[key]
                if item.last_accessed is None or ts > item.last_accessed:
                    item.last_accessed = ts
            if key in principals_map:
                for p in principals_map[key]:
                    if p not in item.access_principals:
                        item.access_principals.append(p)

    return items
