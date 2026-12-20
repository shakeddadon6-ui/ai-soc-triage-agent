import json
import uuid
from datetime import datetime, timezone
import pandas as pd
from src.models import RawSecurityLog


def parse_uploaded_file(uploaded_file) -> list[RawSecurityLog]:
    filename = uploaded_file.name.lower()

    if filename.endswith(".json"):
        raw_items = json.loads(uploaded_file.getvalue().decode("utf-8"))
        if isinstance(raw_items, dict):
            raw_items = [raw_items]
        if not isinstance(raw_items, list) or not all(
            isinstance(item, dict) for item in raw_items
        ):
            raise ValueError(
                "JSON logs must be an object or a list of objects "
                "(one object per log event)."
            )
    elif filename.endswith(".csv"):
        df = pd.read_csv(uploaded_file).fillna("")
        raw_items = df.to_dict(orient="records")
    else:
        raise ValueError("Unsupported file format. Please upload a .json or .csv file.")

    parsed_logs = []
    for idx, item in enumerate(raw_items, start=1):
        event_id = str(item.get("event_id") or f"UPL-{uuid.uuid4().hex[:6].upper()}")
        timestamp = str(item.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        source_ip = str(item.get("source_ip") or item.get("src_ip") or "0.0.0.0")
        destination_host = str(item.get("destination_host") or item.get("dst_host") or item.get("host") or "unknown-host")
        user = str(item.get("user") or item.get("username") or "unknown")
        event_type = str(item.get("event_type") or item.get("type") or "GENERIC_SECURITY_EVENT")
        raw_message = str(item.get("raw_message") or item.get("message") or str(item))

        try:
            failed_attempts = int(item.get("failed_attempts", 0) or 0)
        except (ValueError, TypeError):
            failed_attempts = 0

        parsed_logs.append(
            RawSecurityLog(
                event_id=event_id,
                timestamp=timestamp,
                source_ip=source_ip,
                destination_host=destination_host,
                user=user,
                event_type=event_type,
                raw_message=raw_message,
                failed_attempts=failed_attempts,
            )
        )

    return parsed_logs