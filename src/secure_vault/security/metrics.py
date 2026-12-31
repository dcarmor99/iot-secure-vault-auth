"""Block B (José Ignacio): Impact metrics for security experiments.

Each attack produces one or more outcome records (plain dicts). ``summarize_attack_results``
groups them by attack (and cipher mode, when present) and turns them into the rates and
averages that go into the report's attack-summary table:

* every boolean outcome field (success, detected, desynchronized, ...) becomes a "<field>_rate";
* every numeric field (pending_peak, mean_latency_ms, ...) is averaged, keeping its own name.
"""

import csv
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Union

# Boolean outcome fields that become "<field>_rate" when present on a record.
BOOL_OUTCOME_FIELDS = (
    "success",
    "detected",
    "desynchronized",
    "locked_out",
    "delivered_tampered",
    "device_id_leaked",
    "payload_confidential",
)


def summarize_attack_results(records: List[Dict[str, Any]]) -> Dict[str, Dict[str, float]]:
    """Group outcome records and reduce each group to counts, rates and averages."""
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for record in records:
        attack = record.get("attack", "unknown")
        cipher_mode = record.get("cipher_mode")
        key = f"{attack}/{cipher_mode}" if cipher_mode else attack
        groups[key].append(record)

    summary: Dict[str, Dict[str, float]] = {}
    for key in sorted(groups):
        rows = groups[key]
        entry: Dict[str, float] = {"count": len(rows)}
        for field_name in BOOL_OUTCOME_FIELDS:
            flags = [bool(r[field_name]) for r in rows if field_name in r]
            if flags:
                entry[f"{field_name}_rate"] = sum(flags) / len(flags)
        numeric: Dict[str, List[float]] = defaultdict(list)
        for r in rows:
            for k, v in r.items():
                if _is_number(v):
                    numeric[k].append(v)
        for k in sorted(numeric):
            if k != "count":  # reserved for the group size
                entry[k] = sum(numeric[k]) / len(numeric[k])
        summary[key] = entry
    return summary


def write_summary_csv(summary: Dict[str, Dict[str, float]], path: Union[str, Path]) -> None:
    """Write the summary as one row per attack, columns unioned across every attack."""
    metric_keys = sorted({k for entry in summary.values() for k in entry})
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["attack"] + metric_keys)
        for key in sorted(summary):
            entry = summary[key]
            writer.writerow([key] + [_fmt(entry.get(k)) for k in metric_keys])


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _fmt(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, float):
        return f"{value:.6g}"
    return str(value)
