import csv

from secure_vault.security.metrics import summarize_attack_results, write_summary_csv

RECORDS = [
    {"attack": "bitflip", "cipher_mode": "cbc", "success": True, "detected": False,
     "delivered_tampered": True},
    {"attack": "bitflip", "cipher_mode": "gcm", "success": False, "detected": True,
     "delivered_tampered": False},
    {"attack": "drop-last", "desynchronized": True, "locked_out": True},
    {"attack": "drop-last", "desynchronized": False, "locked_out": False},
    {"attack": "m1-flood", "success": True, "pending_peak": 20, "mean_latency_ms": 2.0},
    {"attack": "m1-flood", "success": True, "pending_peak": 40, "mean_latency_ms": 4.0},
]


def test_groups_by_attack_and_cipher_mode():
    summary = summarize_attack_results(RECORDS)
    assert set(summary) == {"bitflip/cbc", "bitflip/gcm", "drop-last", "m1-flood"}
    assert summary["m1-flood"]["count"] == 2
    assert summary["bitflip/cbc"]["count"] == 1


def test_boolean_fields_become_rates():
    summary = summarize_attack_results(RECORDS)
    assert summary["bitflip/cbc"]["delivered_tampered_rate"] == 1.0
    assert summary["bitflip/gcm"]["detected_rate"] == 1.0
    assert summary["drop-last"]["desynchronized_rate"] == 0.5
    assert summary["m1-flood"]["success_rate"] == 1.0


def test_numeric_fields_become_means():
    summary = summarize_attack_results(RECORDS)
    assert summary["m1-flood"]["pending_peak"] == 30.0
    assert summary["m1-flood"]["mean_latency_ms"] == 3.0
    # Booleans are rates, never averaged as numbers.
    assert "success" not in summary["m1-flood"]
    assert summary["m1-flood"]["success_rate"] == 1.0


def test_empty_input_is_empty():
    assert summarize_attack_results([]) == {}


def test_write_summary_csv_round_trips(tmp_path):
    summary = summarize_attack_results(RECORDS)
    path = tmp_path / "csv" / "attack_summary.csv"
    write_summary_csv(summary, path)
    with path.open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert rows[0]["attack"] == "bitflip/cbc"
    assert {r["attack"] for r in rows} == set(summary)
    flood = next(r for r in rows if r["attack"] == "m1-flood")
    assert flood["pending_peak"] == "30"
