"""Smoke test for the experiment runner: it should produce every report artifact.

TODO(BLOCK-A): re-point at the core/ client and server once they exist.
"""

import csv

from secure_vault.security.run_experiments import main


def test_main_writes_all_artifacts(tmp_path):
    out = main(
        results_dir=tmp_path,
        flood_count=10,
        drop_trials=3,
        leak_trials=500,
        leak_n=8,
        leak_p=2,
    )

    for rel in [
        "logs/passive.jsonl",
        "logs/replay.jsonl",
        "logs/bitflip_cbc.jsonl",
        "logs/bitflip_gcm.jsonl",
        "logs/drop_last.jsonl",
        "csv/attack_summary.csv",
        "csv/key_leakage.csv",
        "plots/key_leakage.png",
        "plots/m1_flood_latency.png",
    ]:
        assert (tmp_path / rel).exists(), f"missing {rel}"

    summary = out["summary"]
    # The headline findings the report relies on:
    assert summary["bitflip/gcm"]["detected_rate"] == 1.0       # GCM rejects tampering
    assert summary["bitflip/cbc"]["delivered_tampered_rate"] == 1.0  # CBC accepts it
    assert summary["drop-last"]["desynchronized_rate"] == 1.0   # dropping CLOSE desyncs
    assert summary["replay"]["success_rate"] == 0.0             # replay is rejected
    assert summary["m1-flood"]["pending_peak"] == 10            # flood holds server state
    assert summary["passive"]["payload_confidential_rate"] == 1.0


def test_key_leakage_csv_has_a_row_per_leak_level(tmp_path):
    main(results_dir=tmp_path, flood_count=5, drop_trials=1, leak_trials=200, leak_n=8, leak_p=2)
    with (tmp_path / "csv" / "key_leakage.csv").open(encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 9                      # leaked_keys 0..8
    assert rows[0]["p_success_analytic"] == "0"
    assert rows[-1]["p_success_analytic"] == "1"
