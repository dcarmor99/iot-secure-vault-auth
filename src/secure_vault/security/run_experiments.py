"""Block B (José Ignacio): Drive every security experiment and save the report evidence.

Runs the proxy scenarios, the M1 flood and the key-leakage sweep against the local
client/server, then writes:

* ``results/logs/*.jsonl``  - the frames each proxy run observed, tampered with or dropped;
* ``results/csv/attack_summary.csv`` and ``key_leakage.csv`` - the numbers for the report;
* ``results/plots/*.png``   - the key-leakage curve and the M1-flood latency trace.

TODO(BLOCK-A): this drives the stand-in ``reference_peer`` client and server. Point it at the
``core/`` client and server once they are implemented, and re-run to refresh the results.

Run as:  python -m secure_vault.security.run_experiments
"""

import csv
import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from secure_vault.security.attacks import M1Flooder, run_key_leakage_analysis
from secure_vault.security.metrics import summarize_attack_results, write_summary_csv
from secure_vault.security.proxy import AttackProxy
from secure_vault.security.reference_peer import ReferenceClient, ReferenceServer, ReferenceVault

DEVICE_ID = "dev-01"
SECRET = b"temperature=21.5"  # exactly one AES block, so a CBC bitflip stays unpadded-clean


def _provision(server: ReferenceServer, device_id: str = DEVICE_ID) -> ReferenceVault:
    """Give the device and the server matching copies of a fresh vault."""
    vault = ReferenceVault.generate(16, 128)
    server.devices[device_id] = ReferenceVault(vault.keys)
    return vault


def _client(server: ReferenceServer, proxy: AttackProxy, vault: ReferenceVault) -> ReferenceClient:
    return ReferenceClient(
        DEVICE_ID, vault, port=proxy.listen_port, cipher_mode=server.cipher_mode
    )


def run_passive(logs: Path, cipher_mode: str = "cbc") -> Dict[str, Any]:
    with ReferenceServer(port=0, cipher_mode=cipher_mode) as server:
        with AttackProxy(listen_port=0, target_port=server.port, mode="passive") as proxy:
            vault = _provision(server)
            _client(server, proxy, vault).run_session(SECRET)
        proxy.write_log(logs / "passive.jsonl")
    seen = json.dumps([r.message for r in proxy.records])
    first = proxy.records[0].message or {}
    return {
        "attack": "passive",
        "frames_observed": len(proxy.records),
        "device_id_leaked": "device_id" in first,
        "payload_confidential": SECRET.decode() not in seen,
    }


def run_replay(logs: Path, cipher_mode: str = "cbc") -> Dict[str, Any]:
    with ReferenceServer(port=0, cipher_mode=cipher_mode) as server:
        with AttackProxy(listen_port=0, target_port=server.port, mode="replay") as proxy:
            vault = _provision(server)
            _client(server, proxy, vault).run_session(SECRET)
            result = proxy.replay_session(1)
            proxy.write_log(logs / "replay.jsonl")
    return {
        "attack": "replay",
        "success": result.accepted,
        "detected": not result.accepted,
    }


def run_bitflip(logs: Path, cipher_mode: str) -> Dict[str, Any]:
    with ReferenceServer(port=0, cipher_mode=cipher_mode) as server:
        with AttackProxy(
            listen_port=0, target_port=server.port, mode="bitflip", bitflip_field="iv"
        ) as proxy:
            vault = _provision(server)
            _client(server, proxy, vault).run_session(SECRET)
        proxy.write_log(logs / f"bitflip_{cipher_mode}.jsonl")
    delivered = server.received[0][1] if server.received else None
    tampered_delivered = delivered is not None and delivered != SECRET
    return {
        "attack": "bitflip",
        "cipher_mode": cipher_mode,
        "success": tampered_delivered,       # attacker's altered data was accepted
        "detected": server.received == [],   # the endpoint rejected the tampered frame
        "delivered_tampered": tampered_delivered,
    }


def run_drop_last(logs: Path, trials: int, cipher_mode: str = "cbc") -> List[Dict[str, Any]]:
    outcomes: List[Dict[str, Any]] = []
    for trial in range(trials):
        with ReferenceServer(port=0, cipher_mode=cipher_mode) as server:
            with AttackProxy(listen_port=0, target_port=server.port, mode="drop-last") as proxy:
                vault = _provision(server)
                client = _client(server, proxy, vault)
                client.run_session(SECRET)
                desynced = client.vault.keys != server.devices[DEVICE_ID].keys
                locked_out = False
                try:
                    client.run_session(b"temp=next")
                except Exception:  # AuthenticationError or a socket error = locked out
                    locked_out = True
                if trial == 0:
                    proxy.write_log(logs / "drop_last.jsonl")
        outcomes.append(
            {
                "attack": "drop-last",
                "desynchronized": desynced,
                "locked_out": locked_out,
                "success": desynced,
            }
        )
    return outcomes


def run_flood(count: int) -> Tuple[Dict[str, Any], List[float]]:
    with ReferenceServer(port=0) as server:
        _provision(server)
        with M1Flooder("127.0.0.1", server.port, DEVICE_ID) as flooder:
            flooder.flood(count)
            pending_peak = len(server.pending_challenges)
            metrics = flooder.metrics()
    record = {
        "attack": "m1-flood",
        "connections_opened": metrics["connections_opened"],
        "challenges_received": metrics["challenges_received"],
        "pending_peak": pending_peak,
        "mean_latency_ms": metrics["mean_latency_ms"],
        "success": pending_peak > 0,
    }
    return record, metrics["latencies_s"]


def run_key_leakage_sweep(csv_path: Path, n: int, p: int, trials: int) -> List[Any]:
    rows = [run_key_leakage_analysis(n, p, leak, trials=trials, seed=leak) for leak in range(n + 1)]
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            ["n", "p", "leaked_keys", "leaked_fraction", "p_success_analytic", "p_success_empirical"]
        )
        for r in rows:
            writer.writerow(
                [r.n, r.p, r.leaked_keys, f"{r.leaked_fraction:.6g}",
                 f"{r.p_success_analytic:.6g}", f"{r.p_success_empirical:.6g}"]
            )
    return rows


def _plot_key_leakage(rows: List[Any], path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    xs = [r.leaked_keys for r in rows]
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.plot(xs, [r.p_success_analytic for r in rows], color="steelblue", label="analytic")
    ax.scatter(
        xs, [r.p_success_empirical for r in rows],
        color="red", s=18, zorder=3, label="simulated",
    )
    ax.set_xlabel("vault keys known to the attacker")
    ax.set_ylabel("P(forge a challenge response)")
    ax.set_title(f"Key leakage vs. forgery probability (n={rows[0].n}, p={rows[0].p})")
    ax.legend()
    fig.savefig(path, dpi=120, bbox_inches="tight")
    plt.close(fig)


def _plot_flood_latency(latencies: List[float], path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, ax = plt.subplots(figsize=(6, 4))
    ax.plot(range(1, len(latencies) + 1), [1000 * s for s in latencies], linewidth=1)
    ax.set_xlabel("M1 request number")
    ax.set_ylabel("M1 -> M2 latency (ms)")
    ax.set_title("Server response latency during an M1 flood")
    fig.savefig(path, dpi=120, bbox_inches="tight")
    plt.close(fig)


def main(
    results_dir: Any = "results",
    flood_count: int = 100,
    drop_trials: int = 20,
    leak_trials: int = 20000,
    leak_n: int = 16,
    leak_p: int = 4,
) -> Dict[str, Any]:
    """Run every experiment and write logs, CSVs and plots under ``results_dir``."""
    results = Path(results_dir)
    logs, csv_dir, plots = results / "logs", results / "csv", results / "plots"
    for folder in (logs, csv_dir, plots):
        folder.mkdir(parents=True, exist_ok=True)

    records: List[Dict[str, Any]] = [run_passive(logs), run_replay(logs)]
    records += [run_bitflip(logs, "cbc"), run_bitflip(logs, "gcm")]
    records += run_drop_last(logs, drop_trials)
    flood_record, latencies = run_flood(flood_count)
    records.append(flood_record)

    leak_rows = run_key_leakage_sweep(csv_dir / "key_leakage.csv", leak_n, leak_p, leak_trials)

    summary = summarize_attack_results(records)
    write_summary_csv(summary, csv_dir / "attack_summary.csv")

    _plot_key_leakage(leak_rows, plots / "key_leakage.png")
    _plot_flood_latency(latencies, plots / "m1_flood_latency.png")

    return {"records": records, "summary": summary, "leak_rows": leak_rows, "results_dir": results}


if __name__ == "__main__":
    out = main()
    print(f"Wrote results to {out['results_dir'].resolve()}")
    for attack, entry in out["summary"].items():
        print(f"  {attack}: {entry}")
