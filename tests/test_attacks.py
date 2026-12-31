"""Tests for the M1 flooding and key-leakage experiments, plus proxy construction.

TODO(BLOCK-A): run the flooding test against the core/ server once it is implemented.
"""

import math
import time

import pytest

from secure_vault.security.attacks import M1Flooder, run_key_leakage_analysis, run_m1_flood
from secure_vault.security.proxy import AttackProxy
from secure_vault.security.reference_peer import ReferenceClient, ReferenceServer, ReferenceVault


def test_proxy_initialization():
    proxy = AttackProxy(mode="drop-last")
    assert proxy.mode == "drop-last"


def provision(server, device_id="dev-01"):
    vault = ReferenceVault.generate(16, 128)
    server.devices[device_id] = ReferenceVault(vault.keys)
    return vault


# --- M1 flooding -----------------------------------------------------------------------


def wait_until(predicate, timeout=3.0):
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def test_m1_flood_allocates_pending_state_on_the_server():
    # Refutes the paper's "no resource is assigned before authentication" claim: each
    # unauthenticated M1 leaves a pending challenge held on the server.
    with ReferenceServer(port=0) as server:
        provision(server)
        with M1Flooder("127.0.0.1", server.port, "dev-01") as flooder:
            flooder.flood(20)
            assert flooder.challenges_received == 20
            assert len(server.pending_challenges) == 20   # server state grew with the flood
        # Once the attacker disconnects, the server releases the state it was forced to hold.
        assert wait_until(lambda: len(server.pending_challenges) == 0)


def test_m1_flood_metrics_are_well_formed():
    with ReferenceServer(port=0) as server:
        provision(server)
        metrics = run_m1_flood("127.0.0.1", server.port, "dev-01", count=15)
    assert metrics["connections_opened"] == 15
    assert metrics["challenges_received"] == 15
    assert len(metrics["latencies_s"]) == 15
    assert metrics["max_latency_ms"] >= metrics["mean_latency_ms"] > 0


def test_m1_flood_against_dead_port_raises():
    with pytest.raises(OSError):
        run_m1_flood("127.0.0.1", 1, "dev-01", count=1)


# --- Key leakage -----------------------------------------------------------------------


def test_leakage_analytic_edge_cases():
    # Fewer known keys than p -> impossible; all keys known -> certain.
    assert run_key_leakage_analysis(16, 4, 3).p_success_analytic == 0.0
    assert run_key_leakage_analysis(16, 4, 16).p_success_analytic == 1.0
    one_in_1820 = run_key_leakage_analysis(16, 4, 4).p_success_analytic
    assert one_in_1820 == pytest.approx(1 / 1820)


def test_leakage_empirical_matches_analytic():
    result = run_key_leakage_analysis(8, 2, 4, trials=40000, seed=1)
    assert result.p_success_analytic == pytest.approx(math.comb(4, 2) / math.comb(8, 2))
    assert result.p_success_empirical == pytest.approx(result.p_success_analytic, abs=0.01)


def test_leakage_probability_is_monotonic_in_leaked_keys():
    probs = [run_key_leakage_analysis(16, 4, leak).p_success_analytic for leak in range(17)]
    assert probs == sorted(probs)
    assert probs[0] == 0.0 and probs[-1] == 1.0


def test_leakage_expected_challenges_is_inverse_probability():
    result = run_key_leakage_analysis(8, 2, 5)
    assert result.expected_challenges_until_forgery == pytest.approx(1 / result.p_success_analytic)
    assert run_key_leakage_analysis(16, 4, 2).expected_challenges_until_forgery == math.inf


@pytest.mark.parametrize("n,p,leak", [(4, 0, 2), (4, 5, 2), (16, 4, -1), (16, 4, 17)])
def test_leakage_rejects_invalid_parameters(n, p, leak):
    with pytest.raises(ValueError):
        run_key_leakage_analysis(n, p, leak)
