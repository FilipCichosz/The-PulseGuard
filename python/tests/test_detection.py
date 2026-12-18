import pandas as pd
import pytest

from pulseguard.detect.model import PulseGuardModel
from pulseguard.detect.train import simulate, train
from pulseguard.features import FEATURES, compute_features, shannon_entropy
from pulseguard.gen.simulator import SCENARIOS, Simulator, World

T0 = 1_780_000_000.0


@pytest.fixture(scope="module")
def model() -> PulseGuardModel:
    return train(hours=0.75)


def _attack_window(scenario: str, intensity: str, seed: int = 11):
    sim = Simulator(World(), traffic_seed=seed, start=T0)
    atk = sim.inject(scenario, start=T0 + 10, intensity=intensity, duration=290)
    df = simulate(sim, T0, 300)
    return atk, df


def test_simulator_is_deterministic():
    a = simulate(Simulator(World(), traffic_seed=5, start=T0), T0, 60)
    b = simulate(Simulator(World(), traffic_seed=5, start=T0), T0, 60)
    pd.testing.assert_frame_equal(a, b)
    assert set(a["event_type"]) == {"flow", "dns", "auth"} or set(a["event_type"]) >= {"flow", "dns"}
    assert (a["label"] == "benign").all()


def test_features_have_expected_columns():
    df = simulate(Simulator(World(), traffic_seed=3, start=T0), T0, 120)
    fs = compute_features(df)
    assert list(fs.X.columns) == FEATURES
    assert not fs.X.isna().any().any()


def test_entropy():
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == pytest.approx(2.0)


@pytest.mark.parametrize("scenario,technique", [
    ("port_scan", "T1046"), ("c2_beacon", "T1071.001"), ("dns_tunnel", "T1071.004"),
    ("ssh_bruteforce", ("T1110", "T1078")), ("exfiltration", "T1567"),
])
@pytest.mark.parametrize("intensity", ["loud", "stealthy"])
def test_each_scenario_is_detected_with_the_right_technique(model, scenario, technique, intensity):
    atk, df = _attack_window(scenario, intensity)
    fs = compute_features(df.drop(columns=["label", "attack_id"]), model.known_dsts)
    alerts = [a for a in model.detect(fs, T0, T0 + 300) if a.entity == atk.src]
    techniques = {a.technique_id for a in alerts}
    expected = technique if isinstance(technique, tuple) else (technique,)
    assert techniques & set(expected), f"{scenario}/{intensity}: got {techniques}"
    assert all(a.summary and a.top_features for a in alerts)


def test_novel_lateral_movement_surfaces_as_unsupervised_anomaly(model):
    atk, df = _attack_window("lateral_movement", "loud")
    fs = compute_features(df.drop(columns=["label", "attack_id"]), model.known_dsts)
    alerts = [a for a in model.detect(fs, T0, T0 + 300) if a.entity == atk.src]
    assert any(a.technique_id == "ANOMALY" for a in alerts)


def test_clean_baseline_has_few_false_positives(model):
    sim = Simulator(World(), traffic_seed=99, start=T0)
    df = simulate(sim, T0, 900)
    n_alerts = n_rows = 0
    for start in (T0, T0 + 300, T0 + 600):
        sub = df[(df.ts >= start) & (df.ts < start + 300)].drop(columns=["label", "attack_id"])
        fs = compute_features(sub, model.known_dsts)
        n_rows += len(fs.X)
        n_alerts += len(model.detect(fs, start, start + 300))
    assert n_alerts / n_rows < 0.01


def test_static_rules_miss_stealthy_variants(model):
    atk, df = _attack_window("ssh_bruteforce", "stealthy")
    fs = compute_features(df.drop(columns=["label", "attack_id"]), model.known_dsts)
    assert not [a for a in model.detect(fs, T0, T0 + 300, mode="static_rules") if a.entity == atk.src]


def test_all_scenarios_known():
    sim = Simulator(World(), traffic_seed=1, start=T0)
    for s in SCENARIOS:
        sim.inject(s, start=T0)
    with pytest.raises(ValueError):
        sim.inject("nope", start=T0)
