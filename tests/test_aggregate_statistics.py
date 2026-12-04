import pandas as pd
from analysis.aggregate.statistics import wilson_interval, summarise_by_condition
from analysis.aggregate.comparisons import holm_adjust


def test_wilson_interval_bounds():
    lo,hi=wilson_interval(5,10)
    assert 0 < lo < .5 < hi < 1


def test_latency_not_reported_without_real_measurements():
    df=pd.DataFrame([{"key_exchange":"X25519","handshake_mode":"direct","loss_rate_percent":0,
                      "loss_direction":"both","handshake_success":True,"handshake_duration_ms":None,
                      "retransmission_count":0,"retransmitted_bytes_unique":0,"duplicate_ack_candidate_count":0}])
    out=summarise_by_condition(df).iloc[0]
    assert pd.isna(out['latency_median_ms'])
    assert out['latency_p95_status'] == 'not_measured'
    assert out['latency_p99_status'] == 'not_measured'


def test_holm_is_monotonic_in_sorted_p_values():
    adjusted=holm_adjust([.01,.04,.03])
    assert all(0 <= p <= 1 for p in adjusted)
    assert adjusted[0] <= adjusted[2] <= adjusted[1]
