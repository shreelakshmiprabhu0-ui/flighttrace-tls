from analysis.aggregate.metrics import _union_length, _unique_retransmitted_bytes, extract_metrics


def test_union_deduplicates_repeated_overlaps():
    assert _union_length([[0, 100], [50, 150], [120, 180]]) == 180


def test_unique_bytes_grouped_by_flow_direction():
    obs=[{"flow_id":1,"direction":"client_to_server","overlap_ranges":[[0,100]]},
         {"flow_id":1,"direction":"client_to_server","overlap_ranges":[[50,150]]},
         {"flow_id":2,"direction":"server_to_client","overlap_ranges":[[0,20]]}]
    assert _unique_retransmitted_bytes(obs)==170


def test_duration_and_segment_counts_remain_null():
    row=extract_metrics("r",{"run_id":"r","config":{},"tls_validation":{}},{"tcp":{"observations":[]},"tls":{"messages":[]}})
    assert row['handshake_duration_ms'] is None
    assert row['ch1_tcp_segments'] is None and row['ch2_tcp_segments'] is None
