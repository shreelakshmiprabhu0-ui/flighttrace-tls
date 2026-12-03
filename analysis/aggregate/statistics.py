"""Condition-level summaries with explicit small-sample guards."""
from __future__ import annotations
import numpy as np
import pandas as pd
from scipy.stats import norm


def wilson_interval(successes: int, n: int, confidence: float = .95):
    if n <= 0: return (None, None)
    z = norm.ppf(1 - (1-confidence)/2); p = successes/n; den = 1+z*z/n
    centre = (p+z*z/(2*n))/den
    half = z*np.sqrt(p*(1-p)/n+z*z/(4*n*n))/den
    return max(0., centre-half), min(1., centre+half)


def bootstrap_ci(values, statistic=np.median, seed=20261116, iterations=2000, confidence=.95):
    x = np.asarray([v for v in values if pd.notna(v)], dtype=float)
    if len(x) < 2: return (None, None)
    rng = np.random.default_rng(seed)
    samples = np.array([statistic(rng.choice(x, size=len(x), replace=True)) for _ in range(iterations)])
    alpha = (1-confidence)/2
    return tuple(float(v) for v in np.quantile(samples, [alpha, 1-alpha]))


def summarise_by_condition(df: pd.DataFrame) -> pd.DataFrame:
    keys = [c for c in ["dataset","key_exchange", "handshake_mode", "loss_rate_percent", "loss_direction"] if c in df]
    rows=[]
    for key, group in df.groupby(keys, dropna=False):
        if not isinstance(key, tuple): key=(key,)
        row=dict(zip(keys,key)); n=len(group)
        valid = group[group["handshake_success"].eq(True)] if "handshake_success" in group else group.iloc[0:0]
        successes = int(group["handshake_success"].eq(True).sum()) if "handshake_success" in group else 0
        lo,hi=wilson_interval(successes,n)
        row.update(n_runs=n, handshake_successes=successes, success_rate=successes/n if n else None,
                   success_ci_low=lo, success_ci_high=hi,
                   latency_n=int(valid["handshake_duration_ms"].notna().sum()) if "handshake_duration_ms" in valid else 0)
        vals=valid["handshake_duration_ms"].dropna().to_numpy() if "handshake_duration_ms" in valid else np.array([])
        row["latency_median_ms"]=float(np.median(vals)) if len(vals) else None
        row["latency_p95_ms"]=float(np.percentile(vals,95)) if len(vals)>=20 else None
        row["latency_p95_status"]="ok" if len(vals)>=100 else ("low_n" if len(vals)>=20 else "not_reported_n_lt_20")
        row["p95_bootstrap_ci_low_ms"],row["p95_bootstrap_ci_high_ms"]=bootstrap_ci(vals, lambda x: np.percentile(x,95), seed=20261117) if len(vals)>=2 else (None,None)
        row["latency_p99_ms"]=float(np.percentile(vals,99)) if len(vals)>=1000 else None
        row["latency_p99_status"]="exploratory" if len(vals)>=1000 else "not_reported_n_lt_1000"
        row["median_bootstrap_ci_low_ms"],row["median_bootstrap_ci_high_ms"]=bootstrap_ci(vals, np.median) if len(vals)>=2 else (None,None)
        for metric in ("retransmission_count","retransmitted_bytes_unique","duplicate_ack_candidate_count"):
            x=pd.to_numeric(group.get(metric,pd.Series(dtype=float)),errors="coerce").dropna()
            row[f"{metric}_n"]=len(x); row[f"{metric}_median"]=float(x.median()) if len(x) else None
            row[f"{metric}_mean"]=float(x.mean()) if len(x) else None
        rows.append(row)
    return pd.DataFrame(rows)
