
"""Stratified pairwise comparisons with Holm family-wise correction."""
from __future__ import annotations

import numpy as np
import pandas as pd
from scipy.stats import mannwhitneyu, fisher_exact


def holm_adjust(p_values):
    """Apply Holm-Bonferroni correction to a collection of p-values."""
    p = np.asarray(p_values, dtype=float)
    m = len(p)

    if m == 0:
        return []

    order = np.argsort(p)
    adjusted = np.empty(m)
    running = 0.0

    for rank, idx in enumerate(order):
        running = max(running, (m - rank) * p[idx])
        adjusted[idx] = min(1.0, running)

    return adjusted.tolist()


def _cliffs_delta(a, b):
    """Calculate Cliff's delta effect size."""
    a = np.asarray(a)
    b = np.asarray(b)

    if not len(a) or not len(b):
        return None

    greater = sum(np.sum(x > b) for x in a)
    less = sum(np.sum(x < b) for x in a)

    return float((greater - less) / (len(a) * len(b)))


def compare_groups(df: pd.DataFrame) -> pd.DataFrame:
    """Perform stratified pairwise comparisons across experimental groups."""
    if df.empty:
        return pd.DataFrame()

    specs = [
        (
            "handshake_mode",
            "direct",
            "forced_hrr",
            ["dataset", "key_exchange", "loss_rate_percent", "loss_direction"],
        ),
        (
            "key_exchange",
            "X25519",
            "X25519MLKEM768",
            ["dataset", "handshake_mode", "loss_rate_percent", "loss_direction"],
        ),
        (
            "loss_direction",
            "client_to_server",
            "server_to_client",
            ["dataset", "key_exchange", "handshake_mode", "loss_rate_percent"],
        ),
    ]

    rows = []

    for factor, left, right, candidate_strata in specs:
        if factor not in df.columns:
            continue

        strata = [c for c in candidate_strata if c in df.columns]
        data = df

        # Directional comparisons must use one-way-loss experiments only.
        if factor == "loss_direction":
            if "dataset" in data.columns:
                data = data[data["dataset"] == "directional"]

            data = data[
                data["loss_direction"].isin(
                    ["client_to_server", "server_to_client"]
                )
            ]

        grouped = (
            data.groupby(strata, dropna=False)
            if strata
            else [(None, data)]
        )

        for stratum, sub in grouped:
            a = sub[sub[factor] == left]
            b = sub[sub[factor] == right]

            # Convert NumPy scalars to native Python values for clean display.
            if isinstance(stratum, tuple):
                display_stratum = tuple(
                    value.item() if isinstance(value, np.generic) else value
                    for value in stratum
                )
            elif isinstance(stratum, np.generic):
                display_stratum = stratum.item()
            else:
                display_stratum = stratum

            base = {
                "comparison": factor,
                "group_a": left,
                "group_b": right,
                "stratum": str(display_stratum),
            }

            if "dataset" in sub.columns and not sub.empty:
                base["dataset"] = sub["dataset"].iloc[0]

            # Compare numerical TCP metrics.
            for metric in (
                "retransmission_count",
                "retransmitted_bytes_unique",
            ):
                x = pd.to_numeric(
                    a.get(metric, pd.Series(dtype=float)),
                    errors="coerce",
                ).dropna().to_numpy()

                y = pd.to_numeric(
                    b.get(metric, pd.Series(dtype=float)),
                    errors="coerce",
                ).dropna().to_numpy()

                if len(x) and len(y):
                    # Identical empirical samples have no observed difference.
                    if np.array_equal(np.sort(x), np.sort(y)):
                        p = 1.0
                    else:
                        p = float(
                            mannwhitneyu(
                                x,
                                y,
                                alternative="two-sided",
                            ).pvalue
                        )

                    rows.append({
                        **base,
                        "metric": metric,
                        "n_a": len(x),
                        "n_b": len(y),
                        "median_a": float(np.median(x)),
                        "median_b": float(np.median(y)),
                        "effect_cliffs_delta": _cliffs_delta(x, y),
                        "p_value": p,
                    })

            # Compare handshake success using Fisher's exact test.
            if "handshake_success" in sub.columns and len(a) and len(b):
                a_success = int(a["handshake_success"].eq(True).sum())
                b_success = int(b["handshake_success"].eq(True).sum())

                table = [
                    [a_success, len(a) - a_success],
                    [b_success, len(b) - b_success],
                ]

                _, p = fisher_exact(table)

                rows.append({
                    **base,
                    "metric": "handshake_success",
                    "n_a": len(a),
                    "n_b": len(b),
                    "success_a": a_success,
                    "success_b": b_success,
                    "p_value": float(p),
                })

    result = pd.DataFrame(rows)

    # Apply Holm correction across all generated comparisons.
    if not result.empty:
        result["p_holm"] = holm_adjust(
            result["p_value"].fillna(1).tolist()
        )

    return result
