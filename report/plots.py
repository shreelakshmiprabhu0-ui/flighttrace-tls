"""Publication-style descriptive plots for FlightTrace TLS.

Shows individual experimental observations and group medians.
No causal recovery-mechanism claims.
"""

from pathlib import Path

import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


CONFIG_ORDER = [
    ("X25519", "direct"),
    ("X25519", "forced_hrr"),
    ("X25519MLKEM768", "direct"),
    ("X25519MLKEM768", "forced_hrr"),
]

DIRECTIONS = [
    "both",
    "client_to_server",
    "server_to_client",
]

CONFIG_COLORS = {
    ("X25519", "direct"): "#2878B5",
    ("X25519", "forced_hrr"): "#E1812C",
    ("X25519MLKEM768", "direct"): "#3A923A",
    ("X25519MLKEM768", "forced_hrr"): "#C83E4D",
}

REPEAT_MARKERS = {
    1: "o",
    2: "s",
}


def short_name(key_exchange, handshake_mode):
    key = "X" if key_exchange == "X25519" else "Hybrid"
    mode = "D" if handshake_mode == "direct" else "HRR"
    return f"{key}-{mode}"


def config_color(key_exchange, handshake_mode):
    return CONFIG_COLORS[(key_exchange, handshake_mode)]


def repeat_marker(value):
    try:
        repeat = int(value)
    except (TypeError, ValueError):
        repeat = 1

    return REPEAT_MARKERS.get(repeat, "D")


def make_success_plot(df, out):
    required = {
        "loss_rate_percent",
        "loss_direction",
        "key_exchange",
        "handshake_mode",
        "handshake_success",
    }

    if not required.issubset(df.columns):
        return None

    data = df.dropna(subset=list(required)).copy()
    if data.empty:
        return None

    fig, axes = plt.subplots(
        1, 3, figsize=(16, 5), sharey=True
    )

    for ax, direction in zip(axes, DIRECTIONS):
        subset = data[data["loss_direction"] == direction]

        for key_exchange, mode in CONFIG_ORDER:
            group = subset[
                (subset["key_exchange"] == key_exchange)
                & (subset["handshake_mode"] == mode)
            ]

            if group.empty:
                continue

            summary = (
                group.groupby("loss_rate_percent")["handshake_success"]
                .agg(["mean", "count"])
                .reset_index()
                .sort_values("loss_rate_percent")
            )

            ax.plot(
                summary["loss_rate_percent"],
                summary["mean"],
                marker="o",
                linewidth=1.8,
                markersize=6,
                color=config_color(key_exchange, mode),
                label=short_name(key_exchange, mode),
            )

            for _, row in summary.iterrows():
                ax.annotate(
                    f"n={int(row['count'])}",
                    (row["loss_rate_percent"], row["mean"]),
                    xytext=(0, 8),
                    textcoords="offset points",
                    ha="center",
                    fontsize=8,
                )

        ax.set_title(direction.replace("_", " ").title())
        ax.set_xlabel("Configured packet loss (%)")
        ax.set_ylim(-0.05, 1.15)
        ax.set_xticks(sorted(subset["loss_rate_percent"].unique()))
        ax.grid(axis="y", alpha=0.25)

    axes[0].set_ylabel("Handshake success proportion")
    axes[-1].legend(title="Configuration", fontsize=8)

    fig.suptitle(
        "TLS 1.3 handshake success by configuration and loss direction"
    )
    fig.tight_layout()

    path = out / "success_rate.png"
    fig.savefig(path, dpi=250, bbox_inches="tight")
    plt.close(fig)
    return path


def make_metric_plot(df, out, metric, filename, title, ylabel):
    required = {
        metric,
        "loss_direction",
        "key_exchange",
        "handshake_mode",
        "loss_rate_percent",
    }

    if not required.issubset(df.columns):
        return None

    data = df.dropna(subset=list(required)).copy()
    if data.empty:
        return None

    data[metric] = pd.to_numeric(data[metric], errors="coerce")
    data = data.dropna(subset=[metric])

    if data.empty:
        return None

    if "repeat_index" not in data.columns:
        data["repeat_index"] = (
            data.groupby(
                [
                    "loss_direction",
                    "key_exchange",
                    "handshake_mode",
                    "loss_rate_percent",
                ]
            ).cumcount() + 1
        )

    fig, axes = plt.subplots(
        1, 3, figsize=(21, 7), sharey=False
    )

    for ax, direction in zip(axes, DIRECTIONS):
        subset = data[data["loss_direction"] == direction]

        categories = []

        for key_exchange, mode in CONFIG_ORDER:
            for loss in sorted(subset["loss_rate_percent"].unique()):
                group = subset[
                    (subset["key_exchange"] == key_exchange)
                    & (subset["handshake_mode"] == mode)
                    & (subset["loss_rate_percent"] == loss)
                ].sort_values("repeat_index")

                if not group.empty:
                    categories.append(
                        (key_exchange, mode, loss, group)
                    )

        positions = list(range(len(categories)))
        labels = []

        for x, (key_exchange, mode, loss, group) in zip(
            positions, categories
        ):
            color = config_color(key_exchange, mode)

            # Plot each experimental repetition separately.
            for _, row in group.iterrows():
                repeat = row["repeat_index"]

                try:
                    repeat_number = int(repeat)
                except (TypeError, ValueError):
                    repeat_number = 1

                # Small horizontal offset separates repeated runs.
                jitter = (repeat_number - 1.5) * 0.16

                ax.scatter(
                    x + jitter,
                    row[metric],
                    color=color,
                    marker=repeat_marker(repeat),
                    s=75,
                    edgecolors="black",
                    linewidths=0.45,
                    alpha=0.9,
                    zorder=3,
                )

            # Median uses the same configuration colour.
            median = group[metric].median()

            ax.hlines(
                median,
                x - 0.23,
                x + 0.23,
                color=color,
                linewidth=3,
                zorder=4,
            )

            labels.append(
                f"{short_name(key_exchange, mode)}\n"
                f"{loss:g}%  (n={len(group)})"
            )

        ax.set_xticks(positions)
        ax.set_xticklabels(
            labels,
            rotation=40,
            ha="right",
            fontsize=8,
        )

        ax.set_title(direction.replace("_", " ").title())
        ax.set_xlabel("Configuration / packet loss / sample size")
        ax.set_ylabel(ylabel)
        ax.grid(axis="y", alpha=0.25)
        ax.set_ylim(bottom=0)

        if categories:
            ax.set_xlim(-0.6, len(categories) - 0.4)

    # Configuration legend.
    config_handles = [
        plt.Line2D(
            [0], [0],
            color=CONFIG_COLORS[(key, mode)],
            marker="o",
            linewidth=2,
            label=short_name(key, mode),
        )
        for key, mode in CONFIG_ORDER
    ]

    # Repeat legend.
    repeat_handles = [
        plt.Line2D(
            [0], [0],
            color="black",
            marker=marker,
            linestyle="None",
            markersize=7,
            label=f"Repeat {repeat}",
        )
        for repeat, marker in REPEAT_MARKERS.items()
    ]

    fig.legend(
        handles=config_handles + repeat_handles,
        loc="upper center",
        bbox_to_anchor=(0.5, 0.94),
        ncol=6,
        frameon=False,
        fontsize=9,
    )

    fig.suptitle(
        f"{title}\n"
        "Dots = individual runs; horizontal marks = group medians",
        y=1.02,
    )

    fig.tight_layout(rect=[0, 0, 1, 0.87])

    path = out / filename
    fig.savefig(path, dpi=250, bbox_inches="tight")
    plt.close(fig)
    return path


def make_plots(df: pd.DataFrame, output_dir: str | Path):
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    created = []

    if df.empty:
        return created

    success = make_success_plot(df, out)
    if success:
        created.append(success)

    # Latency is deliberately omitted when actual measurements are absent.
    if (
        "handshake_duration_ms" in df
        and df["handshake_duration_ms"].notna().any()
    ):
        group = df.dropna(subset=["handshake_duration_ms"])
        fig, ax = plt.subplots(figsize=(9, 5))

        grouped = group.groupby(
            ["key_exchange", "handshake_mode"]
        )["handshake_duration_ms"]

        values = [items.tolist() for _, items in grouped]
        labels = [
            short_name(key, mode)
            for key, mode in grouped.groups.keys()
        ]

        ax.boxplot(values, tick_labels=labels, showfliers=False)
        ax.set_ylabel("Handshake duration (ms)")
        ax.set_title("Successful TLS 1.3 handshake duration")
        fig.tight_layout()

        path = out / "handshake_latency.png"
        fig.savefig(path, dpi=250, bbox_inches="tight")
        plt.close(fig)
        created.append(path)

    else:
        (
            out / "handshake_latency_NOT_MEASURED.txt"
        ).write_text(
            "Real handshake duration is unavailable. "
            "No latency plot was generated.\n",
            encoding="utf-8",
        )

    plots = [
        (
            "retransmission_count",
            "retransmissions.png",
            "TCP retransmission candidates",
            "Retransmission candidates (count)",
        ),
        (
            "retransmitted_bytes_unique",
            "retransmitted_bytes.png",
            "Unique TCP retransmitted bytes",
            "Unique retransmitted bytes",
        ),
        (
            "duplicate_ack_candidate_count",
            "duplicate_ack_candidates.png",
            "TCP duplicate ACK candidates",
            "Duplicate ACK candidates (count)",
        ),
    ]

    for metric, filename, title, ylabel in plots:
        path = make_metric_plot(
            df, out, metric, filename, title, ylabel
        )

        if path:
            created.append(path)

    return created
