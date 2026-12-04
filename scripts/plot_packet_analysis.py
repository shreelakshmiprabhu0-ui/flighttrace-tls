"""Plot the historical packet-analysis summary without overwriting reports by default."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path
from collections import defaultdict


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path("data/packet_analysis_summary.csv"))
    parser.add_argument("--output-dir", type=Path, default=Path("reports/packet_analysis_graphs"))
    parser.add_argument("--overwrite", action="store_true", help="Replace the three SVGs if they already exist.")
    args = parser.parse_args()
    csv_file = args.input
    output_dir = args.output_dir
    if output_dir.is_symlink():
        parser.error("output directory must not be a symlink")
    expected_outputs = [
        output_dir / "retransmissions_vs_loss.svg",
        output_dir / "duplicate_acks_vs_loss.svg",
        output_dir / "configuration_comparison.svg",
    ]
    symlink_outputs = [path for path in expected_outputs if path.is_symlink()]
    if symlink_outputs:
        parser.error("plot output files must not be symlinks: " + ", ".join(map(str, symlink_outputs)))
    collisions = [path for path in expected_outputs if path.exists()]
    if collisions and not args.overwrite:
        parser.error("plot outputs already exist: " + ", ".join(map(str, collisions)) + "; choose another --output-dir or pass --overwrite")
    if not csv_file.is_file():
        parser.error(f"input CSV not found: {csv_file}")
    output_dir.mkdir(parents=True, exist_ok=True)

    data = defaultdict(lambda: {
        "retransmissions": [],
        "duplicate_acks": []
    })

    with csv_file.open("r", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            config = row["config_id"]
            loss = float(row["loss_rate_percent"])

            data[(config, loss)]["retransmissions"].append(
                int(row["retransmission_count"] or 0)
            )
            data[(config, loss)]["duplicate_acks"].append(
                int(row["duplicate_ack_count"] or 0)
            )

    configs = ["C1", "C2", "C3", "C4"]
    loss_levels = [0, 1, 3, 5]

    labels = {
        "C1": "X25519 Direct",
        "C2": "X25519 Forced HRR",
        "C3": "ML-KEM Direct",
        "C4": "ML-KEM Forced HRR"
    }

    colors = ["#2563eb", "#dc2626", "#16a34a", "#9333ea"]

    def avg(values):
        return sum(values) / len(values) if values else 0

    def create_line_chart(metric, title, ylabel, filename):
        width, height = 900, 520
        left, right, top, bottom = 90, 40, 85, 90
        plot_w = width - left - right
        plot_h = height - top - bottom

        values = [
            avg(data[(c, loss)][metric])
            for c in configs
            for loss in loss_levels
        ]

        max_value = max(values, default=0)
        max_value = max(1, int(max_value + 0.99))
        max_value = max_value * 1.2

        def x_pos(loss):
            return left + (loss / 5) * plot_w

        def y_pos(value):
            return top + plot_h - (value / max_value) * plot_h

        parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
            '<rect width="100%" height="100%" fill="white"/>',
            f'<text x="{width/2}" y="38" text-anchor="middle" font-size="22" font-weight="bold">{title}</text>',
            f'<text x="22" y="{height/2}" transform="rotate(-90 22 {height/2})" text-anchor="middle" font-size="15">{ylabel}</text>',
            f'<text x="{width/2}" y="{height-20}" text-anchor="middle" font-size="15">Configured Packet Loss (%)</text>'
        ]

        for tick in range(6):
            value = max_value * tick / 5
            y = y_pos(value)
            parts.append(f'<line x1="{left}" y1="{y}" x2="{width-right}" y2="{y}" stroke="#dddddd"/>')
            parts.append(f'<text x="{left-12}" y="{y+5}" text-anchor="end" font-size="12">{value:.1f}</text>')

        for loss in loss_levels:
            x = x_pos(loss)
            parts.append(f'<line x1="{x}" y1="{top}" x2="{x}" y2="{top+plot_h}" stroke="#eeeeee"/>')
            parts.append(f'<text x="{x}" y="{top+plot_h+25}" text-anchor="middle" font-size="13">{loss}%</text>')

        for config, color in zip(configs, colors):
            points = []
            for loss in loss_levels:
                value = avg(data[(config, loss)][metric])
                points.append((x_pos(loss), y_pos(value)))

            point_string = " ".join(f"{x},{y}" for x, y in points)
            parts.append(f'<polyline points="{point_string}" fill="none" stroke="{color}" stroke-width="3"/>')

            for x, y in points:
                parts.append(f'<circle cx="{x}" cy="{y}" r="5" fill="{color}"/>')

        legend_y = height - 55
        for i, config in enumerate(configs):
            x = 110 + i * 195
            parts.append(f'<line x1="{x}" y1="{legend_y}" x2="{x+25}" y2="{legend_y}" stroke="{colors[i]}" stroke-width="4"/>')
            parts.append(f'<text x="{x+32}" y="{legend_y+5}" font-size="12">{labels[config]}</text>')

        parts.append("</svg>")
        (output_dir / filename).write_text("\n".join(parts), encoding="utf-8")
        print("Created:", filename)

    create_line_chart(
        "retransmissions",
        "TCP Retransmission Candidates vs Packet Loss",
        "Average candidates per run",
        "retransmissions_vs_loss.svg"
    )

    create_line_chart(
        "duplicate_acks",
        "TCP Duplicate ACK Candidates vs Packet Loss",
        "Average candidates per run",
        "duplicate_acks_vs_loss.svg"
    )

    # Overall configuration comparison
    means = {}
    for config in configs:
        values = []
        for loss in loss_levels:
            values.extend(data[(config, loss)]["retransmissions"])
        means[config] = avg(values)

    width, height = 900, 500
    bar_width = 110
    max_value = max(means.values(), default=0)
    max_value = max(1, max_value * 1.2)
    base_y = 390
    chart_height = 280

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">',
        '<rect width="100%" height="100%" fill="white"/>',
        '<text x="450" y="40" text-anchor="middle" font-size="22" font-weight="bold">Overall TCP Retransmission Candidate Comparison</text>',
        '<text x="450" y="475" text-anchor="middle" font-size="15">TLS Configuration</text>'
    ]

    for i, config in enumerate(configs):
        x = 110 + i * 190
        value = means[config]
        bar_height = value / max_value * chart_height
        y = base_y - bar_height

        parts.append(f'<rect x="{x}" y="{y}" width="{bar_width}" height="{bar_height}" fill="{colors[i]}"/>')
        parts.append(f'<text x="{x+bar_width/2}" y="{y-10}" text-anchor="middle" font-size="14">{value:.3f}</text>')
        parts.append(f'<text x="{x+bar_width/2}" y="{base_y+25}" text-anchor="middle" font-size="14">{config}</text>')
        parts.append(f'<text x="{x+bar_width/2}" y="{base_y+45}" text-anchor="middle" font-size="11">{labels[config]}</text>')

    parts.append("</svg>")

    (output_dir / "configuration_comparison.svg").write_text(
        "\n".join(parts), encoding="utf-8"
    )

    print("Created: configuration_comparison.svg")
    print("\nAll three graphs saved in:", output_dir)


if __name__ == "__main__":
    main()
