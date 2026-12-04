"""Export concise CSV and Markdown result tables."""
from pathlib import Path
import pandas as pd


def markdown_table(df: pd.DataFrame) -> str:
    """Render a Markdown table without displaying missing values as NaN."""
    display_df = df.astype(object).where(pd.notna(df), "")

    try:
        return display_df.to_markdown(index=False)
    except ImportError:
        return display_df.to_string(index=False)


def write_table(df: pd.DataFrame, path: str | Path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    if path.suffix.lower() == ".csv":
        df.to_csv(path, index=False)
    else:
        path.write_text(markdown_table(df), encoding="utf-8")

    return path
