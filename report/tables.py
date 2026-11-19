"""Export concise CSV and Markdown result tables."""
from pathlib import Path
import pandas as pd


def write_table(df: pd.DataFrame, path: str | Path):
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    if path.suffix.lower()=='.csv': df.to_csv(path,index=False)
    else:
        try: path.write_text(df.to_markdown(index=False),encoding='utf-8')
        except ImportError: path.write_text(df.to_string(index=False),encoding='utf-8')
    return path
