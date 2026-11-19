"""Publication-style descriptive plots. No causal recovery-mechanism claims."""
from pathlib import Path
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt


def make_plots(df: pd.DataFrame, output_dir: str | Path):
    out=Path(output_dir); out.mkdir(parents=True,exist_ok=True); created=[]
    if df.empty: return created
    # Success-rate plot
    if {'loss_rate_percent','handshake_success'}.issubset(df.columns):
        g=df.groupby('loss_rate_percent').handshake_success.agg(['mean','count']).reset_index()
        fig,ax=plt.subplots(figsize=(7,4)); ax.plot(g.loss_rate_percent,g['mean'],marker='o')
        ax.set(xlabel='Configured packet loss (%)',ylabel='Handshake success proportion',ylim=(0,1.05),title='Handshake success by configured loss')
        for _,r in g.iterrows(): ax.annotate(f"n={int(r['count'])}",(r.loss_rate_percent,r['mean']))
        fig.tight_layout(); p=out/'success_rate.png'; fig.savefig(p,dpi=180); plt.close(fig); created.append(p)
    # Latency is intentionally skipped while unavailable.
    if 'handshake_duration_ms' in df and df.handshake_duration_ms.notna().any():
        g=df.groupby(['key_exchange','handshake_mode'],dropna=False).handshake_duration_ms.apply(list)
        fig,ax=plt.subplots(figsize=(8,4)); ax.boxplot(g.tolist(),labels=[str(k) for k in g.index],showfliers=False)
        ax.set(ylabel='Handshake duration (ms)',title='Successful handshake duration'); ax.tick_params(axis='x',rotation=20)
        fig.tight_layout(); p=out/'handshake_latency.png'; fig.savefig(p,dpi=180); plt.close(fig); created.append(p)
    else:
        (out/'handshake_latency_NOT_MEASURED.txt').write_text('Handshake duration is not emitted by the real adapter; no latency plot generated.\n',encoding='utf-8')
    for metric,filename,label in [('retransmission_count','retransmissions.png','TCP retransmission candidates (count)'),('retransmitted_bytes_unique','retransmitted_bytes.png','Unique retransmitted bytes (bytes)')]:
        if metric not in df or not df[metric].notna().any(): continue
        keys=[k for k in ['key_exchange','handshake_mode','loss_rate_percent','loss_direction'] if k in df]
        g=df.groupby(keys,dropna=False)[metric].agg(['median','count']).reset_index()
        fig,ax=plt.subplots(figsize=(9,4)); x=range(len(g)); ax.bar(list(x),g['median'])
        ax.set_xticks(list(x),[', '.join(str(r[k]) for k in keys) for _,r in g.iterrows()],rotation=35,ha='right')
        ax.set(ylabel=label,title=f'{label} by condition'); fig.tight_layout()
        p=out/filename; fig.savefig(p,dpi=180); plt.close(fig); created.append(p)
    return created
