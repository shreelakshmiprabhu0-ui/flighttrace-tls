"""Predefined pairwise comparisons with Holm family-wise correction."""
from __future__ import annotations
import itertools
import numpy as np
import pandas as pd
from scipy.stats import mannwhitneyu, fisher_exact


def holm_adjust(p_values):
    p=np.asarray(p_values,dtype=float); m=len(p)
    order=np.argsort(p); adjusted=np.empty(m); running=0.
    for rank,idx in enumerate(order):
        running=max(running,(m-rank)*p[idx]); adjusted[idx]=min(1.,running)
    return adjusted.tolist()


def _cliffs_delta(a,b):
    a=np.asarray(a); b=np.asarray(b)
    if not len(a) or not len(b): return None
    # Efficient enough for the modest run-level datasets expected here.
    greater=sum(np.sum(x>b) for x in a); less=sum(np.sum(x<b) for x in a)
    return float((greater-less)/(len(a)*len(b)))


def compare_groups(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty: return pd.DataFrame()
    specs=[("handshake_mode","direct","forced_hrr"),("key_exchange","X25519","X25519MLKEM768"),
           ("loss_direction","client_to_server","server_to_client")]
    rows=[]
    strata=[c for c in ["loss_rate_percent"] if c in df]
    for factor,left,right in specs:
        if factor not in df: continue
        for stratum, sub in df.groupby(strata,dropna=False) if strata else [(None,df)]:
            base={"comparison":factor,"group_a":left,"group_b":right,"stratum":str(stratum)}
            a=sub[sub[factor]==left]; b=sub[sub[factor]==right]
            for metric in ["retransmission_count","retransmitted_bytes_unique"]:
                x=pd.to_numeric(a.get(metric,pd.Series(dtype=float)),errors="coerce").dropna().to_numpy()
                y=pd.to_numeric(b.get(metric,pd.Series(dtype=float)),errors="coerce").dropna().to_numpy()
                if len(x) and len(y):
                    p=float(mannwhitneyu(x,y,alternative="two-sided").pvalue)
                    rows.append({**base,"metric":metric,"n_a":len(x),"n_b":len(y),"median_a":float(np.median(x)),"median_b":float(np.median(y)),"effect_cliffs_delta":_cliffs_delta(x,y),"p_value":p})
            if "handshake_success" in sub and len(a) and len(b):
                a_s=int(a.handshake_success.eq(True).sum()); b_s=int(b.handshake_success.eq(True).sum())
                table=[[a_s,len(a)-a_s],[b_s,len(b)-b_s]]
                _,p=fisher_exact(table)
                rows.append({**base,"metric":"handshake_success","n_a":len(a),"n_b":len(b),"success_a":a_s,"success_b":b_s,"p_value":float(p)})
    result=pd.DataFrame(rows)
    if not result.empty: result["p_holm"] = holm_adjust(result.p_value.fillna(1).tolist())
    return result
