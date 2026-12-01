"""CPU utilization research, separate from the frozen network benchmark.

Causal features, whole-series partitions, validation-only threshold choice.
No operational inference or security attribution. Outputs are research artifacts.
"""
import hashlib
import json
import math
import random
import statistics as st
from datetime import datetime
from pathlib import Path

from research_model import read_points, sigmoid

ROOT=Path(__file__).resolve().parent/"benchmarks"/"nab-cpu"
NAMES=("relative","change","prior_dispersion","absolute_deviation","prior_drift","recent_fraction_high","level")
WINDOW=40
FPR_BUDGET=.05


def feature_rows(values):
    if len(values)>10000 or any(type(v) not in (int,float) or not math.isfinite(v) or not 0<=v<=100 for v in values):
        raise ValueError("Expected CPU utilization in percent")
    logs=[math.log1p(v) for v in values]
    out=[]
    for i in range(WINDOW,len(logs)):
        past=logs[i-WINDOW:i]
        med=st.median(past)
        mad=st.median(abs(v-med) for v in past)
        x=logs[i]
        out.append((i,(x-med,x-past[-1],st.pstdev(past),
                       min(12,abs(x-med)/max(.05,mad)),
                       st.median(past[-10:])-st.median(past[:20]),
                       sum(v>med+.5 for v in past[-10:])/10,
                       x)))
    return out


def load(path,windows):
    t,v,duplicates=read_points(path)
    intervals=[(datetime.fromisoformat(a),datetime.fromisoformat(b)) for a,b in windows]
    rows=[(x,int(any(a<=t[i]<=b for a,b in intervals))) for i,x in feature_rows(v)]
    return rows,duplicates


def fit(rows):
    if len({y for _,y in rows})!=2:
        raise ValueError("Both classes required")
    d=len(NAMES)
    means=[st.mean(x[j] for x,_ in rows) for j in range(d)]
    scales=[max(st.pstdev(x[j] for x,_ in rows),1e-6) for j in range(d)]
    def transform(x):
        return [max(-8,min(8,(a-b)/s)) for a,b,s in zip(x,means,scales)]
    data=[(transform(x),y) for x,y in rows]
    rng=random.Random(42)
    w=[0.]*d
    bias=0.
    # Unweighted regularized likelihood; do not use the test distribution.
    for epoch in range(25):
        rng.shuffle(data)
        lr=.008/(1+epoch/8)
        for x,y in data:
            error=sigmoid(sum(a*b for a,b in zip(w,x))+bias)-y
            for j in range(d):
                w[j]-=lr*(error*x[j]+.003*w[j])
            bias-=lr*error
    return {"weights":w,"bias":bias,"means":means,"scales":scales,"features":list(NAMES)}


def predict(model,x):
    z=[max(-8,min(8,(a-b)/s)) for a,b,s in zip(x,model["means"],model["scales"])]
    return sigmoid(sum(a*b for a,b in zip(model["weights"],z))+model["bias"])


def counts(scored,threshold):
    tp=fp=tn=fn=0
    for s,y in scored:
        if s>=threshold:
            if y:tp+=1
            else:fp+=1
        elif y:fn+=1
        else:tn+=1
    div=lambda a,b:a/b if b else None
    return {"n":tp+fp+tn+fn,"tp":tp,"fp":fp,"tn":tn,"fn":fn,
            "precision":div(tp,tp+fp),"recall":div(tp,tp+fn),
            "f1":div(2*tp,2*tp+fp+fn),"fpr":div(fp,fp+tn)}


def calibrate(validation):
    """Maximize validation recall at <=5% validation FPR; no test access."""
    if len({y for _,y in validation})!=2:
        raise ValueError("Validation needs positive and negative labels")
    candidates=[i/100 for i in range(101)]+[1.01]
    allowed=[]
    for threshold in candidates:
        c=counts(validation,threshold)
        if c["fpr"]<=FPR_BUDGET:
            allowed.append((c["recall"],-c["fpr"],threshold))
    return max(allowed)[2]


def run(root=ROOT):
    root=Path(root)
    manifest=json.loads((root/"manifest.json").read_text())
    split=manifest["split"]
    names=[n for part in ("train","validation","test") for n in split[part]]
    if len(names)!=len(set(names)):
        raise ValueError("Partitions overlap")
    # Load only training and validation before freezing threshold.
    data={};duplicates={}
    for n in split["train"]+split["validation"]:
        data[n],duplicates[n]=load(root/n,manifest["windows"][n])
    training=[r for n in split["train"] for r in data[n]]
    validation=[r for n in split["validation"] for r in data[n]]
    model=fit(training)
    val=[(predict(model,x),y) for x,y in validation]
    threshold=calibrate(val)
    for n in split["test"]:
        data[n],duplicates[n]=load(root/n,manifest["windows"][n])
    scored={n:[(predict(model,x),y) for x,y in data[n]] for n in split["test"]}
    baseline={n:[(float(abs(x[0])>=.5),y) for x,y in data[n]] for n in split["test"]}
    return {"schema":"svx-cpu-research-v2","split":split,"model":model,
            "threshold":threshold,"validation_fpr_budget":FPR_BUDGET,
            "training_rows":len(training),"validation":counts(val,threshold),
            "test":counts([r for n in split["test"] for r in scored[n]],threshold),
            "baseline_test":counts([r for n in split["test"] for r in baseline[n]],.5),
            "by_series":{n:counts(scored[n],threshold) for n in split["test"]},
            "duplicate_rows":duplicates,
            "source_hashes":{n:hashlib.sha256((root/n).read_bytes()).hexdigest() for n in names+["manifest.json"]},
            "limitations":"CPU aggregate anomaly-window labels, same public corpus; no security verdict, no cross-metric improvement claim, no guarantee of test FPR budget."}


if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    result=run()
    with args.output.open("x",encoding="utf8") as stream:
        json.dump(result,stream,indent=2,allow_nan=False)
    print(json.dumps({k:result[k] for k in ("training_rows","threshold","validation","test","baseline_test","by_series")},indent=2))
