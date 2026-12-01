"""Small, deterministic trained models for aggregate metric research.

No network, pickles, external model execution, endpoint identifiers, or
attack classification. Outputs are research indicators, not probabilities
of compromise. Labels are NAB anomaly windows, not security incidents.
"""
import csv
import hashlib
import json
import math
import random
import statistics
from datetime import datetime
from pathlib import Path

FEATURES=("log_relative_median","log_change","log_prior_dispersion")
WINDOW=20
SEED=42
TRAIN="ec2_network_in_257a54.csv"
TEST="ec2_network_in_5abac7.csv"
ROOT=Path(__file__).resolve().parent/"benchmarks"/"nab"


def sigmoid(x):
    return 1/(1+math.exp(-max(-40,min(40,x))))


def features(values):
    """Only the current value and strictly earlier values; no future context."""
    if len(values)>10000 or any(type(x) not in (int,float) or not math.isfinite(x) or not 0<=x<=1e12 for x in values):
        raise ValueError("Expected bounded nonnegative aggregate metrics")
    logs=[math.log1p(x) for x in values]
    return [(i,(logs[i]-statistics.median(logs[i-WINDOW:i]),
                logs[i]-logs[i-1],
                statistics.pstdev(logs[i-WINDOW:i]))) for i in range(WINDOW,len(logs))]


def read_points(path):
    """Preserve source files, collapse equal timestamps using the median."""
    grouped={}
    last=None
    with Path(path).open(encoding="utf8",newline="") as stream:
        for row in csv.DictReader(stream):
            stamp=datetime.fromisoformat(row["timestamp"])
            value=float(row["value"])
            if last is not None and stamp<last:
                raise ValueError("Decreasing timestamps")
            if not math.isfinite(value) or not 0<=value<=1e12:
                raise ValueError("Invalid metric")
            grouped.setdefault(stamp,[]).append(value)
            last=stamp
    return list(grouped),[statistics.median(v) for v in grouped.values()],sum(len(v)-1 for v in grouped.values())


def load_series(path, windows):
    times,vals,_=read_points(path)
    intervals=[(datetime.fromisoformat(a),datetime.fromisoformat(b)) for a,b in windows]
    return [(x,int(any(a<=times[i]<=b for a,b in intervals))) for i,x in features(vals)]


def scale(rows):
    means=[statistics.mean(x[j] for x,_ in rows) for j in range(3)]
    std=[max(statistics.pstdev(x[j] for x,_ in rows),1e-6) for j in range(3)]
    return means,std


def transform(x,means,std):
    return [max(-10,min(10,(v-m)/s)) for v,m,s in zip(x,means,std)]


def fit(rows,kind):
    """SGD with fixed seed and class-balanced loss; no holdout access."""
    if kind not in ("logistic","mlp") or not rows or len({y for _,y in rows})!=2:
        raise ValueError("Training needs both classes and a supported model")
    rng=random.Random(SEED)
    means,std=scale(rows)
    data=[(transform(x,means,std),y) for x,y in rows]
    positives=sum(y for _,y in data)
    weights=[len(data)/(2*(len(data)-positives)),len(data)/(2*positives)]
    if kind=="logistic":
        w=[0.0]*3;b=0.0
        for epoch in range(30):
            rng.shuffle(data)
            for x,y in data:
                err=(sigmoid(sum(a*v for a,v in zip(w,x))+b)-y)*weights[y]
                lr=.015/(1+epoch/10)
                for j in range(3):
                    w[j]-=lr*(err*x[j]+.001*w[j])
                b-=lr*err
        params={"w":w,"b":b}
    else:
        h=6
        w=[[rng.uniform(-.2,.2) for _ in range(3)] for _ in range(h)]
        b=[0.0]*h
        out=[rng.uniform(-.2,.2) for _ in range(h)]
        bias=0.0
        for epoch in range(35):
            rng.shuffle(data)
            for x,y in data:
                a=[math.tanh(sum(v*z for v,z in zip(row,x))+offset) for row,offset in zip(w,b)]
                err=(sigmoid(sum(v*z for v,z in zip(out,a))+bias)-y)*weights[y]
                hidden=[err*v*(1-z*z) for v,z in zip(out,a)]
                lr=.01/(1+epoch/10)
                for i in range(h):
                    out[i]-=lr*(err*a[i]+.001*out[i])
                    b[i]-=lr*hidden[i]
                    for j in range(3):
                        w[i][j]-=lr*(hidden[i]*x[j]+.001*w[i][j])
                bias-=lr*err
        params={"w":w,"b":b,"out":out,"bias":bias}
    return {"kind":kind,"features":list(FEATURES),"means":means,"std":std,**params}


def score(model,x):
    if len(x)!=3 or any(not math.isfinite(v) for v in x):
        raise ValueError("Invalid features")
    v=transform(x,model["means"],model["std"])
    if model["kind"]=="logistic":
        return sigmoid(sum(a*b for a,b in zip(model["w"],v))+model["b"])
    if model["kind"]=="mlp":
        a=[math.tanh(sum(z*u for z,u in zip(row,v))+bias) for row,bias in zip(model["w"],model["b"])]
        return sigmoid(sum(z*u for z,u in zip(a,model["out"]))+model["bias"])
    raise ValueError("Unsupported model")


def evaluate(rows,model=None):
    # Baseline is a predeclared rule, no holdout tuning.
    scores=[(score(model,x) if model else float(abs(x[0])>=2),y) for x,y in rows]
    tp=sum(p>=.5 and y==1 for p,y in scores)
    fp=sum(p>=.5 and y==0 for p,y in scores)
    tn=sum(p<.5 and y==0 for p,y in scores)
    fn=sum(p<.5 and y==1 for p,y in scores)
    div=lambda a,b:a/b if b else None
    precision,recall=div(tp,tp+fp),div(tp,tp+fn)
    return {"n":len(rows),"tp":tp,"fp":fp,"tn":tn,"fn":fn,
            "precision":precision,"recall":recall,"f1":div(2*tp,2*tp+fp+fn),
            "false_positive_rate":div(fp,fp+tn)}


def run(root=ROOT):
    root=Path(root)
    windows=json.loads((root/"windows.json").read_text())
    train=load_series(root/TRAIN,windows[TRAIN])
    test=load_series(root/TEST,windows[TEST])
    models=[fit(train,k) for k in ("logistic","mlp")]
    metrics={"fixed_rule":evaluate(test)}
    metrics.update({m["kind"]:evaluate(test,m) for m in models})
    return {"schema":"svx-model-research-v1","seed":SEED,"window":WINDOW,
            "train_series":TRAIN,"holdout_series":TEST,"training_rows":len(train),
            "training_positive_rows":sum(y for _,y in train),
            "collapsed_duplicate_rows":{name:read_points(root/name)[2] for name in (TRAIN,TEST)},
            "input_sha256":{name:hashlib.sha256((root/name).read_bytes()).hexdigest() for name in (TRAIN,TEST,"windows.json")},
            "models":models,"holdout_metrics":metrics,
            "limitations":"Two public aggregate series, anomaly-window labels, fixed threshold, not official NAB scoring; no security or malware detection validity. Models are experimental and not approved for operational scoring."}


if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser()
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    result=run()
    with args.output.open("x",encoding="utf8") as stream:
        json.dump(result,stream,indent=2,allow_nan=False)
        stream.write("\n")
    print(json.dumps({"training_rows":result["training_rows"],"holdout_metrics":result["holdout_metrics"]},indent=2))
