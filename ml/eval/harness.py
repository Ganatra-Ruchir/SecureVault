"""Aggregate evaluation for a frozen scam model's externally scored JSONL.

No training or message text accepted. Holdout ownership and independence
must be established outside this program. Run offline with a pre-registered
threshold and the expected SHA256 of the exact predictions file.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path

LANGUAGES = frozenset(("hi","gu","mr","ta","te","bn","kn","ml","pa","en","hinglish","other"))
TYPES = frozenset(("kyc","upi","courier","utility","digital-arrest","job","investment","loan","lottery","family","remote-access","sextortion","romance","credentials","refund","apk","transactional","promotional","personal","government","other"))
MAX_FILE = 64 * 1024 * 1024
FIELDS = {"id","campaign","label","language","type","probability"}


def metrics(rows, threshold):
    tp=fp=tn=fn=0
    for row in rows:
        positive=row["probability"] >= threshold
        if row["label"]==1:
            tp+=positive
            fn+=not positive
        else:
            fp+=positive
            tn+=not positive
    def div(n,d):
        return n/d if d else None
    # Average precision with ties treated as a group, not an arbitrary ordering.
    positives=tp+fn
    cumulative_p=cumulative_n=0
    ap=0.
    ordered=sorted(rows,key=lambda row:row["probability"],reverse=True)
    from itertools import groupby
    for _, group in groupby(ordered,key=lambda row:row["probability"]):
        group=list(group)
        p=sum(row["label"] for row in group)
        cumulative_p+=p
        cumulative_n+=len(group)-p
        if positives:
            ap+=(p/positives)*cumulative_p/(cumulative_p+cumulative_n)
    bins=[[] for _ in range(15)]
    for row in rows:
        bins[min(14,int(row["probability"]*15))].append(row)
    ece=sum(len(g)*abs(sum(x["probability"] for x in g)/len(g)-sum(x["label"] for x in g)/len(g)) for g in bins if g)
    return {"n":len(rows),"tp":tp,"fp":fp,"tn":tn,"fn":fn,
            "recall":div(tp,tp+fn),"fpr":div(fp,fp+tn),"precision":div(tp,tp+fp),
            "f1":div(2*tp,2*tp+fp+fn),"average_precision":ap if positives else None,
            "ece":ece/len(rows) if rows else None}


def load_predictions(path, expected_sha):
    if not isinstance(expected_sha,str) or len(expected_sha)!=64:
        raise ValueError("Expected SHA-256 required")
    with Path(path).open("rb") as stream:
        raw=stream.read(MAX_FILE+1)
    if len(raw)>MAX_FILE or hashlib.sha256(raw).hexdigest()!=expected_sha.lower():
        raise ValueError("Prediction file size or SHA-256 mismatch")
    rows=[]
    seen=set()
    for line in raw.splitlines():
        if len(line)>2048:
            raise ValueError("Oversized row")
        row=json.loads(line)
        if not isinstance(row,dict) or set(row)!=FIELDS:
            raise ValueError("Unexpected fields; do not include text or personal data")
        if not all(isinstance(row[k],str) and 1<=len(row[k])<=128 and row[k].isascii() and all(c.isalnum() or c in "-_" for c in row[k]) for k in ("id","campaign")):
            raise ValueError("Invalid pseudonymous identifier")
        if row["id"] in seen:
            raise ValueError("Duplicate prediction")
        seen.add(row["id"])
        if type(row["label"]) is not int or row["label"] not in (0,1) or row["language"] not in LANGUAGES or row["type"] not in TYPES:
            raise ValueError("Invalid label or taxonomy")
        p=row["probability"]
        if type(p) not in (int,float) or not math.isfinite(p) or not 0<=p<=1:
            raise ValueError("Invalid probability")
        rows.append(row)
    if not rows:
        raise ValueError("No predictions")
    return rows


def report(rows, threshold):
    if type(threshold) not in (float,int) or not math.isfinite(threshold) or not 0<=threshold<=1:
        raise ValueError("Invalid pre-registered threshold")
    overall=metrics(rows,threshold)
    return {"threshold":threshold,"overall":overall,
            "by_language":{k:metrics([r for r in rows if r["language"]==k],threshold) for k in sorted(LANGUAGES)},
            "by_type":{k:metrics([r for r in rows if r["type"]==k],threshold) for k in sorted(TYPES)},
            "campaign_count":len({r["campaign"] for r in rows}),
            "limitations":"Descriptive scores only. Independent custody, campaign/time separation, representative sampling and campaign-cluster confidence intervals require separate evidence. No release gate is certified."}


def main():
    p=argparse.ArgumentParser()
    p.add_argument("predictions")
    p.add_argument("--sha256",required=True)
    p.add_argument("--threshold",type=float,required=True)
    args=p.parse_args()
    result=report(load_predictions(args.predictions,args.sha256),args.threshold)
    result["predictions_sha256"]=args.sha256.lower()
    print(json.dumps(result,indent=2,allow_nan=False))


if __name__=="__main__":
    main()
