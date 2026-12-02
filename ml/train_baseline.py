"""Train an honest offline character n-gram baseline on authorized JSONL.

No download, message logging, model pickle, or synthetic evaluation claims.
Split dates and threshold are chosen before seeing the held-out scores.
"""
import argparse
import hashlib
import json
import math
import re
import unicodedata
from datetime import date, timedelta
from pathlib import Path
from ml.eval.harness import report, LANGUAGES, TYPES

MAX_BYTES = 64 * 1024 * 1024
MAX_ROWS = 100000
FIELDS = {"id","campaign","date","label","language","type","text"}


def normalize(value):
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split())


def load(path, expected_sha):
    with Path(path).open("rb") as f:
        raw = f.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES or hashlib.sha256(raw).hexdigest()!=expected_sha.lower():
        raise ValueError("Authorized dataset SHA-256 or size mismatch")
    rows=[]
    ids=set()
    for line in raw.splitlines():
        if len(line)>32768 or len(rows)>=MAX_ROWS:
            raise ValueError("Dataset limits exceeded")
        row=json.loads(line)
        if not isinstance(row,dict) or set(row)!=FIELDS:
            raise ValueError("Invalid dataset schema")
        if any(not isinstance(row[k],str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}",row[k]) for k in ("id","campaign")) or row["id"] in ids:
            raise ValueError("Invalid or duplicate pseudonymous ID")
        if type(row["label"]) is not int or row["label"] not in (0,1) or row["language"] not in LANGUAGES or row["type"] not in TYPES:
            raise ValueError("Unknown taxonomy or label")
        if not isinstance(row["text"],str) or not 1<=len(row["text"])<=4096 or not normalize(row["text"]):
            raise ValueError("Invalid text")
        row["date"]=date.fromisoformat(row["date"])
        ids.add(row["id"])
        rows.append(row)
    return rows


def split(rows, cutoff, gap_days=30):
    if type(gap_days) is not int or gap_days<30:
        raise ValueError("At least 30 days of temporal separation required")
    train=[r for r in rows if r["date"]<cutoff]
    test=[r for r in rows if r["date"]>=cutoff+timedelta(days=gap_days)]
    if not train or not test or {r["label"] for r in train}!={0,1} or {r["label"] for r in test}!={0,1}:
        raise ValueError("Both partitions require both labels")
    if {r["campaign"] for r in train}&{r["campaign"] for r in test}:
        raise ValueError("Campaign leakage: reassign campaigns before training")
    if {normalize(r["text"]) for r in train}&{normalize(r["text"]) for r in test}:
        raise ValueError("Exact normalized text leakage")
    return train,test,len(rows)-len(train)-len(test)


def fit_evaluate(train,test,threshold):
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    if not math.isfinite(threshold) or not 0<=threshold<=1:
        raise ValueError("Threshold must be pre-registered")
    vectorizer=TfidfVectorizer(analyzer="char",ngram_range=(3,5),max_features=20000,sublinear_tf=True,lowercase=False)
    x=vectorizer.fit_transform([normalize(r["text"]) for r in train])
    model=LogisticRegression(class_weight="balanced",max_iter=1000,random_state=23)
    model.fit(x,[r["label"] for r in train])
    scores=model.predict_proba(vectorizer.transform([normalize(r["text"]) for r in test]))[:,1]
    def rows_for(values):
        return [{**{k:r[k] for k in ("id","campaign","label","language","type")},"probability":float(p)} for r,p in zip(test,values)]
    result=report(rows_for(scores),threshold)
    result["always_ham"]=report(rows_for([0.]*len(test)),1.)["overall"]
    result["rule_baseline"]=report(rows_for([float(__import__("scam_assistant").review_message(r["text"])["status"]=="review") for r in test]),.5)["overall"]
    result["training_rows"]=len(train)
    result["limitation"]="Development baseline only; not independently held-out, calibrated, or validated against near-duplicate campaigns. No model artifact is deployed."
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("dataset")
    p.add_argument("--sha256",required=True)
    p.add_argument("--cutoff",type=date.fromisoformat,required=True)
    p.add_argument("--threshold",type=float,required=True)
    p.add_argument("--confirm-authorized-data",action="store_true")
    a=p.parse_args()
    if not a.confirm_authorized_data:
        p.error("Confirm permission and de-identification before processing")
    train,test,excluded=split(load(a.dataset,a.sha256),a.cutoff)
    result=fit_evaluate(train,test,a.threshold)
    result.update(dataset_sha256=a.sha256.lower(),cutoff=a.cutoff.isoformat(),gap_days=30,gap_excluded=excluded)
    print(json.dumps(result,indent=2,allow_nan=False))


if __name__=="__main__":
    main()
