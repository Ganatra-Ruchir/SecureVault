"""Frozen-rule external benchmark: historical SMS spam, NOT fraud labels.

Downloads only the fixed public UCI corpus in research CI. No user data or
message-level results are retained. No fitting, threshold tuning or raw output.
"""
import argparse
import hashlib
from pathlib import Path
import io
import json
import urllib.request
import zipfile
from scam_assistant import review_message

SOURCE="https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"
CORPUS_SHA256="7d039a24a6083ed9ef0f806ebad56bbb976e3aeb8de05669173bfdc4996c239d"
LIMIT=1024*1024


def load(dataset_zip=None):
    if dataset_zip is None:
        with urllib.request.urlopen(SOURCE,timeout=30) as stream:
            raw=stream.read(LIMIT+1)
    else:
        with Path(dataset_zip).open("rb") as stream:
            raw=stream.read(LIMIT+1)
    if len(raw)>LIMIT:
        raise ValueError("Unexpected dataset size")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members=[m for m in archive.infolist() if m.filename=="SMSSpamCollection"]
        if len(members)!=1 or members[0].file_size>LIMIT:
            raise ValueError("Unexpected corpus member")
        with archive.open(members[0]) as stream:
            content=stream.read(LIMIT+1)
    if len(content)>LIMIT or hashlib.sha256(content).hexdigest()!=CORPUS_SHA256:
        raise ValueError("Corpus SHA-256 mismatch; do not substitute another dataset")
    groups={}
    for line in content.decode("utf-8").splitlines():
        if not line.strip():
            continue
        label,sep,message=line.partition("\t")
        if not sep or label not in ("ham","spam"):
            raise ValueError("Unexpected corpus format")
        key=" ".join(message.casefold().split())
        groups.setdefault(key,set()).add(label)
    # Evaluate normalized unique messages, omit contradictory labels.
    rows=[(next(iter(labels)),message) for message,labels in groups.items() if len(labels)==1]
    return rows,hashlib.sha256(content).hexdigest(),len(groups)-len(rows)


def evaluate(rows):
    counts=dict(tp=0,fp=0,tn=0,fn=0)
    skipped=0
    abstained={"ham":0,"spam":0}
    for label,text in rows:
        if label not in ("ham","spam"):
            raise ValueError("Unexpected benchmark label")
        try:
            positive=review_message(text)["status"]=="review"
        except ValueError:
            skipped+=1
            abstained[label]+=1
            positive=False
        key=("tp" if positive else "fn") if label=="spam" else ("fp" if positive else "tn")
        counts[key]+=1
    t,f,n,m=(counts[k] for k in ("tp","fp","tn","fn"))
    div=lambda a,b:round(a/b,6) if b else None
    return {"counts":counts,"evaluated":sum(counts.values()),"invalid_inputs":skipped,"invalid_by_label":abstained,
            "balanced_accuracy":round((t/(t+m)+n/(n+f))/2,6) if t+m and n+f else None,
            "precision":div(t,t+f),"recall":div(t,t+m),"false_positive_rate":div(f,f+n),
            "f1":div(2*t,2*t+f+m),"accuracy":div(t+n,t+f+n+m),
            "always_ham_accuracy":div(f+n,t+f+n+m)}


def main():
    parser=argparse.ArgumentParser(description="Pinned historical SMS spam benchmark; aggregate output only")
    parser.add_argument("--dataset-zip",help="Use a local original UCI zip instead of downloading")
    args=parser.parse_args()
    rows,digest,conflicts=load(args.dataset_zip)
    result=evaluate(rows)
    if result["evaluated"]<4500:
        raise RuntimeError("Corpus unexpectedly incomplete")
    result.update({"dataset":"UCI SMS Spam Collection (2012; spam/ham, not scam labels)",
                   "source":SOURCE,"corpus_sha256":digest,"conflicting_normalized_messages":conflicts,
                   "method":"Fixed English rules with Unicode normalization; normalized deduplicated corpus; no fitting; invalid inputs counted as not flagged",
                   "limitation":"Historical SMS spam proxy only; no contemporary scam, language or sender-authenticity validation."})
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
