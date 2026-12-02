"""Frozen-rule external benchmark: historical SMS spam, NOT fraud labels.

Downloads only the fixed public UCI corpus in research CI. No user data or
message-level results are retained. No fitting, threshold tuning or raw output.
"""
import hashlib
import io
import json
import urllib.request
import zipfile
from scam_assistant import review_message

SOURCE="https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip"


def load():
    with urllib.request.urlopen(SOURCE,timeout=30) as stream:
        raw=stream.read(1024*1024+1)
    if len(raw)>1024*1024:
        raise ValueError("Unexpected dataset size")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        info=archive.getinfo("SMSSpamCollection")
        if info.file_size>1024*1024:
            raise ValueError("Unexpected corpus size")
        content=archive.read(info)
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
    for label,text in rows:
        try:
            positive=review_message(text)["status"]=="review"
        except ValueError:
            skipped+=1
            continue
        key=("tp" if positive else "fn") if label=="spam" else ("fp" if positive else "tn")
        counts[key]+=1
    t,f,n,m=(counts[k] for k in ("tp","fp","tn","fn"))
    div=lambda a,b:round(a/b,6) if b else None
    return {"counts":counts,"evaluated":sum(counts.values()),"skipped":skipped,
            "precision":div(t,t+f),"recall":div(t,t+m),"false_positive_rate":div(f,f+n),
            "f1":div(2*t,2*t+f+m),"accuracy":div(t+n,t+f+n+m),
            "always_ham_accuracy":div(f+n,t+f+n+m)}


def main():
    rows,digest,conflicts=load()
    result=evaluate(rows)
    if result["evaluated"]<4500:
        raise RuntimeError("Corpus unexpectedly incomplete")
    result.update({"dataset":"UCI SMS Spam Collection (2012; spam/ham, not scam labels)",
                   "source":SOURCE,"corpus_sha256":digest,"conflicting_normalized_messages":conflicts,
                   "method":"Fixed English rules; normalized deduplicated corpus; no training or tuning",
                   "limitation":"Historical SMS spam proxy only; no contemporary scam, language or sender-authenticity validation."})
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
