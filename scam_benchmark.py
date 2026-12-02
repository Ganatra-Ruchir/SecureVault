"""External historical spam proxy evaluation, aggregate metrics only.

Fixed rules are not fitted to this corpus. No raw messages, matched phrases,
per-message outputs or examples are logged or written. Dataset is CC BY 4.0.
Run with a manually acquired original UCI zip. Not a phishing benchmark.
"""
import argparse
import hashlib
import io
import json
import zipfile
from pathlib import Path
from scam_assistant import review_message

LIMIT=2*1024*1024
SOURCE="https://archive.ics.uci.edu/dataset/228/sms+spam+collection"


def evaluate_zip(path):
    with Path(path).open("rb") as stream:
        raw=stream.read(LIMIT+1)
    if len(raw)>LIMIT:
        raise ValueError("Dataset exceeds limit")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries=[i for i in z.infolist() if i.filename=="SMSSpamCollection"]
        if len(entries)!=1 or entries[0].file_size>LIMIT:
            raise ValueError("Unexpected dataset member")
        with z.open(entries[0]) as stream:
            data=stream.read(LIMIT+1)
    if len(data)>LIMIT:
        raise ValueError("Dataset exceeds limit")
    groups={}
    for line in data.decode("utf8").splitlines():
        if not line.strip():
            continue
        label,sep,message=line.partition("\t")
        if not sep or label not in ("ham","spam") or not message.strip():
            raise ValueError("Unexpected corpus record")
        # Exact normalized duplicate groups; conflicting labels excluded.
        key=message.strip().casefold()
        groups.setdefault(key,set()).add(label)
    counts={"tp":0,"fp":0,"tn":0,"fn":0}
    excluded=0
    for text,labels in groups.items():
        if len(labels)!=1:
            excluded+=1
            continue
        positive=next(iter(labels))=="spam"
        flagged=review_message(text)["status"]=="review"
        counts["tp" if positive and flagged else "fn" if positive else "fp" if flagged else "tn"]+=1
    n=sum(counts.values())
    if not n or counts["tp"]+counts["fn"]==0 or counts["fp"]+counts["tn"]==0:
        raise ValueError("Both labels required")
    tp,fp,tn,fn=(counts[k] for k in ("tp","fp","tn","fn"))
    div=lambda a,b:round(a/b,6) if b else 0
    recall=tp/(tp+fn)
    specificity=tn/(tn+fp)
    return {"source":SOURCE,"dataset_sha256":hashlib.sha256(data).hexdigest(),"deduplicated_records":n,
            "conflicting_groups_excluded":excluded,"counts":counts,
            "accuracy":div(tp+tn,n),"precision":div(tp,tp+fp),"recall":round(recall,6),
            "false_positive_rate":div(fp,fp+tn),"f1":div(2*tp,2*tp+fp+fn),
            "balanced_accuracy":round((recall+specificity)/2,6),
            "no_flag_baseline_accuracy":div(tn+fp,n),
            "limitation":"Historical English SMS spam labels, not scam or phishing truth. Rules were not trained on corpus; no current real-world validity or safe-message verdict. Duplicate normalization only; near duplicates remain."}


def main():
    p=argparse.ArgumentParser(description="Aggregate-only historical SMS spam evaluation")
    p.add_argument("dataset_zip")
    args=p.parse_args()
    print(json.dumps(evaluate_zip(args.dataset_zip),indent=2))


if __name__=="__main__":
    main()
