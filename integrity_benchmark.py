"""Controlled operational acceptance benchmark, not a threat detection claim."""
import json
import tempfile
import time
from pathlib import Path

from integrity import fingerprint,baseline,review,save_baseline,open_baseline,MAX_RECORDS,MAX_FILE


def run():
    start=time.perf_counter()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        items={}
        for i in range(80):
            p=root/f"document-{i:03}.txt"
            p.write_bytes((f"Approved synthetic record {i}\n"*50).encode())
            items[f"item-{i:03}"]=p
        original=baseline({label:fingerprint(p) for label,p in items.items()})
        path=root/"baseline.svxi"
        password="synthetic benchmark passphrase only"
        save_baseline(path,original,password)
        approved=open_baseline(path,password)
        expected={}
        observed={}
        for i,(label,p) in enumerate(items.items()):
            if i<10:
                p.write_bytes(b"Authorized synthetic replacement")
                expected[label]="changed"
            elif i<20:
                expected[label]="not_checked"
                continue
            else:
                expected[label]="match"
            observed[label]=fingerprint(p)
        for i in range(20):
            p=root/f"extra-{i:03}.txt"
            p.write_bytes(b"Unlisted synthetic file")
            label=f"extra-{i:03}"
            observed[label]=fingerprint(p)
            expected[label]="unlisted"
        actual=review(approved,observed)
        got={r["id"]:r["status"] for r in actual["rows"]}
        if got!=expected:
            raise RuntimeError("Operational acceptance scenario failed")
        # Exercise maximum per-file size separately without reading into memory.
        large=root/"large-synthetic.bin"
        with large.open("wb") as stream:
            stream.truncate(MAX_FILE)
        t=time.perf_counter()
        measured=fingerprint(large)
        large_seconds=time.perf_counter()-t
        if measured["size"]!=MAX_FILE:
            raise RuntimeError("Large file check failed")
        return {"controlled_cases":len(expected),"correct_statuses":len(got),"counts":actual["counts"],"max_file_bytes":measured["size"],"max_file_hash_seconds":round(large_seconds,4),"elapsed_seconds":round(time.perf_counter()-start,4),"limitation":"Controlled local fixtures on one runner; not a real-world pilot or malware detection evaluation."}


if __name__=="__main__":
    print(json.dumps(run(),indent=2))
