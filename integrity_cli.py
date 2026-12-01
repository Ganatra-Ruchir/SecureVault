"""Explicit file-list integrity workflow for repeatable local reviews.

No directory walking, credentials, hidden collection or network access.
Use pseudonymous labels, select only authorized documents and backups.
"""
import argparse
import getpass
import json
import warnings
from pathlib import Path

from integrity import fingerprint, baseline, save_baseline, open_baseline, review, export_review, MAX_RECORDS
from forensic_engine import _id


def collect(items):
    if not items or len(items)>MAX_RECORDS:
        raise ValueError("Specify one to 100 authorized file items")
    records={}
    for label,path in items:
        label=_id(label)
        if label in records:
            raise ValueError("Duplicate item label")
        records[label]=fingerprint(path)
    return records


def secret(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error",getpass.GetPassWarning)
        return getpass.getpass(prompt)


def main(argv=None,hidden=secret,write=print):
    parser=argparse.ArgumentParser(description="Offline approved-document integrity review")
    sub=parser.add_subparsers(dest="command",required=True)
    for name in ("capture","review"):
        p=sub.add_parser(name)
        p.add_argument("baseline",type=Path)
        p.add_argument("--item",nargs=2,action="append",metavar=("LABEL","FILE"),required=True)
        if name=="capture":
            p.add_argument("--approved",action="store_true",required=True,help="Confirm these are authorized known-good versions")
        else:
            p.add_argument("--report",type=Path,help="Optional new aggregate report file")
    args=parser.parse_args(argv)
    try:
        if args.command=="capture":
            records=collect(args.item)
            password=hidden("New independent baseline passphrase: ")
            if password!=hidden("Confirm passphrase: "):
                write("Passphrases do not match.")
                return 1
            save_baseline(args.baseline,baseline(records),password)
            write("Encrypted baseline saved; keep it separately.")
            return 0
        approved=open_baseline(args.baseline,hidden("Baseline passphrase: "))
        records=collect(args.item)
        result=review(approved,records)
        if args.report is not None:
            export_review(args.report,approved,records)
        write(json.dumps(result["counts"],sort_keys=True))
        write(result["limitation"])
        return 0 if result["complete_match"] else 2
    except (OSError,ValueError,TypeError,RuntimeError,EOFError,KeyboardInterrupt,getpass.GetPassWarning):
        write("Integrity operation not verified. Check selected inputs, passphrase and destination.")
        return 1


if __name__=="__main__":
    raise SystemExit(main())
