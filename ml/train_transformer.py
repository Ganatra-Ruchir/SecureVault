"""Offline multilingual transformer fine-tuning entry point.

Requires a separately acquired, reviewed local safetensors checkpoint and
authorized, de-identified dataset. No model or dataset is fetched here.
"""
import argparse
import hashlib
import json
import os
from datetime import date
from pathlib import Path
from ml.train_baseline import load,split
from ml.eval.harness import report

def run(dataset,sha,cutoff,threshold,checkpoint,output,seed=23):
    # Set offline mode before importing training dependencies.
    os.environ["HF_HUB_OFFLINE"]="1"
    os.environ["TRANSFORMERS_OFFLINE"]="1"
    from transformers import AutoTokenizer,AutoModelForSequenceClassification,set_seed
    import torch
    if not 0<threshold<1: raise ValueError("Use a preregistered probability threshold")
    checkpoint=Path(checkpoint).resolve(strict=True)
    output=Path(output)
    if not checkpoint.is_dir() or not list(checkpoint.glob("*.safetensors")) or output.exists() or output.is_symlink():
        raise ValueError("Use a reviewed local safetensors checkpoint and an absent output directory")
    train,test,excluded=split(load(dataset,sha),cutoff)
    set_seed(seed)
    tok=AutoTokenizer.from_pretrained(str(checkpoint),local_files_only=True,trust_remote_code=False)
    model=AutoModelForSequenceClassification.from_pretrained(str(checkpoint),num_labels=2,local_files_only=True,trust_remote_code=False,use_safetensors=True,ignore_mismatched_sizes=True)
    device=torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model.to(device)
    optimizer=torch.optim.AdamW(model.parameters(),lr=2e-5)
    generator=torch.Generator().manual_seed(seed)
    model.train()
    for _ in range(3):
        order=torch.randperm(len(train),generator=generator).tolist()
        for i in range(0,len(order),8):
            batch=[train[j] for j in order[i:i+8]]
            features=tok([r["text"] for r in batch],padding=True,truncation=True,max_length=256,return_tensors="pt")
            features={k:v.to(device) for k,v in features.items()}
            labels=torch.tensor([r["label"] for r in batch],device=device)
            optimizer.zero_grad(set_to_none=True)
            loss=model(**features,labels=labels).loss
            if not torch.isfinite(loss): raise ValueError("Nonfinite training loss")
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(),1.)
            optimizer.step()
    model.eval()
    rows=[]
    with torch.no_grad():
        for i in range(0,len(test),16):
            batch=test[i:i+16]
            features=tok([r["text"] for r in batch],padding=True,truncation=True,max_length=256,return_tensors="pt")
            probabilities=torch.softmax(model(**{k:v.to(device) for k,v in features.items()}).logits,dim=-1)[:,1].cpu().tolist()
            for r,p in zip(batch,probabilities):
                rows.append({**{k:r[k] for k in ("id","campaign","label","language","type")},"probability":float(p)})
    metrics=report(rows,threshold)
    metrics.update({"dataset_sha256":sha.lower(),"cutoff":cutoff.isoformat(),"gap_excluded":excluded,
                    "seed":seed,"training_rows":len(train),"checkpoint_files":{p.name:hashlib.file_digest(p.open("rb"),"sha256").hexdigest() for p in sorted(checkpoint.glob("*.safetensors"))},
                    "limitation":"Development test only. No independent custody, calibration, distillation or deployment validation. Model weights may encode training information; keep local."})
    output.mkdir(mode=0o700,parents=False,exist_ok=False)
    model.save_pretrained(output,safe_serialization=True)
    tok.save_pretrained(output)
    (output/"evaluation.json").write_text(json.dumps(metrics,indent=2,allow_nan=False),encoding="utf8")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("dataset");p.add_argument("--sha256",required=True)
    p.add_argument("--cutoff",type=date.fromisoformat,required=True)
    p.add_argument("--threshold",type=float,required=True)
    p.add_argument("--checkpoint",required=True);p.add_argument("--output",required=True)
    p.add_argument("--confirm-authorized-data",action="store_true")
    a=p.parse_args()
    if not a.confirm_authorized_data: p.error("Confirm authorized and de-identified training data")
    run(a.dataset,a.sha256,a.cutoff,a.threshold,a.checkpoint,a.output)
if __name__=="__main__":main()
