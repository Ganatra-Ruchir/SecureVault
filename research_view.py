"""Reference benchmark dashboard, with no operational scoring."""
import tkinter as tk
from tkinter import ttk
from research_model import evaluate

# Exact observed confusion counts from Actions run 46731890398. Rechecked
# against the training result in CI; not model selection or test-set tuning.
REFERENCE={"fixed_rule":(137,475,3750,337),
           "logistic":(324,1386,2839,150),
           "mlp":(381,2560,1665,93)}
LABELS={"fixed_rule":"Fixed rule","logistic":"Logistic regression","mlp":"Neural network"}
METRICS={"f1":"F1","recall":"Recall","precision":"Precision","false_positive_rate":"False-positive rate"}


def metrics(counts):
    tp,fp,tn,fn=counts
    div=lambda a,b:a/b if b else 0
    return {"f1":div(2*tp,2*tp+fp+fn),"recall":div(tp,tp+fn),
            "precision":div(tp,tp+fp),"false_positive_rate":div(fp,fp+tn)}


def verify_reference(result):
    for key,counts in REFERENCE.items():
        actual=result["holdout_metrics"][key]
        if tuple(actual[k] for k in ("tp","fp","tn","fn"))!=counts:
            raise ValueError("Reference benchmark diverged; document the changed run instead of silently replacing the reference")
    if result["training_rows"]!=4012 or result["holdout_metrics"]["mlp"]["n"]!=4699:
        raise ValueError("Reference split changed")


class ResearchView:
    def __init__(self,parent):
        self.frame=ttk.Frame(parent,padding=10)
        ttk.Label(self.frame,text="Model validation",style="Heading.TLabel").pack(anchor="w")
        ttk.Label(self.frame,text="NAB AWS aggregate series · 4,012 training / 4,699 held-out rows · not threat detection",
                  wraplength=720,style="Muted.TLabel").pack(anchor="w",pady=(2,8))
        controls=ttk.Frame(self.frame)
        controls.pack(fill="x")
        self.metric=tk.StringVar(value="f1")
        self.buttons=[]
        for key,label in METRICS.items():
            button=ttk.Radiobutton(controls,text=label,value=key,variable=self.metric,command=self.draw)
            button.pack(side="left",padx=(0,12))
            self.buttons.append(button)
        self.chart=tk.Canvas(self.frame,bg="white",height=135,highlightthickness=0)
        self.chart.pack(fill="both",expand=True,pady=8)
        self.chart.bind("<Configure>",lambda _:self.draw())
        self.table=ttk.Treeview(self.frame,columns=("model","precision","recall","f1","fpr"),show="headings",height=3)
        for key,label,width in (("model","Model",165),("precision","Precision",92),("recall","Recall",80),("f1","F1",80),("fpr","False positives",120)):
            self.table.heading(key,text=label)
            self.table.column(key,width=width,minwidth=65)
        for key,counts in REFERENCE.items():
            m=metrics(counts)
            self.table.insert("","end",values=(LABELS[key],*(f"{100*m[k]:.1f}%" for k in ("precision","recall","f1","false_positive_rate"))))
        self.table.pack(fill="x")
        self.note=ttk.Label(self.frame,text="Research only. High false-positive rates; neither model is approved for operational scoring. Two public series do not establish generalization.",wraplength=700,style="Muted.TLabel")
        self.note.pack(fill="x",pady=(8,0))

    def draw(self):
        c=self.chart
        c.delete("all")
        w,h=c.winfo_width(),c.winfo_height()
        if w<230 or h<55:
            return
        start=150;end=w-75
        for i,(key,counts) in enumerate(REFERENCE.items()):
            y=(i+.5)*h/3
            height=min(21,h/5)
            value=metrics(counts)[self.metric.get()]
            c.create_text(8,y,text=LABELS[key],anchor="w",fill="#182A32")
            c.create_rectangle(start,y-height/2,end,y+height/2,fill="#E2E9E8",outline="")
            c.create_rectangle(start,y-height/2,start+(end-start)*value,y+height/2,fill="#A65C28" if self.metric.get()=="false_positive_rate" else "#116B70",outline="")
            c.create_text(w-8,y,text=f"{value:.1%}",anchor="e",fill="#182A32")
