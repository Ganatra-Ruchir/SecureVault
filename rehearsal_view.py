"""Simple four-scenario tabletop recovery rehearsal."""
import tkinter as tk
from tkinter import ttk,filedialog,messagebox
from rehearsal import QUESTIONS,SCENARIOS,ANSWERS,evaluate,export_generic


class Rehearsal:
    def __init__(self,root):
        self.window=tk.Toplevel(root)
        self.window.title("SecureVault | Recovery rehearsal")
        self.window.geometry("780x620")
        self.window.minsize(720,580)
        self.window.transient(root)
        self.answers={k:tk.StringVar(value="unknown") for k,_,_ in QUESTIONS}
        self.scenario=tk.StringVar(value=next(iter(SCENARIOS.values()))[0])
        shell=ttk.Frame(self.window,padding=12)
        shell.pack(fill="both",expand=True)
        ttk.Label(shell,text="Could you recover tomorrow?",style="Section.TLabel").pack(anchor="w")
        ttk.Label(shell,text="A tabletop exercise. Do not actually lose access, sign out or erase devices.",style="Muted.TLabel",wraplength=660).pack(anchor="w",pady=(0,6))
        picker=ttk.Combobox(shell,values=[s[0] for s in SCENARIOS.values()],state="readonly",textvariable=self.scenario)
        picker.pack(fill="x")
        picker.bind("<<ComboboxSelected>>",lambda _:self.refresh())
        questions=ttk.Frame(shell)
        questions.pack(fill="x",pady=5)
        questions.columnconfigure(0,weight=1)
        for i,(key,label,question) in enumerate(QUESTIONS):
            ttk.Label(questions,text=question,wraplength=440).grid(row=i,column=0,sticky="w",pady=2)
            box=ttk.Combobox(questions,values=ANSWERS,textvariable=self.answers[key],state="readonly",width=11)
            box.grid(row=i,column=1,sticky="e",padx=4,pady=2)
            box.bind("<<ComboboxSelected>>",lambda _:self.refresh())
        self.summary=tk.StringVar()
        ttk.Label(shell,textvariable=self.summary,style="Section.TLabel").pack(anchor="w",pady=(3,4))
        footer=ttk.Frame(shell)
        footer.pack(side="bottom",fill="x",pady=(6,0))
        ttk.Button(footer,text="Save blank practice plan",command=self.export).pack(side="left")
        ttk.Button(footer,text="Reset answers",command=self.reset).pack(side="right")
        self.note=tk.StringVar(value="Answers stay in this window. No account information is requested.")
        ttk.Label(shell,textvariable=self.note,style="Muted.TLabel",wraplength=660).pack(side="bottom",fill="x",pady=4)
        table=ttk.Frame(shell)
        table.pack(fill="both",expand=True)
        self.tree=ttk.Treeview(table,columns=("status","action"),show="headings",height=5)
        self.tree.heading("status",text="Self-assessment")
        self.tree.heading("action",text="Practice item")
        self.tree.column("status",width=150,minwidth=120)
        self.tree.column("action",width=480,minwidth=300)
        scrollbar=ttk.Scrollbar(table,command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right",fill="y")
        self.tree.pack(fill="both",expand=True)
        self.refresh()

    def key(self):
        return next(k for k,v in SCENARIOS.items() if v[0]==self.scenario.get())

    def refresh(self):
        result=evaluate({k:v.get() for k,v in self.answers.items()},self.key())
        counts=result["counts"]
        self.summary.set(f"{counts['reported_ready']} reported ready  /  {counts['needs_practice']} practice  /  {counts['not_confirmed']} unknown")
        self.tree.delete(*self.tree.get_children())
        for row in result["rows"]:
            status={"reported_ready":"Reported ready","needs_practice":"Needs practice","not_confirmed":"Not confirmed"}[row["status"]]
            self.tree.insert("","end",values=(status,row["action"]))

    def reset(self):
        for var in self.answers.values():
            var.set("unknown")
        self.refresh()

    def export(self):
        path=filedialog.asksaveasfilename(parent=self.window,defaultextension=".txt",filetypes=[("Blank practice plan","*.txt")])
        if not path:
            return
        try:
            export_generic(path,self.key())
            self.note.set("Blank practice plan saved. Your answers were not included.")
        except (OSError,ValueError):
            self.note.set("Plan not saved. Choose a new filename.")
