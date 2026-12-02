"""Human-facing offline safety guide. No personal data fields."""
import argparse
import tkinter as tk
from tkinter import ttk,filedialog,messagebox
from readiness import SCENARIOS,checklist,export_plan
from ready_checks_view import Checks

BG="#F7F7F3"
INK="#20342F"
GREEN="#245B4B"
MUTED="#526760"


class Ready:
    def __init__(self,root):
        self.root=root
        root.title("SecureVault Ready | Personal digital safety")
        root.geometry("940x720")
        root.minsize(720,560)
        root.configure(bg=BG)
        self.done={name:set() for name in SCENARIOS}
        self.scenario="prepare"
        style=ttk.Style(root)
        style.theme_use("clam")
        style.configure("TFrame",background=BG)
        style.configure("TLabel",background=BG,foreground=INK,font=("TkDefaultFont",10))
        style.configure("Title.TLabel",font=("TkDefaultFont",22,"bold"))
        style.configure("Muted.TLabel",foreground=MUTED)
        style.configure("TButton",padding=(10,6))
        style.configure("TCheckbutton",background=BG,foreground=INK,padding=5)
        style.configure("Ready.Horizontal.TProgressbar",troughcolor="#DFE8E2",background=GREEN,bordercolor="#DFE8E2")
        shell=ttk.Frame(root,padding=16)
        shell.pack(fill="both",expand=True)
        ttk.Label(shell,text="SecureVault Ready",style="Title.TLabel").pack(anchor="w")
        ttk.Label(shell,text="Your next safe step, before or after a digital emergency.",style="Muted.TLabel").pack(anchor="w",pady=(0,10))
        self.choice=tk.StringVar(value=SCENARIOS[self.scenario][0])
        self.picker=ttk.Combobox(shell,values=[x[0] for x in SCENARIOS.values()],state="readonly",textvariable=self.choice)
        self.picker.pack(fill="x")
        self.picker.bind("<<ComboboxSelected>>",lambda _:self.switch())
        self.count=tk.StringVar()
        ttk.Label(shell,textvariable=self.count,style="Muted.TLabel").pack(anchor="w",pady=(8,3))
        self.progress=ttk.Progressbar(shell,maximum=6,style="Ready.Horizontal.TProgressbar")
        self.progress.pack(fill="x",pady=(0,6))
        footer=ttk.Frame(shell)
        footer.pack(side="bottom",fill="x",pady=(8,0))
        ttk.Button(footer,text="Export blank action plan",command=self.export).pack(side="left")
        ttk.Button(footer,text="Reset checklist",command=self.reset).pack(side="right")
        ttk.Button(footer,text="Verify a safety step",command=self.open_checks).pack(side="left",padx=6)
        self.status=tk.StringVar(value="Offline. Checkmarks stay in this session; no secrets or account details requested.")
        ttk.Label(shell,textvariable=self.status,wraplength=680,style="Muted.TLabel").pack(side="bottom",fill="x",pady=(4,0))
        main=ttk.Frame(shell)
        main.pack(fill="both",expand=True)
        main.columnconfigure(0,weight=3)
        main.columnconfigure(1,weight=2)
        main.rowconfigure(0,weight=1)
        main.columnconfigure(0,minsize=330)
        main.columnconfigure(1,minsize=240)
        self.tasks=ttk.Frame(main,padding=(0,4,8,4))
        self.tasks.grid(row=0,column=0,sticky="nsew")
        detail=ttk.Frame(main,padding=8)
        detail.grid(row=0,column=1,sticky="nsew")
        ttk.Label(detail,text="NEXT SAFE STEP",style="Muted.TLabel").pack(anchor="w")
        self.next_title=tk.StringVar()
        ttk.Label(detail,textvariable=self.next_title,font=("TkDefaultFont",14,"bold"),wraplength=240).pack(anchor="w",fill="x",pady=6)
        self.detail=tk.Text(detail,wrap="word",width=26,height=6,relief="flat",bg="white",fg=INK,padx=10,pady=8)
        self.detail.pack(fill="both",expand=True)
        self.detail.configure(state="disabled")
        self.render()

    def open_checks(self):
        if getattr(self,'checks',None) is not None and self.checks.window.winfo_exists():
            self.checks.window.lift()
            return
        self.checks=Checks(self.root)

    def switch(self):
        self.scenario=list(SCENARIOS)[self.picker.current()]
        self.render()

    def show_step(self,row):
        self.next_title.set(row["title"] if row else "Checklist reviewed")
        text=(row["action"]+"\n\nReference:\n"+row["source"]) if row else "All items marked complete. This is self-reported, not proof of safety. Recheck official guidance if circumstances change."
        self.detail.configure(state="normal")
        self.detail.delete("1.0","end")
        self.detail.insert("1.0",text)
        self.detail.configure(state="disabled")

    def refresh(self):
        result=checklist(self.scenario,self.done[self.scenario])
        self.count.set(f"{result['completed']} of {result['total']} steps marked complete — self-reported")
        self.progress["value"]=result["completed"]
        self.show_step(result["next"])

    def render(self):
        for child in self.tasks.winfo_children():
            child.destroy()
        self.vars={}
        result=checklist(self.scenario,self.done[self.scenario])
        for i,row in enumerate(result["steps"],1):
            line=ttk.Frame(self.tasks)
            line.pack(fill="x",pady=2)
            var=tk.BooleanVar(value=row["done"])
            self.vars[row["id"]]=var
            ttk.Checkbutton(line,variable=var,command=lambda key=row["id"],v=var:self.toggle(key,v.get())).pack(side="left")
            # Buttons also make every instruction inspectable without marking it done.
            short=row["title"] if len(row["title"])<=42 else row["title"][:39]+"…"
            ttk.Button(line,text=f"{i}. {short}",command=lambda r=row:self.show_step(r)).pack(side="left",fill="x",expand=True)
        self.refresh()

    def toggle(self,key,value):
        if value:
            self.done[self.scenario].add(key)
        else:
            self.done[self.scenario].discard(key)
        self.refresh()

    def reset(self):
        if self.done[self.scenario] and not messagebox.askyesno("Reset?","Clear the checkmarks for this situation?",parent=self.root):
            return
        self.done[self.scenario].clear()
        self.render()

    def export(self):
        path=filedialog.asksaveasfilename(parent=self.root,defaultextension=".txt",filetypes=[("Generic action plan","*.txt")])
        if not path:
            return
        try:
            export_plan(path,self.scenario)
            self.status.set("Generic action plan saved. No personal checkmarks or details included.")
        except (OSError,ValueError):
            self.status.set("Plan not saved. Choose a new filename.")


def main():
    parser=argparse.ArgumentParser(description="Offline personal digital safety guide")
    parser.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    root=tk.Tk()
    app=Ready(root)
    if args.self_test:
        try:
            root.update()
            app.toggle("backup",True)
            return 0 if "1 of 6" in app.count.get() else 1
        finally:
            root.destroy()
    root.mainloop()
    return 0


if __name__=="__main__":
    raise SystemExit(main())
