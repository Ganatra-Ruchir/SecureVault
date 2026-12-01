"""Standalone practical integrity workflow; no access to other workspaces."""
import tkinter as tk
from tkinter import ttk,filedialog,messagebox,simpledialog

from integrity import fingerprint,baseline,review,save_baseline,open_baseline,export_review,MAX_RECORDS
from forensic_engine import _id


class IntegrityView:
    def __init__(self,parent):
        self.frame=ttk.Frame(parent,padding=10)
        self.root=parent.winfo_toplevel()
        self.approved=None
        self.observed={}
        self.status=tk.StringVar(value="Select approved documents individually, then capture a baseline.")
        self.footer=ttk.Label(self.frame,textvariable=self.status,style="Muted.TLabel",wraplength=710)
        self.footer.pack(side="bottom",fill="x",pady=(5,0))
        ttk.Label(self.frame,text="Document integrity",style="Heading.TLabel").pack(anchor="w")
        ttk.Label(self.frame,text="Compare approved versions with later copies. No background scanning.",style="Muted.TLabel").pack(anchor="w",pady=(0,5))
        actions=ttk.Frame(self.frame)
        actions.pack(fill="x",pady=(0,6))
        for label,command in (("Select item",self.select),("Capture baseline",self.capture),("New review",self.new_review),("Clear",self.clear)):
            ttk.Button(actions,text=label,command=command).pack(side="left",padx=(0,4))
        menu=ttk.Menubutton(actions,text="Baseline / report")
        popup=tk.Menu(menu,tearoff=False)
        for label,command in (("Open encrypted baseline",self.open),("Save encrypted baseline",self.save),("Export aggregate review",self.export)):
            popup.add_command(label=label,command=command)
        menu.configure(menu=popup)
        menu.pack(side="right")
        cards=ttk.Frame(self.frame)
        cards.pack(fill="x",pady=(0,6))
        self.metrics=[]
        for i,label in enumerate(("MATCH","CHANGED","NOT CHECKED","UNLISTED")):
            cards.columnconfigure(i,weight=1,uniform="integrity")
            cell=ttk.Frame(cards,style="Brand.TFrame",padding=(8,4))
            cell.grid(row=0,column=i,sticky="nsew",padx=(0,4))
            value=tk.StringVar(value="—")
            ttk.Label(cell,textvariable=value,style="Brand.TLabel",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(cell,text=label,style="Brand.TLabel",font=("TkDefaultFont",9)).pack(anchor="w")
            self.metrics.append(value)
        table=ttk.Frame(self.frame)
        table.pack(fill="both",expand=True)
        self.tree=ttk.Treeview(table,columns=("id","status"),show="headings",height=5)
        self.tree.heading("id",text="Approved item label")
        self.tree.heading("status",text="Review status")
        self.tree.column("id",width=230)
        self.tree.column("status",width=220)
        bar=ttk.Scrollbar(table,command=self.tree.yview)
        self.tree.configure(yscrollcommand=bar.set)
        bar.pack(side="right",fill="y")
        self.tree.pack(fill="both",expand=True)
        self.refresh()

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        if self.approved is None:
            for m in self.metrics:
                m.set("—")
            for key in sorted(self.observed):
                self.tree.insert("","end",values=(key,"Ready for baseline"))
            return
        result=review(self.approved,self.observed)
        for m,key in zip(self.metrics,("match","changed","not_checked","unlisted")):
            m.set(str(result["counts"][key]))
        names={"match":"Bytes match","changed":"Bytes changed — review","not_checked":"Not checked","unlisted":"Not in baseline"}
        for row in result["rows"]:
            self.tree.insert("","end",values=(row["id"],names[row["status"]]))

    def select(self):
        label=simpledialog.askstring("Item label","Use a pseudonymous label, reused for later copies (e.g. policy-01).",parent=self.root)
        if label is None:
            return
        try:
            label=_id(label)
            if label not in self.observed and len(self.observed)>=MAX_RECORDS:
                raise ValueError("Item limit reached")
            if label in self.observed and not messagebox.askyesno("Replace selected item?","Replace this label's current observation?",parent=self.root):
                return
            path=filedialog.askopenfilename(parent=self.root,title="Select an authorized document or backup")
            if not path:
                return
            self.observed[label]=fingerprint(path)
            self.refresh()
            self.status.set("Selected item hashed locally. No path or file content retained.")
        except (ValueError,OSError,TypeError):
            self.status.set("Item not recorded. Check label, file type and 64 MiB limit.")

    def capture(self):
        if not self.observed:
            self.status.set("Select at least one approved item first.")
            return
        if not messagebox.askyesno("Capture approved baseline?","Only capture known-good, authorized versions. This replaces the in-memory baseline, not any saved file.",parent=self.root):
            return
        self.approved=baseline(self.observed)
        self.observed={}
        self.refresh()
        self.status.set("Baseline captured. Save it encrypted; select later copies to review.")

    def new_review(self):
        if self.observed and not messagebox.askyesno("Clear current review?","Discard selected observations; keep the approved baseline?",parent=self.root):
            return
        self.observed={}
        self.refresh()
        self.status.set("Review reset. Select later copies using the same labels.")

    def reset(self):
        self.approved=None
        self.observed={}
        self.refresh()
        self.status.set("Select approved documents individually, then capture a baseline.")

    def clear(self):
        if (self.approved or self.observed) and not messagebox.askyesno("Clear integrity workspace?","Unsaved baseline and observations will be discarded.",parent=self.root):
            return
        self.reset()

    def save(self):
        if self.approved is None:
            self.status.set("Capture a baseline first.")
            return
        path=filedialog.asksaveasfilename(parent=self.root,defaultextension=".svxi",filetypes=[("Encrypted integrity baseline","*.svxi")])
        if not path:
            return
        p=simpledialog.askstring("Encrypt baseline","Independent passphrase (15+ characters)",show="*",parent=self.root)
        if p is None:
            return
        confirm=simpledialog.askstring("Confirm","Repeat passphrase",show="*",parent=self.root)
        if p!=confirm:
            self.status.set("Passphrases did not match.")
            return
        try:
            save_baseline(path,self.approved,p)
            self.status.set("Encrypted baseline saved to a new file.")
        except (OSError,ValueError,TypeError):
            self.status.set("Baseline not saved. Choose a new filename and valid passphrase.")

    def open(self):
        path=filedialog.askopenfilename(parent=self.root,filetypes=[("Encrypted integrity baseline","*.svxi")])
        if not path:
            return
        p=simpledialog.askstring("Open baseline","Baseline passphrase",show="*",parent=self.root)
        if p is None:
            return
        try:
            value=open_baseline(path,p)
            if (self.approved or self.observed) and not messagebox.askyesno("Replace workspace?","Discard the current in-memory baseline and observations?",parent=self.root):
                return
            self.approved=value
            self.observed={}
            self.refresh()
            self.status.set("Baseline authenticated. Its approval and freshness must be verified separately.")
        except (OSError,ValueError,TypeError):
            self.status.set("Baseline not authenticated; current workspace unchanged.")

    def export(self):
        if self.approved is None:
            self.status.set("Capture or open a baseline first.")
            return
        path=filedialog.asksaveasfilename(parent=self.root,defaultextension=".json",filetypes=[("Aggregate review","*.json")])
        if not path:
            return
        try:
            export_review(path,self.approved,self.observed)
            self.status.set("Aggregate review saved; no labels, paths or per-file fingerprints.")
        except (OSError,ValueError,TypeError):
            self.status.set("Review not saved. Choose a new filename.")
