"""Local casebook overview and revision workflow for the research workbench."""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

from casebook import empty_book,checkpoint,compare_cases,save_book,open_book,MAX_REVISIONS
from case_intelligence import report

DARK="#183C45"
PAPER="#FFFFFF"
TEAL="#116B70"
MUTED="#4A606B"


class CasebookView:
    def __init__(self,app):
        self.app=app
        self.book=empty_book()
        self.frame=ttk.Frame(app.tabs,padding=10)
        self.metrics=[]
        self.status=tk.StringVar(value="Capture a checkpoint to begin a versioned case.")
        self.footer=ttk.Label(self.frame,textvariable=self.status,wraplength=700,style="Muted.TLabel")
        self.footer.pack(side="bottom",fill="x",pady=(5,0))
        head=ttk.Frame(self.frame)
        head.pack(fill="x")
        ttk.Label(head,text="Investigation overview",style="Heading.TLabel").pack(side="left")
        ttk.Button(head,text="Open book",command=self.open).pack(side="right",padx=(4,0))
        ttk.Button(head,text="Save book",command=self.save).pack(side="right")
        cards=ttk.Frame(self.frame)
        cards.pack(fill="x",pady=(5,6))
        for i,label in enumerate(("OBSERVATIONS","REVIEW HINTS","REVISIONS")):
            cards.columnconfigure(i,weight=1,uniform="overview")
            cell=ttk.Frame(cards,style="Brand.TFrame",padding=(10,4))
            cell.grid(row=0,column=i,sticky="nsew",padx=(0,5 if i<2 else 0))
            value=tk.StringVar(value="0")
            ttk.Label(cell,textvariable=value,style="Brand.TLabel",font=("TkDefaultFont",17,"bold")).pack(anchor="w")
            ttk.Label(cell,text=label,style="Brand.TLabel",font=("TkDefaultFont",9)).pack(anchor="w")
            self.metrics.append(value)
        actions=ttk.Frame(self.frame)
        actions.pack(fill="x",pady=(0,6))
        self.capture_button=ttk.Button(actions,text="Capture checkpoint",command=self.capture)
        self.capture_button.pack(side="left")
        ttk.Button(actions,text="Compare revision",command=self.compare).pack(side="left",padx=5)
        ttk.Button(actions,text="Restore selected",command=self.restore).pack(side="left")
        body=ttk.Frame(self.frame)
        body.pack(fill="both",expand=True)
        body.columnconfigure(0,weight=3)
        body.columnconfigure(1,weight=2)
        body.rowconfigure(1,weight=1)
        ttk.Label(body,text="Revision history",style="Muted.TLabel").grid(row=0,column=0,sticky="w",pady=(0,4))
        ttk.Label(body,text="Change summary",style="Muted.TLabel").grid(row=0,column=1,sticky="w",padx=(8,0),pady=(0,4))
        self.tree=ttk.Treeview(body,columns=("revision","events","flows","digest"),show="headings",height=5,selectmode="browse")
        for key,label,width in (("revision","Rev.",48),("events","Events",64),("flows","Flows",60),("digest","SHA-256 prefix",100)):
            self.tree.heading(key,text=label)
            self.tree.column(key,width=width,minwidth=42)
        self.tree.grid(row=1,column=0,sticky="nsew")
        detail_frame=ttk.Frame(body)
        detail_frame.grid(row=1,column=1,sticky="nsew",padx=(8,0))
        self.details=tk.Text(detail_frame,wrap="word",height=5,width=26,bg=PAPER,relief="flat",padx=9,pady=6,foreground=DARK)
        scroll=ttk.Scrollbar(detail_frame,command=self.details.yview)
        self.details.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right",fill="y")
        self.details.pack(fill="both",expand=True)
        self.details.configure(state="disabled")
        self.tree.bind("<<TreeviewSelect>>",lambda _:self.compare())
        self.refresh()

    def set_details(self,text):
        self.details.configure(state="normal")
        self.details.delete("1.0","end")
        self.details.insert("1.0",text)
        self.details.configure(state="disabled")

    def reset(self):
        self.book=empty_book()
        self.status.set("Capture a checkpoint to begin a versioned case.")
        self.refresh()

    def refresh(self):
        r=report(self.app.model)
        rows=self.book["revisions"]
        for var,n in zip(self.metrics,(r["event_count"]+r["flow_count"],r["event_review_count"]+r["flow_review_count"],len(rows))):
            var.set(str(n))
        prior=self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        for row in rows:
            m=row["model"]
            self.tree.insert("","end",iid=str(row["number"]),values=(row["number"],len(m["events"]),len(m["flows"]),row["sha256"][:10]))
        if rows:
            self.tree.selection_set(prior[0] if prior and self.tree.exists(prior[0]) else str(rows[-1]["number"]))
        self.compare()

    def selected(self):
        sel=self.tree.selection()
        return self.book["revisions"][int(sel[0])-1] if sel else None

    def capture(self):
        try:
            self.book=checkpoint(self.book,self.app.model)
        except ValueError as exc:
            self.status.set(str(exc))
            return
        self.refresh()
        self.tree.selection_set(str(len(self.book["revisions"])))
        self.compare()
        self.status.set(f"Checkpoint captured ({len(self.book['revisions'])}/{MAX_REVISIONS}). Save an encrypted book to retain history.")

    def compare(self):
        row=self.selected()
        if not row:
            self.set_details("No checkpoint selected. Import or create a synthetic case, then capture a revision.")
            return
        d=compare_cases(row["model"],self.app.model)
        lines=[f"REVISION {row['number']} → CURRENT"]
        for key in ("events","flows"):
            v=d[key]
            lines.append(f"{key.title()}: +{v['added']}  −{v['removed']}  changed {v['changed']}")
        lines.extend([f"Recovery model changed: {'yes' if d['recovery_model_changed'] else 'no'}",
                      f"Event review delta: {d['event_review_delta']:+d}",
                      f"Volume review delta: {d['flow_review_delta']:+d}",
                      "", "Same-scope comparison only. Not incident attribution."])
        self.set_details("\n".join(lines))

    def restore(self):
        row=self.selected()
        if not row:
            return
        if not messagebox.askyesno("Restore checkpoint?","Replace current working observations with this checkpoint? Revision history is preserved.",parent=self.app.root):
            return
        # Keep the journal while changing the working copy. Binary metadata is
        # transient and explicitly cleared to prevent mixing unrelated evidence.
        from case_intelligence import normalize_case
        self.app.binary=None
        self.app.binary_text.set("Choose a regular file up to 8 MiB. Only derived metadata is displayed.")
        self.app.draw_binary()
        self.app.model=normalize_case(row["model"])
        self.app.show_events(self.app.model["events"],"Restored checkpoint")
        self.status.set("Working copy restored; captured history unchanged.")

    def save(self):
        if not self.book["revisions"]:
            self.status.set("Capture a checkpoint first.")
            return
        if self.app.model != self.book["revisions"][-1]["model"]:
            if not messagebox.askyesno("Working changes not captured","Save checkpoint history only? Current working changes are not included.",parent=self.app.root):
                return
        path=filedialog.asksaveasfilename(parent=self.app.root,defaultextension=".svxb",filetypes=[("Encrypted casebook","*.svxb")])
        if not path:
            return
        password=simpledialog.askstring("Encrypt casebook","Independent passphrase (15+ characters)",show="*",parent=self.app.root)
        if password is None:
            return
        confirm=simpledialog.askstring("Confirm","Repeat passphrase",show="*",parent=self.app.root)
        if password!=confirm:
            self.status.set("Passphrases did not match.")
            return
        try:
            save_book(path,self.book,password)
            self.status.set("Encrypted casebook saved. Working changes after the latest checkpoint are not included.")
        except (OSError,ValueError,TypeError):
            self.status.set("Casebook not saved. Choose a new filename and valid passphrase.")

    def open(self):
        path=filedialog.askopenfilename(parent=self.app.root,filetypes=[("Encrypted casebook","*.svxb")])
        if not path:
            return
        password=simpledialog.askstring("Open casebook","Casebook passphrase",show="*",parent=self.app.root)
        if password is None:
            return
        try:
            book=open_book(path,password)
        except (OSError,ValueError,TypeError):
            self.status.set("Casebook could not be authenticated; current state unchanged.")
            return
        def apply():
            self.app.clear()
            self.book=book
            if book["revisions"]:
                from case_intelligence import normalize_case
                self.app.model=normalize_case(book["revisions"][-1]["model"])
                self.app.show_events(self.app.model["events"],"Restored casebook")
            self.refresh()
            self.status.set("Encrypted history authenticated. Source claims remain unverified.")
        self.app.confirm_replace(apply)
