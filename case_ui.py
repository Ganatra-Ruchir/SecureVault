"""Workbench case controls; never imports or queries the credential vault."""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

from case_archive import open_case, save_case
from case_intelligence import (empty_case, synthetic_flows, synthetic_recovery, read_json,
    normalize_case, normalize_flows, normalize_recovery, analyze_flows, recovery_status,
    report, export_report)


class CaseControls:
    def build_case_tabs(self, shell):
        self.model=empty_case()
        self.case_status=tk.StringVar(value="Case is in memory; save an encrypted snapshot to retain it.")
        self.case_menu=ttk.Menubutton(self.actions,text="Snapshot / export")
        menu=tk.Menu(self.case_menu,tearoff=False)
        for label,command in (("Open encrypted snapshot",self.open_archive),("Save encrypted snapshot",self.save_archive),
                              ("Export aggregate report",self.export_summary)):
            menu.add_command(label=label,command=command)
        self.case_menu.configure(menu=menu)
        self.case_menu.pack(side="left",padx=(0,5))
        self.case_status_label=ttk.Label(shell,textvariable=self.case_status,wraplength=730,style="Muted.TLabel")
        self.case_status_label.pack(before=self.tabs,fill="x",pady=(0,4))
        self.network_page=ttk.Frame(self.tabs,padding=10)
        self.recovery_page=ttk.Frame(self.tabs,padding=10)
        self.report_page=ttk.Frame(self.tabs,padding=10)
        self.tabs.add(self.network_page,text="Volume")
        self.tabs.add(self.recovery_page,text="Recovery")
        self.tabs.add(self.report_page,text="Brief")
        ttk.Button(self.network_page,text="Import flow summaries",command=self.load_flows).pack(anchor="w")
        self.network_text=tk.StringVar()
        ttk.Label(self.network_page,textvariable=self.network_text,wraplength=700,justify="left").pack(fill="x",pady=8)
        self.network_chart=tk.Canvas(self.network_page,bg="white",height=120,highlightthickness=0)
        self.network_chart.pack(fill="x",pady=(0,8))
        self.network_chart.bind("<Configure>",lambda _:self.draw_network())
        self.network_table=ttk.Treeview(self.network_page,columns=("id","samples","median","score"),show="headings")
        for key,label in (("id","Review ID"),("samples","Prior samples"),("median","Median bytes"),("score","Modified z")):
            self.network_table.heading(key,text=label)
            self.network_table.column(key,width=120,minwidth=75)
        bar=ttk.Scrollbar(self.network_page,command=self.network_table.yview)
        self.network_table.configure(yscrollcommand=bar.set)
        bar.pack(side="right",fill="y")
        self.network_table.pack(fill="both",expand=True)
        ttk.Button(self.recovery_page,text="Import declared recovery model",command=self.load_recovery).pack(anchor="w")
        ttk.Label(self.recovery_page,text="Select unavailable roots to simulate recovery availability (Ctrl/Shift for multiple).",wraplength=680).pack(anchor="w",pady=(10,5))
        self.roots=tk.Listbox(self.recovery_page,selectmode="extended",exportselection=False,height=4)
        self.roots.pack(fill="x")
        self.roots.bind("<<ListboxSelect>>",lambda _:self.update_recovery())
        self.recovery_text=tk.StringVar()
        ttk.Label(self.recovery_page,textvariable=self.recovery_text,wraplength=700,justify="left").pack(fill="x",pady=10)
        self.recovery_table=ttk.Treeview(self.recovery_page,columns=("account","status"),show="headings")
        self.recovery_table.heading("account",text="Modeled account")
        self.recovery_table.heading("status",text="Recovery availability")
        self.recovery_table.tag_configure("available",foreground="#116B70")
        self.recovery_table.tag_configure("unresolved",foreground="#8C491A")
        self.recovery_table.pack(fill="both",expand=True)
        ttk.Label(self.report_page,text="Deterministic evidence brief · no AI or external service",style="Muted.TLabel").pack(anchor="w")
        self.brief=tk.Text(self.report_page,wrap="word",height=12,bg="white",relief="flat",padx=12,pady=12)
        self.brief.pack(fill="both",expand=True)
        self.brief.configure(state="disabled")

    def reset_model(self):
        self.model=empty_case()
        self.case_status.set("Case is in memory; save an encrypted snapshot to retain it.")
        self.update_case_views()

    def update_case_views(self):
        result=analyze_flows(self.model["flows"])
        self.network_result=result
        self.network_text.set(f"{len(result['rows'])} summaries | {len(result['review'])} volume review hints | {result['insufficient_baseline']} insufficient baseline\n{result['limitation']}")
        self.network_table.delete(*self.network_table.get_children())
        for r in result["review"]:
            self.network_table.insert("","end",values=(r["id"],r["baseline_count"],r["median_bytes"],r["modified_z"]))
        self.draw_network()
        self.roots.delete(0,"end")
        for root in self.model["recovery"]["roots"]:
            self.roots.insert("end",root)
        self.update_recovery()
        brief=report(self.model)
        lines=[
            "EVIDENCE OVERVIEW",
            f"{brief['event_count']} event observations • {brief['relationship_count']} observed relationships",
            f"{brief['event_review_count']} event review hypotheses",
            f"{brief['flow_count']} flow summaries • {brief['flow_review_count']} volume review hints",
            f"{brief['insufficient_baseline_count']} flow samples without a usable baseline",
            f"{brief['baseline_recoverable_count']} of {brief['modeled_account_count']} modeled accounts recoverable in baseline",
            "",
            "REVIEW NEXT",
            "Inspect event IDs and source labels before drawing conclusions.",
            "Review unusual volume against legitimate workload changes.",
            "Verify declared recovery methods independently; simulated availability is not proof.",
            "",
            "LIMITATIONS", *brief["limitations"]
        ]
        self.brief.configure(state="normal")
        self.brief.delete("1.0","end")
        self.brief.insert("1.0","\n".join(lines))
        self.brief.configure(state="disabled")

    def draw_network(self):
        c=self.network_chart
        c.delete("all")
        values=getattr(self,"network_result",{}).get("protocol_bytes",{})
        w,h=c.winfo_width(),c.winfo_height()
        if not values:
            c.create_text(w/2,h/2,text="No imported volume summaries",fill="#4A606B")
            return
        total=max(values.values(),default=0)
        for i,(key,value) in enumerate(values.items()):
            y=18+i*28
            c.create_text(8,y,text=key.upper(),anchor="w",fill="#182A32")
            span=max(w-170,0)
            c.create_rectangle(64,y-7,64+span*(value/total if total else 0),y+7,fill="#116B70",outline="")
            c.create_text(w-8,y,text=f"{value:,} B",anchor="e",fill="#182A32")

    def update_recovery(self):
        lost=[self.roots.get(i) for i in self.roots.curselection()]
        result=recovery_status(self.model["recovery"],lost)
        self.recovery_text.set(f"{len(result['recoverable'])} modeled recoverable | {len(result['unresolved'])} unresolved\n{result['limitation']}")
        self.recovery_table.delete(*self.recovery_table.get_children())
        for name in result["recoverable"]:
            self.recovery_table.insert("","end",values=(name,"Available in model"),tags=("available",))
        for name in result["unresolved"]:
            self.recovery_table.insert("","end",values=(name,"Unresolved in model"),tags=("unresolved",))

    def _load_part(self,key,validate):
        path=filedialog.askopenfilename(parent=self.root,filetypes=[("JSON summary","*.json")])
        if not path:
            return
        try:
            value=validate(read_json(path))
            if self.model[key] != empty_case()[key] and not messagebox.askyesno("Replace component?","Replace this working component? Captured revisions remain unchanged.",parent=self.root):
                return
            self.model=normalize_case({**self.model,key:value})
            self.update_case_views()
            self.casebook.refresh()
            self.case_status.set("Imported a case component; save a new snapshot to retain changes.")
        except (OSError,ValueError,TypeError):
            messagebox.showerror("Import failed","Check the documented schema and size limits.",parent=self.root)

    def load_flows(self):
        self._load_part("flows",normalize_flows)

    def load_recovery(self):
        self._load_part("recovery",normalize_recovery)

    def save_archive(self):
        path=filedialog.asksaveasfilename(parent=self.root,defaultextension=".svx",filetypes=[("Encrypted case","*.svx")])
        if not path:
            return
        p=simpledialog.askstring("Case passphrase","Independent case passphrase (15+ characters)",show="*",parent=self.root)
        if p is None:
            return
        confirm=simpledialog.askstring("Confirm","Repeat case passphrase",show="*",parent=self.root)
        if p!=confirm:
            self.case_status.set("Passphrases did not match; nothing saved.")
            return
        try:
            save_case(path,self.model,p)
            self.case_status.set("Encrypted snapshot saved. Binary observations are not archived.")
        except (OSError,ValueError,TypeError):
            self.case_status.set("Snapshot not saved. Choose a new filename and valid passphrase.")

    def open_archive(self):
        path=filedialog.askopenfilename(parent=self.root,filetypes=[("Encrypted case","*.svx")])
        if not path:
            return
        p=simpledialog.askstring("Open case","Case passphrase",show="*",parent=self.root)
        if p is None:
            return
        try:
            model=open_case(path,p)
        except (OSError,ValueError,TypeError):
            self.case_status.set("Archive could not be opened; current case unchanged.")
            return
        def restore():
            self.clear()
            self.model=model
            self.show_events(model["events"],"Restored case")
            self.case_status.set("Authenticated encrypted snapshot opened. Imported claims remain unverified.")
        self.confirm_replace(restore)

    def export_summary(self):
        path=filedialog.asksaveasfilename(parent=self.root,defaultextension=".json",filetypes=[("Aggregate report","*.json")])
        if not path:
            return
        try:
            export_report(path,self.model)
            self.case_status.set("Aggregate JSON report saved; no event labels or raw data included.")
        except (OSError,ValueError,TypeError):
            self.case_status.set("Report not saved. Choose a new filename.")
