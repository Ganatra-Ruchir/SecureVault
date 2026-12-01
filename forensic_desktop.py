"""Standalone read-only forensic workbench; never accesses credential vault."""
import argparse
import json
from research_view import ResearchView
from casebook_view import CasebookView
from integrity_view import IntegrityView
import tkinter as tk
from case_ui import CaseControls
from case_intelligence import synthetic_flows, synthetic_recovery
from tkinter import ttk, filedialog, messagebox
from forensic_engine import analyze_file, correlate, import_events, synthetic_events

BG="#F5F4EF"
INK="#182A32"
MUTED="#4A606B"
ACCENT="#116B70"
DARK="#183C45"
PAPER="#FFFFFF"


class Workbench(CaseControls):
    def __init__(self,root):
        self.root=root
        root.title("SecureVault X | Casebook")
        root.geometry("1100x740")
        root.minsize(820,620)
        root.configure(bg=BG)
        style=ttk.Style(root)
        style.theme_use("clam")
        style.configure("TFrame",background=BG)
        style.configure("TLabel",background=BG,foreground=INK)
        style.configure("Heading.TLabel",font=("TkDefaultFont",23,"bold"))
        style.configure("Muted.TLabel",foreground=MUTED)
        style.configure("TButton",padding=(8,6),background=PAPER,foreground=INK,bordercolor="#CAD4D6")
        style.map("TButton",background=[("active","#DCEBEA")],bordercolor=[("focus",ACCENT)])
        style.configure("Brand.TFrame",background=DARK)
        style.configure("Brand.TLabel",background=DARK,foreground="white",font=("TkDefaultFont",10,"bold"))
        style.configure("Brand.TButton",background=DARK,foreground="white",bordercolor="#71969E")
        style.map("Brand.TButton",background=[("active",ACCENT)],foreground=[("active","white")])
        style.configure("TNotebook",background=BG,borderwidth=0)
        style.configure("TNotebook.Tab",background="#E2E9E8",foreground=INK,padding=(8,5),font=("TkDefaultFont",10))
        style.map("TNotebook.Tab",background=[("selected",DARK)],foreground=[("selected","white")])
        style.configure("Treeview.Heading",background="#E2E9E8",foreground=INK,relief="flat")
        style.map("Treeview",background=[("selected","#DCEBEA")],foreground=[("selected",INK)])
        style.configure("Treeview",rowheight=29,background=PAPER,fieldbackground=PAPER)
        shell=ttk.Frame(root,padding=18)
        shell.pack(fill="both",expand=True)
        head=ttk.Frame(shell,style="Brand.TFrame",padding=(12,7))
        head.pack(fill="x")
        ttk.Label(head,text="SECUREVAULT X  /  CASEBOOK",style="Brand.TLabel").pack(side="left")
        ttk.Button(head,text="Clear",style="Brand.TButton",command=lambda:self.confirm_replace(self.clear)).pack(side="right")
        ttk.Button(head,text="Demo",style="Brand.TButton",command=lambda:self.confirm_replace(self.demo)).pack(side="right",padx=5)
        self.actions=ttk.Frame(shell)
        self.actions.pack(fill="x",pady=(7,4))
        ttk.Button(self.actions,text="Analyze file",command=self.select_file).pack(side="left")
        ttk.Button(self.actions,text="Import events",command=self.select_events).pack(side="left",padx=5)
        self.summary=tk.StringVar(value="No active case")
        self.summary_label=ttk.Label(shell,textvariable=self.summary,style="Muted.TLabel",wraplength=730)
        self.summary_label.pack(anchor="w",pady=(0,5))
        ttk.Label(shell,text="OFFLINE  ·  READ-ONLY ANALYSIS  ·  EXPLICIT INPUTS",style="Muted.TLabel").pack(side="bottom",fill="x",pady=(5,0))
        self.tabs=ttk.Notebook(shell)
        self.tabs.pack(fill="both",expand=True)
        self.graph_page=ttk.Frame(self.tabs,padding=8)
        self.timeline_page=ttk.Frame(self.tabs,padding=8)
        self.binary_page=ttk.Frame(self.tabs,padding=8)
        self.tabs.add(self.graph_page,text="Graph")
        self.tabs.add(self.timeline_page,text="Timeline")
        self.tabs.add(self.binary_page,text="Binary")
        self.graph=tk.Canvas(self.graph_page,bg=PAPER,highlightthickness=0)
        metricrow=ttk.Frame(self.graph_page)
        metricrow.pack(fill="x",pady=(0,7))
        self.graph_metrics=[]
        for i,label in enumerate(("ACTORS","ASSETS","RELATIONSHIPS")):
            metricrow.columnconfigure(i,weight=1,uniform="graphmetric")
            cell=ttk.Frame(metricrow,style="Brand.TFrame",padding=(10,5))
            cell.grid(row=0,column=i,sticky="nsew",padx=(0,5 if i<2 else 0))
            value=tk.StringVar(value="0")
            ttk.Label(cell,textvariable=value,style="Brand.TLabel",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(cell,text=label,style="Brand.TLabel",font=("TkDefaultFont",9)).pack(anchor="w")
            self.graph_metrics.append(value)
        self.graph_note=tk.StringVar(value="Select a node to inspect its reported observations.")
        self.graph_footer=ttk.Label(self.graph_page,textvariable=self.graph_note,wraplength=690)
        self.graph_footer.pack(fill="x",side="bottom",pady=(6,0))
        nav=ttk.Frame(self.graph_page)
        nav.pack(fill="x",pady=(0,5))
        self.node_choice=tk.StringVar(value="")
        self.node_picker=ttk.Combobox(nav,textvariable=self.node_choice,state="readonly",width=35)
        self.node_picker.pack(side="left",fill="x",expand=True)
        self.node_picker.bind("<<ComboboxSelected>>",lambda _:self.open_node_choice())
        ttk.Button(nav,text="Inspect selected node",command=self.open_node_choice).pack(side="right",padx=(6,0))
        self.graph.pack(fill="both",expand=True)
        self.graph.bind("<Configure>",lambda _:self.draw())
        self.finding=tk.StringVar()
        ttk.Label(self.timeline_page,textvariable=self.finding,wraplength=690).pack(anchor="w",fill="x",pady=(0,8))
        self.review=tk.StringVar(value="All observations")
        self.review_picker=ttk.Combobox(self.timeline_page,textvariable=self.review,state="readonly")
        self.review_picker.pack(fill="x",pady=(0,6))
        self.review_picker.bind("<<ComboboxSelected>>",lambda _:self.show_selection())
        tools=ttk.Frame(self.timeline_page)
        tools.pack(fill="x",pady=(0,6))
        ttk.Label(tools,text="Filter observations").pack(side="left",padx=(0,6))
        self.query=tk.StringVar()
        self.query_entry=ttk.Entry(tools,textvariable=self.query,exportselection=False)
        self.query_entry.pack(side="left",fill="x",expand=True)
        self.query.trace_add("write",lambda *_:self.render_timeline())
        ttk.Button(tools,text="Reset",command=lambda:self.query.set("")).pack(side="left",padx=5)
        self.timeline_count=tk.StringVar(value="0 observations")
        self.count_label=ttk.Label(self.timeline_page,textvariable=self.timeline_count,style="Muted.TLabel")
        self.count_label.pack(side="bottom",fill="x",pady=(5,0))
        self.table=ttk.Treeview(self.timeline_page,columns=("id","time","kind","actor","asset","source"),show="headings")
        for key,width in (("id",80),("time",180),("kind",125),("actor",100),("asset",100),("source",85)):
            self.table.heading(key,text=key.title())
            self.table.column(key,width=width,minwidth=60)
        bar=ttk.Scrollbar(self.timeline_page,command=self.table.yview)
        self.table.configure(yscrollcommand=bar.set)
        bar.pack(side="right",fill="y")
        horizontal=ttk.Scrollbar(self.timeline_page,orient="horizontal",command=self.table.xview)
        self.table.configure(xscrollcommand=horizontal.set)
        horizontal.pack(side="bottom",fill="x")
        self.table.pack(fill="both",expand=True)
        self.binary_text=tk.StringVar()
        ttk.Label(self.binary_page,textvariable=self.binary_text,wraplength=700,justify="left").pack(anchor="w",fill="x")
        self.chart=tk.Canvas(self.binary_page,bg=PAPER,highlightthickness=0)
        self.chart.pack(fill="both",expand=True,pady=(12,0))
        self.chart.bind("<Configure>",lambda _:self.draw_binary())
        self.case=None
        self.binary=None
        self.timeline_scope=[]
        self.build_case_tabs(shell)
        self.research=ResearchView(self.tabs)
        self.tabs.add(self.research.frame,text="Research")
        self.casebook=CasebookView(self)
        self.tabs.insert(0,self.casebook.frame,text="Casebook")
        self.integrity=IntegrityView(self.tabs)
        self.tabs.insert(0,self.integrity.frame,text="Integrity")
        self.tabs.enable_traversal()
        self.clear()
        self.tabs.select(self.integrity.frame)
        root.protocol("WM_DELETE_WINDOW",self.close)

    def clear(self):
        self.case=None
        self.binary=None
        self.timeline_scope=[]
        self.query.set("")
        self.render_timeline()
        self.node_picker.configure(values=())
        self.node_choice.set("")
        for value in self.graph_metrics:
            value.set("0")
        self.review_picker.configure(values=("All observations",))
        self.review.set("All observations")
        self.graph_note.set("Select a node to inspect its reported observations.")
        self.summary.set("No active case")
        self.finding.set("Import events or open a synthetic case.")
        self.binary_text.set("Choose a regular file up to 8 MiB. Only derived metadata is displayed.")
        self.draw()
        self.draw_binary()
        self.reset_model()
        if hasattr(self,"casebook"):
            self.casebook.reset()

    def confirm_replace(self, action):
        if (hasattr(self,"casebook") and self.casebook.book["revisions"]) or self.case is not None or self.binary is not None or self.model["flows"] or self.model["recovery"]["accounts"] or self.model["recovery"]["roots"]:
            if not messagebox.askyesno("Replace current case?", "Unsaved in-memory observations will be cleared. Continue?",parent=self.root):
                return
        action()

    def close(self):
        if (self.integrity.approved or self.integrity.observed) and not messagebox.askyesno("Close integrity workspace?","Unsaved integrity observations and baseline will be discarded.",parent=self.root):
            return
        self.confirm_replace(self.root.destroy)

    def demo(self):
        self.clear()
        self.model["flows"]=synthetic_flows()
        self.model["recovery"]=synthetic_recovery()
        self.show_events(synthetic_events(),"Synthetic demonstration")

    def select_events(self):
        path=filedialog.askopenfilename(parent=self.root,filetypes=[("JSON events","*.json")])
        if not path:
            return
        try:
            events=import_events(path)
            if self.model["events"] and not messagebox.askyesno("Replace observations?","Replace current event rows? Other case components remain.",parent=self.root):
                return
            self.show_events(events,"Imported observations")
        except (OSError,ValueError,TypeError):
            messagebox.showerror("Unable to import","Check the documented schema, size limit and pseudonymous labels.",parent=self.root)

    def show_events(self,events,label):
        self.case=correlate(events)
        c=self.case
        self.model["events"]=c["timeline"]
        self.update_case_views()
        self.summary.set(f"{label}    |    {len(c['timeline'])} observations    |    {len(c['edges'])} relationships    |    {len(c['findings'])} review hypotheses")
        counts=(sum(n["type"]=="actor" for n in c["nodes"]),sum(n["type"]=="asset" for n in c["nodes"]),len(c["edges"]))
        for value,count in zip(self.graph_metrics,counts):
            value.set(f"{count:,}")
        self.node_picker.configure(values=[n["id"] for n in c["nodes"]])
        self.node_choice.set("")
        self.query.set("")
        choices=["All observations"]+[f"Review {i+1} · {f['rule']}" for i,f in enumerate(c["findings"])]
        self.review_picker.configure(values=choices)
        self.review.set("All observations")
        self.show_selection()
        self.draw()
        self.casebook.refresh()

    def populate_timeline(self,events):
        self.timeline_scope=list(events)
        self.render_timeline()

    def render_timeline(self):
        if not hasattr(self,"table") or not hasattr(self,"timeline_scope"):
            return
        self.table.delete(*self.table.get_children())
        q=self.query.get().strip().casefold()
        visible=[e for e in self.timeline_scope if not q or any(q in v.casefold() for v in e.values())]
        for event in visible:
            self.table.insert("","end",values=tuple(event[k] for k in ("id","timestamp","kind","actor","asset","source")))
        self.timeline_count.set(f"{len(visible):,} of {len(self.timeline_scope):,} observations in current selection")

    def open_node_choice(self):
        if self.case:
            node=next((n for n in self.case["nodes"] if n["id"]==self.node_choice.get()),None)
            if node:
                self.inspect_node(node)

    def show_selection(self):
        if not self.case:
            return
        idx=self.review_picker.current()-1
        if 0<=idx<len(self.case["findings"]):
            finding=self.case["findings"][idx]
            ids=set(finding["event_ids"])
            events=[e for e in self.case["timeline"] if e["id"] in ids]
            self.finding.set(finding["explanation"]+"\n"+self.case["limitation"])
        else:
            events=self.case["timeline"]
            self.finding.set(f"{len(self.case['findings'])} review hypotheses. Select a review to inspect supporting observations. "+self.case["limitation"])
        self.populate_timeline(events)

    def inspect_node(self,node):
        if not self.case:
            return
        events=[e for e in self.case["timeline"] if e[node["type"]]==node["label"]]
        self.graph_note.set(f"{node['type'].title()}: {node['label']} — {len(events)} reported observations")
        self.review.set("All observations")
        self.query.set("")
        self.populate_timeline(events)
        self.finding.set(f"Node selection: {node['label']} ({node['type']}). "+self.case["limitation"])
        self.tabs.select(self.timeline_page)

    def draw(self):
        canvas=self.graph
        canvas.delete("all")
        w,h=canvas.winfo_width(),canvas.winfo_height()
        if not self.case or not self.case["nodes"]:
            canvas.create_text(w/2,h/2,text="No relationships to display",fill=MUTED)
            return
        # Display a bounded slice, retaining the full timeline and total counts.
        nodes=self.case["nodes"]
        actors=[n for n in nodes if n["type"]=="actor"][:8]
        assets=[n for n in nodes if n["type"]=="asset"][:8]
        coords={}
        for group,x in ((actors,w*.25),(assets,w*.75)):
            for i,node in enumerate(group):
                coords[node["id"]]=(x,55+(h-100)*(i+1)/(len(group)+1))
        for edge in self.case["edges"]:
            if edge["from"] in coords and edge["to"] in coords:
                x,y=coords[edge["from"]];u,v=coords[edge["to"]]
                canvas.create_line(x,y,u,v,fill="#83A3AC",width=1+min(3,len(edge["event_ids"])))
                # Edge weights are reported observation counts, not confidence.
                canvas.create_text((x+u)/2,(y+v)/2-10,text=str(len(edge["event_ids"])),fill=MUTED,font=("TkDefaultFont",9,"bold"))
        for node in actors+assets:
            x,y=coords[node["id"]]
            tag="node-"+node["id"]
            canvas.create_rectangle(x-68,y-15,x+68,y+15,fill=DARK if node["type"]=="actor" else ACCENT,outline="",tags=(tag,))
            label=node["label"]
            canvas.create_text(x,y,text=label if len(label)<=18 else label[:17]+"…",fill="white",font=("TkDefaultFont",9),tags=(tag,))
            canvas.tag_bind(tag,"<Button-1>",lambda _,n=node:self.inspect_node(n))
        canvas.create_text(w*.25,22,text="ACTORS",fill=MUTED,font=("TkDefaultFont",10,"bold"))
        canvas.create_text(w*.75,22,text="ASSETS",fill=MUTED,font=("TkDefaultFont",10,"bold"))
        if len(nodes)>len(coords):
            canvas.create_text(w/2,h-15,text=f"Showing {len(coords)} of {len(nodes)} nodes; full observations in timeline",fill=MUTED)

    def select_file(self):
        path=filedialog.askopenfilename(parent=self.root)
        if not path:
            return
        try:
            self.binary=analyze_file(path)
        except (OSError,ValueError):
            messagebox.showerror("Unable to analyze","Select an unchanged regular file up to 8 MiB.",parent=self.root)
            return
        r=self.binary
        self.binary_text.set(f"SHA-256: {r['sha256']}\nSize: {r['size']} bytes   |   Signature: {r['signature']}   |   Entropy: {r['entropy']:.4f} bits/byte\n"
                             +"\n".join(r["indicators"] or ["No structural indicators from these checks."])+"\n"+r["limitation"]+"\nStructure: "+json.dumps(r["structure"],ensure_ascii=True,separators=(", ",": ")))
        self.tabs.select(self.binary_page)
        self.draw_binary()

    def draw_binary(self):
        c=self.chart
        c.delete("all")
        w,h=c.winfo_width(),c.winfo_height()
        blocks=self.binary["blocks"] if self.binary else []
        if not blocks:
            c.create_text(w/2,h/2,text="No block data",fill=MUTED)
            return
        left,top,right,bottom=36,20,w-14,h-28
        if right<=left or bottom<=top:
            return
        for level in (0,4,8):
            y=bottom-(bottom-top)*level/8
            c.create_line(left,y,right,y,fill="#D5E1E2")
            c.create_text(left-10,y,text=str(level),fill=MUTED)
        step=(right-left)/len(blocks)
        for i,b in enumerate(blocks):
            height=(bottom-top)*b["entropy"]/8
            c.create_rectangle(left+i*step,bottom-height,left+(i+1)*step,bottom,fill=ACCENT,outline="")
        c.create_text((left+right)/2,h-10,text="64 KiB blocks • byte entropy (0–8 bits/byte)",fill=MUTED)


def main():
    parser=argparse.ArgumentParser(description="Offline forensic evidence workbench")
    parser.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    root=tk.Tk()
    app=Workbench(root)
    if args.self_test:
        try:
            app.demo()
            root.update()
            if len(app.case["timeline"])!=6 or len(app.network_result["review"])!=1:
                return 1
            app.clear()
            return 0 if app.case is None and not app.model["events"] else 1
        finally:
            root.destroy()
    root.mainloop()
    return 0


if __name__=="__main__":
    raise SystemExit(main())
