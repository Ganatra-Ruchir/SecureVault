"""Standalone read-only forensic workbench; never accesses credential vault."""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from forensic_engine import analyze_file, correlate, import_events, synthetic_events

BG="#F5F4EF"
INK="#182A32"
MUTED="#4A606B"
ACCENT="#116B70"
DARK="#183C45"
PAPER="#FFFFFF"


class Workbench:
    def __init__(self,root):
        self.root=root
        root.title("SecureVault X | Evidence workbench")
        root.geometry("1100x740")
        root.minsize(820,620)
        root.configure(bg=BG)
        style=ttk.Style(root)
        style.theme_use("clam")
        style.configure("TFrame",background=BG)
        style.configure("TLabel",background=BG,foreground=INK)
        style.configure("Heading.TLabel",font=("TkDefaultFont",23,"bold"))
        style.configure("Muted.TLabel",foreground=MUTED)
        style.configure("TButton",padding=(9,7))
        style.configure("Treeview",rowheight=29,background=PAPER,fieldbackground=PAPER)
        shell=ttk.Frame(root,padding=18)
        shell.pack(fill="both",expand=True)
        head=ttk.Frame(shell)
        head.pack(fill="x")
        ttk.Label(head,text="S / V X     —     OFFLINE RESEARCH",style="Muted.TLabel").pack(side="left")
        ttk.Button(head,text="Clear case",command=self.clear).pack(side="right")
        ttk.Button(head,text="Synthetic case",command=self.demo).pack(side="right",padx=5)
        ttk.Label(shell,text="Evidence workbench",style="Heading.TLabel").pack(anchor="w",pady=(8,2))
        ttk.Label(shell,text="Read-only analysis • explicit file selection • no network or raw secret extraction",style="Muted.TLabel").pack(anchor="w")
        actions=ttk.Frame(shell)
        actions.pack(fill="x",pady=10)
        ttk.Button(actions,text="Analyze selected file",command=self.select_file).pack(side="left")
        ttk.Button(actions,text="Import pseudonymous events",command=self.select_events).pack(side="left",padx=8)
        self.summary=tk.StringVar(value="No active case")
        ttk.Label(shell,textvariable=self.summary,style="Muted.TLabel").pack(anchor="w",pady=(0,8))
        self.tabs=ttk.Notebook(shell)
        self.tabs.pack(fill="both",expand=True)
        self.graph_page=ttk.Frame(self.tabs,padding=8)
        self.timeline_page=ttk.Frame(self.tabs,padding=8)
        self.binary_page=ttk.Frame(self.tabs,padding=8)
        self.tabs.add(self.graph_page,text="Relationships")
        self.tabs.add(self.timeline_page,text="Timeline & review")
        self.tabs.add(self.binary_page,text="Binary structure")
        self.graph=tk.Canvas(self.graph_page,bg=PAPER,highlightthickness=0)
        self.graph.pack(fill="both",expand=True)
        self.graph.bind("<Configure>",lambda _:self.draw())
        self.finding=tk.StringVar()
        ttk.Label(self.timeline_page,textvariable=self.finding,wraplength=690).pack(anchor="w",fill="x",pady=(0,8))
        self.table=ttk.Treeview(self.timeline_page,columns=("time","kind","actor","asset","source"),show="headings")
        for key,width in (("time",200),("kind",150),("actor",115),("asset",115),("source",95)):
            self.table.heading(key,text=key.title())
            self.table.column(key,width=width,minwidth=60)
        bar=ttk.Scrollbar(self.timeline_page,command=self.table.yview)
        self.table.configure(yscrollcommand=bar.set)
        bar.pack(side="right",fill="y")
        self.table.pack(fill="both",expand=True)
        self.binary_text=tk.StringVar()
        ttk.Label(self.binary_page,textvariable=self.binary_text,wraplength=700,justify="left").pack(anchor="w",fill="x")
        self.chart=tk.Canvas(self.binary_page,bg=PAPER,highlightthickness=0)
        self.chart.pack(fill="both",expand=True,pady=(12,0))
        self.chart.bind("<Configure>",lambda _:self.draw_binary())
        self.case=None
        self.binary=None
        self.clear()

    def clear(self):
        self.case=None
        self.binary=None
        self.table.delete(*self.table.get_children())
        self.summary.set("No active case")
        self.finding.set("Import events or open a synthetic case.")
        self.binary_text.set("Choose a regular file up to 8 MiB. Only derived metadata is displayed.")
        self.draw()
        self.draw_binary()

    def demo(self):
        self.clear()
        self.show_events(synthetic_events(),"Synthetic demonstration")

    def select_events(self):
        path=filedialog.askopenfilename(parent=self.root,filetypes=[("JSON events","*.json")])
        if not path:
            return
        try:
            events=import_events(path)
            self.clear()
            self.show_events(events,"Imported observations")
        except (OSError,ValueError,TypeError):
            messagebox.showerror("Unable to import","Check the documented schema, size limit and pseudonymous labels.",parent=self.root)

    def show_events(self,events,label):
        self.case=correlate(events)
        c=self.case
        self.summary.set(f"{label}    |    {len(c['timeline'])} observations    |    {len(c['edges'])} relationships    |    {len(c['findings'])} review hypotheses")
        self.table.delete(*self.table.get_children())
        for event in c["timeline"]:
            self.table.insert("","end",values=tuple(event[k] for k in ("timestamp","kind","actor","asset","source")))
        first=c["findings"][0] if c["findings"] else None
        self.finding.set((first["explanation"]+" Evidence: "+", ".join(first["event_ids"][:12]) if first else "No rule matches. This does not establish safety.")+"\n"+c["limitation"])
        self.draw()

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
        for node in actors+assets:
            x,y=coords[node["id"]]
            canvas.create_rectangle(x-68,y-15,x+68,y+15,fill=DARK if node["type"]=="actor" else ACCENT,outline="")
            label=node["label"]
            canvas.create_text(x,y,text=label if len(label)<=18 else label[:17]+"…",fill="white",font=("TkDefaultFont",9))
        canvas.create_text(w*.25,22,text="ACTORS",fill=MUTED)
        canvas.create_text(w*.75,22,text="ASSETS",fill=MUTED)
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
                             +"\n".join(r["indicators"] or ["No structural indicators from these checks."])+"\n"+r["limitation"])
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
    root=tk.Tk()
    Workbench(root)
    root.mainloop()


if __name__=="__main__":
    main()
