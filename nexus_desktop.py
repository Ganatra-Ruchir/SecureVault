"""One local entry point for isolated, existing security workspaces."""
import argparse
import os
import queue
import threading
import subprocess
import sys
import tkinter as tk
from pathlib import Path
from tkinter import ttk, messagebox, filedialog
from nexus_checks import link_review,scam_review,device_review,PRIVACY_STEPS,FLAGS,FTC,PRIVACY,FIREWALL,next_actions,export_session

from nexus_history_view import ReviewCycle
from document_safe_view import DocumentSafe
from rehearsal_view import Rehearsal
from scam_assistant_view import MessageReview
from sentinel_evidence import EvidenceSession,LABELS
from sentinel_case_view import CaseWindow

BG="#F5F6F1"
INK="#172F29"
ACCENT="#246655"
MUTED="#51685D"
WORKSPACES=("vault","ready","investigation")


def workspace_command(name):
    if name not in WORKSPACES:
        raise ValueError("Unknown workspace")
    prefix=[sys.executable] if getattr(sys,"frozen",False) else [sys.executable,str(Path(__file__).resolve())]
    return prefix+["--workspace",name]


def launch(name):
    env=os.environ.copy()
    if getattr(sys,"frozen",False):
        env["PYINSTALLER_RESET_ENVIRONMENT"]="1"
    return subprocess.Popen(workspace_command(name),shell=False,env=env)


class Nexus:
    def __init__(self,root):
        self.root=root
        root.title("SecureVault Nexus | Personal security center")
        root.geometry("1000x700")
        root.minsize(780,620)
        root.configure(bg=BG)
        self.children={}
        self.evidence=EvidenceSession()
        self.device_observation=None
        self.link_observation=None
        self.message_observation=None
        self.device_pending=False
        self.device_queue=queue.Queue(maxsize=1)
        self.privacy_done=[tk.BooleanVar(value=False) for _ in PRIVACY_STEPS]
        self.flags={k:tk.BooleanVar(value=False) for k in FLAGS}
        style=ttk.Style(root)
        style.theme_use("clam")
        style.configure("TFrame",background=BG)
        style.configure("TLabel",background=BG,foreground=INK,font=("TkDefaultFont",10))
        style.configure("Muted.TLabel",foreground=MUTED)
        style.configure("Title.TLabel",font=("TkDefaultFont",25,"bold"))
        style.configure("Section.TLabel",font=("TkDefaultFont",15,"bold"))
        style.configure("Card.TFrame",background="#FFFFFF",relief="solid",borderwidth=1)
        style.configure("Card.TLabel",background="#FFFFFF",foreground=INK)
        style.configure("TButton",padding=(10,7))
        style.configure("Home.TButton",padding=(8,3))
        style.configure("TCheckbutton",background=BG,foreground=INK,padding=4)
        style.configure("TNotebook",background=BG)
        style.configure("TNotebook.Tab",padding=(10,5))
        style.map("TNotebook.Tab",background=[("selected",ACCENT)],foreground=[("selected","white")])
        shell=ttk.Frame(root,padding=12)
        shell.pack(fill="both",expand=True)
        ttk.Label(shell,text="SECUREVAULT  /  NEXUS",style="Muted.TLabel").pack(anchor="w")
        ttk.Label(shell,text="Your digital safety, in one place",style="Title.TLabel").pack(anchor="w",pady=(0,2))
        ttk.Label(shell,text="Local tools • no account • no background monitoring",style="Muted.TLabel").pack(anchor="w",pady=(0,5))
        self.status=tk.StringVar(value="No security score is calculated. Checks have limited scope.")
        ttk.Label(shell,textvariable=self.status,wraplength=710,style="Muted.TLabel").pack(side="bottom",fill="x",pady=(6,0))
        self.tabs=ttk.Notebook(shell)
        self.tabs.pack(fill="both",expand=True)
        self.pages={}
        for key,title in (("home","Overview"),("device","Device"),("scam","Scam review"),("privacy","Privacy & family"),("review","Action plan"),("history","History"),("documents","Safe")):
            page=ttk.Frame(self.tabs,padding=10)
            self.pages[key]=page
            self.tabs.add(page,text=title)
        self.tabs.enable_traversal()
        self.home()
        self.device()
        self.scam()
        self.privacy()
        self.review_page()
        self.cycle=ReviewCycle(self,self.pages['history'])
        self.document_safe=DocumentSafe(root,self.pages['documents'])
        ttk.Button(self.pages["documents"],text="Advanced integrity and investigation",command=lambda:self.open_workspace("investigation")).pack(anchor="w",pady=6)
        root.protocol("WM_DELETE_WINDOW",self.close)

    def home(self):
        page=self.pages["home"]
        for col in range(2):
            page.columnconfigure(col,weight=1,uniform="cards")
        entries=[
            ("01  Protect your device","Review local Windows settings.",lambda:self.tabs.select(self.pages["device"])),
            ("02  Review a suspicious link","Inspect warning signs without visiting it.",lambda:self.tabs.select(self.pages["scam"])),
            ("03  Protect your privacy","Review permissions and household habits.",lambda:self.tabs.select(self.pages["privacy"])),
            ("04  Secure your accounts","Open your existing encrypted vault.",lambda:self.open_workspace("vault")),
            ("05  Recovery rehearsal","Practice emergency readiness before device loss.",self.open_rehearsal),
            ("06  Protect your documents","Encrypted copies and integrity reviews.",lambda:self.tabs.select(self.pages["documents"])),
        ]
        self.home_buttons=[]
        self.home_status=[]
        self.home_status_values=("Not checked","Not checked","0/6 reviewed","Separate vault","Practice & recovery","Encrypted document safe")
        for i,(title,desc,fn) in enumerate(entries):
            cell=ttk.Frame(page,style="Card.TFrame",padding=6)
            cell.grid(row=i//2,column=i%2,sticky="nsew",padx=3,pady=3)
            page.rowconfigure(i//2,weight=1)
            ttk.Label(cell,text=title,style="Card.TLabel",font=("TkDefaultFont",11,"bold")).pack(anchor="w")
            ttk.Label(cell,text=desc,style="Card.TLabel",wraplength=290).pack(anchor="w",pady=(2,3))
            status=tk.StringVar(value=self.home_status_values[i])
            self.home_status.append(status)
            footer=ttk.Frame(cell,style="Card.TFrame",borderwidth=0)
            footer.pack(side="bottom",fill="x")
            button=ttk.Button(footer,text="Open",command=fn,style="Home.TButton")
            button.pack(side="right")
            ttk.Label(footer,textvariable=status,style="Card.TLabel",font=("TkDefaultFont",9),wraplength=195).pack(side="left",fill="x",expand=True)
            self.home_buttons.append(button)

    def open_rehearsal(self):
        if getattr(self,"rehearsal",None) is not None and self.rehearsal.window.winfo_exists():
            self.rehearsal.window.lift()
            return
        self.rehearsal=Rehearsal(self.root)
        ttk.Button(self.rehearsal.window,text="Open emergency response and backup drills",command=lambda:self.open_workspace("ready")).pack(side="bottom",pady=4)

    def open_workspace(self,name):
        existing=self.children.get(name)
        if existing is not None and existing.poll() is None:
            self.status.set("That workspace is already open in a separate window.")
            return
        try:
            self.children[name]=launch(name)
            self.status.set("Opened a separate local workspace. Close it independently when finished.")
        except OSError:
            self.status.set("Workspace could not be started.")

    def device(self):
        page=self.pages["device"]
        ttk.Label(page,text="Local device review",style="Section.TLabel").pack(anchor="w")
        ttk.Label(page,text="Optional Windows firewall profile configuration and inactivity-lock policy checks. No settings are changed.",wraplength=670).pack(anchor="w",pady=6)
        self.device_button=ttk.Button(page,text="Run local checks",command=self.run_device)
        self.device_button.pack(anchor="w",pady=5)
        self.device_result=tk.StringVar(value="Not checked")
        ttk.Label(page,textvariable=self.device_result,wraplength=670,justify="left").pack(anchor="w",fill="x",pady=8)
        ttk.Label(page,text="Other device settings: review updates, disk encryption and antivirus using your device's official settings. These are not measured here.",wraplength=670,style="Muted.TLabel").pack(anchor="w",pady=5)
        ttk.Label(page,text=FIREWALL,wraplength=670,style="Muted.TLabel").pack(anchor="w")

    def run_device(self):
        if self.device_pending:
            return
        self.device_pending=True
        self.device_button.configure(state="disabled")
        self.device_result.set("Checking local configuration…")
        def work():
            try:
                result=device_review()
            except (OSError,ValueError,TypeError,RuntimeError):
                result={"firewall":None,"lock":{"status":"unknown","seconds":None}}
            self.device_queue.put(result)
        threading.Thread(target=work,daemon=True).start()
        self.root.after(50,self.poll_device)

    def poll_device(self):
        try:
            result=self.device_queue.get_nowait()
        except queue.Empty:
            self.root.after(50,self.poll_device)
            return
        self.device_pending=False
        self.device_button.configure(state="normal")
        self.evidence.ingest_device(result)
        self.device_observation=result
        profiles=result["firewall"]
        lines=["Firewall configuration:"]
        if profiles is None:
            lines.append("Not verified — unsupported, unavailable or permission denied.")
        else:
            lines.extend(f"{name}: {'enabled' if profiles[name] is True else 'not enabled' if profiles[name] is False else 'unknown'}" for name in ("Domain","Private","Public"))
        lock=result["lock"]
        lines.append("Inactivity-lock policy: "+(f"{lock['seconds']} seconds configured" if lock["status"]=="configured" else lock["status"].replace("_"," ")))
        lines.append("These settings do not prove actual protection or screen-lock behavior.")
        self.device_result.set("\n".join(lines))
        self.home_status[0].set("Observed; review details" if profiles is not None else "Not verified")
        self.update_review()

    def scam(self):
        page=self.pages["scam"]
        ttk.Label(page,text="Pause before you click",style="Section.TLabel").pack(anchor="w")
        ttk.Button(page,text="Explain a suspicious message",command=self.open_message).pack(anchor="w",pady=3)
        ttk.Label(page,text="Optional: inspect a copied HTTP(S) URL locally. Do not paste passwords or private recovery links.",wraplength=670).pack(anchor="w",pady=4)
        row=ttk.Frame(page)
        row.pack(fill="x")
        self.url=tk.StringVar()
        ttk.Entry(row,textvariable=self.url).pack(side="left",fill="x",expand=True)
        ttk.Button(row,text="Inspect",command=self.inspect).pack(side="left",padx=5)
        self.link_result=tk.StringVar(value="Not checked. No URL is opened.")
        ttk.Label(page,textvariable=self.link_result,wraplength=670,justify="left").pack(anchor="w",fill="x",pady=5)
        for key,label in FLAGS.items():
            ttk.Checkbutton(page,text=label,variable=self.flags[key],command=self.review_signs).pack(anchor="w")
        self.scam_result=tk.StringVar()
        ttk.Label(page,textvariable=self.scam_result,wraplength=670,style="Muted.TLabel").pack(anchor="w",fill="x",pady=5)
        self.review_signs()

    def open_message(self):
        if getattr(self,"message_review",None) is not None and self.message_review.window.winfo_exists():
            self.message_review.window.lift()
            return
        self.message_review=MessageReview(self.root,self.message_result)

    def message_result(self,status):
        self.message_observation=status
        if status is None:
            self.evidence.clear("message")
        else:
            self.evidence.put("message",status)
        self.update_review()

    def inspect(self):
        result=link_review(self.url.get())
        self.link_observation=result["status"]
        self.evidence.put("link",result["status"])
        self.home_status[1].set("Reviewed; not a safety verdict")
        self.url.set("")
        self.link_result.set("; ".join(result["indicators"])+"\nNot a safety verdict. Verify the sender through an official channel." if result["indicators"] else "No supported structural indicators. This does not mean the link is safe.")
        self.update_review()

    def review_signs(self):
        result=scam_review([k for k,v in self.flags.items() if v.get()])
        self.scam_result.set(result["action"]+"\nReference: "+FTC)
        self.evidence.put("warning_signs","reported" if result["selected"] else "none_reported")
        self.update_review()

    def privacy(self):
        page=self.pages["privacy"]
        ttk.Label(page,text="Privacy and household safety",style="Section.TLabel").pack(anchor="w")
        ttk.Label(page,text="Manual review only — no permission inventory or family monitoring.",style="Muted.TLabel").pack(anchor="w",pady=4)
        self.privacy_count=tk.StringVar()
        ttk.Label(page,textvariable=self.privacy_count,style="Muted.TLabel").pack(anchor="w")
        for i,(title,action) in enumerate(PRIVACY_STEPS):
            ttk.Checkbutton(page,text=title,variable=self.privacy_done[i],command=self.update_privacy).pack(anchor="w")
            ttk.Label(page,text=action,wraplength=670,style="Muted.TLabel").pack(anchor="w",padx=26)
        self.update_privacy()

    def update_privacy(self):
        self.privacy_count.set(f"{sum(v.get() for v in self.privacy_done)} of {len(PRIVACY_STEPS)} reviewed — self-reported, session only")
        self.home_status[2].set(f"{sum(v.get() for v in self.privacy_done)}/6 self-reported")
        self.evidence.put("privacy","reviewed" if all(v.get() for v in self.privacy_done) else "incomplete")
        self.update_review()

    def review_page(self):
        page=self.pages["review"]
        ttk.Label(page,text="Your next actions",style="Section.TLabel").pack(anchor="w")
        ttk.Label(page,text="Based on this session's limited observations and your own checkmarks. No security score.",wraplength=670,style="Muted.TLabel").pack(anchor="w",pady=4)
        controls=ttk.Frame(page)
        controls.pack(fill="x",pady=4)
        ttk.Button(controls,text="Save action plan",command=self.save_review).pack(side="left")
        ttk.Button(controls,text="Evidence details",command=self.show_evidence).pack(side="left",padx=5)
        ttk.Button(controls,text="Incident cases",command=self.open_incident).pack(side="left")
        self.action_body=ttk.Frame(page)
        self.action_body.pack(fill="both",expand=True)
        self.update_review()

    def review_args(self):
        return (self.device_observation,self.link_observation,sum(v.get() for v in self.flags.values()),sum(v.get() for v in self.privacy_done))

    def update_review(self):
        if not hasattr(self,"action_body"):
            return
        for child in self.action_body.winfo_children():
            child.destroy()
        for item in self.evidence.actions():
            title,action,target=item.title,item.instruction,item.target
            line=ttk.Frame(self.action_body)
            line.pack(fill="x",pady=4)
            fn=(lambda:self.open_workspace("ready")) if target=="ready" else (lambda t=target:self.tabs.select(self.pages[t]))
            ttk.Button(line,text=title,width=12,command=fn).pack(side="left",padx=(0,6))
            ttk.Label(line,text=action,wraplength=470,justify="left").pack(side="left",fill="x",expand=True)

    def open_incident(self):
        if getattr(self,"incident",None) is not None and self.incident.window.winfo_exists():
            self.incident.window.lift()
            return
        self.incident=CaseWindow(self.root,self.evidence)

    def show_evidence(self):
        if getattr(self,"evidence_window",None) is not None and self.evidence_window.winfo_exists():
            self.evidence_window.destroy()
        w=tk.Toplevel(self.root)
        self.evidence_window=w
        w.title("Sentinel | Current evidence")
        w.geometry("680x390")
        w.transient(self.root)
        shell=ttk.Frame(w,padding=12)
        shell.pack(fill="both",expand=True)
        ttk.Label(shell,text="What supports these actions?",style="Section.TLabel").pack(anchor="w")
        ttk.Label(shell,text="Observed = a limited setting read. Inferred = a warning indicator. Reported = your response. Unknown = not established.",wraplength=630,style="Muted.TLabel").pack(anchor="w",pady=5)
        tree=ttk.Treeview(shell,columns=("source","value","state","time"),show="headings",height=6)
        for key,label,width in (("source","Source",160),("value","Result",120),("state","State",90),("time","UTC collection",160)):
            tree.heading(key,text=label)
            tree.column(key,width=width)
        for r in self.evidence.records():
            tree.insert("","end",values=(LABELS[r.source],r.value.replace("_"," "),r.state,r.collected_at[:16].replace("T"," ")))
        tree.pack(fill="both",expand=True)
        ttk.Label(shell,text="Session snapshot only. No saved history, raw messages or safety certification.",style="Muted.TLabel",wraplength=630).pack(anchor="w",pady=5)

    def save_review(self):
        path=filedialog.asksaveasfilename(parent=self.root,defaultextension=".txt",filetypes=[("Action plan","*.txt")])
        if not path:
            return
        try:
            self.evidence.export_plan(path)
            self.status.set("Session action plan saved. No raw URLs or individual policy values included.")
        except (OSError,ValueError):
            self.status.set("Plan not saved. Choose a new filename.")

    def close(self):
        if getattr(self,"incident",None) is not None and self.incident.window.winfo_exists() and not self.incident.allow_replace():
            return
        if not self.cycle.allow_replace():
            return
        if any(p.poll() is None for p in self.children.values()):
            if not messagebox.askyesno("Close dashboard?","Other security workspaces remain open. Close the dashboard only?",parent=self.root):
                return
        self.url.set("")
        self.root.destroy()


def main():
    import multiprocessing
    multiprocessing.freeze_support()
    parser=argparse.ArgumentParser(description="SecureVault Nexus personal security center")
    parser.add_argument("--workspace",choices=WORKSPACES)
    parser.add_argument("--self-test",action="store_true")
    args=parser.parse_args()
    if args.workspace:
        # Isolated child process; pass no user arguments or secrets.
        sys.argv=[sys.argv[0]]+(["--self-test"] if args.self_test else [])
        if args.workspace=="vault":
            from desktop import main as run
        elif args.workspace=="ready":
            from readiness_desktop import main as run
        else:
            from forensic_desktop import main as run
        return run()
    root=tk.Tk()
    app=Nexus(root)
    if args.self_test:
        try:
            root.update()
            app.url.set("http://example.invalid")
            app.inspect()
            return 0 if len(app.home_buttons)==6 and "HTTP" in app.link_result.get() and not app.url.get() else 1
        finally:
            root.destroy()
    root.mainloop()
    return 0


if __name__=="__main__":
    raise SystemExit(main())
