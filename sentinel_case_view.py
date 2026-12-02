"""Explicit case capture, historical checkpoints and encrypted save/open."""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from sentinel_cases import KINDS,MAX_CHECKPOINTS,new_case,append_checkpoint,report_actions,save_case,open_case


class CaseWindow:
    def __init__(self,root,session):
        self.session=session
        self.case=None
        self.dirty=False
        self.window=tk.Toplevel(root)
        self.window.title("Sentinel | Incident cases")
        self.window.geometry("780x640")
        self.window.minsize(680,560)
        self.window.transient(root)
        self.window.protocol("WM_DELETE_WINDOW",self.close)
        shell=ttk.Frame(self.window,padding=12)
        shell.pack(fill="both",expand=True)
        ttk.Label(shell,text="Incident follow-through",style="Section.TLabel").pack(anchor="w")
        ttk.Label(shell,text="Capture limited observations, record actions you took, and save an encrypted case. No raw messages or secrets.",wraplength=640,style="Muted.TLabel").pack(anchor="w",pady=4)
        controls=ttk.Frame(shell)
        controls.pack(fill="x",pady=4)
        self.kind=tk.StringVar(value=KINDS[0])
        ttk.Combobox(controls,textvariable=self.kind,values=KINDS,state="readonly",width=20).pack(side="left")
        for title,fn in (("New case",self.new),("Open",self.open),("Save copy",self.save)):
            ttk.Button(controls,text=title,command=fn).pack(side="left",padx=3)
        self.current=ttk.Frame(shell)
        self.current.pack(fill="x",pady=4)
        self.done={}
        self.note=tk.StringVar(value="Start a case or open an encrypted historical case.")
        ttk.Label(shell,textvariable=self.note,wraplength=640,style="Muted.TLabel").pack(side="bottom",fill="x")
        footer=ttk.Frame(shell)
        footer.pack(side="bottom",fill="x",pady=4)
        ttk.Button(footer,text="Refresh current actions",command=self.refresh_live).pack(side="left")
        ttk.Button(footer,text="Capture checkpoint",command=self.capture).pack(side="left",padx=5)
        self.history=tk.Text(shell,height=7,wrap="word",undo=False)
        self.history.pack(fill="both",expand=True)
        self.history.configure(state="disabled")
        self.refresh_live()

    def allow_replace(self):
        return not self.dirty or messagebox.askyesno("Discard unsaved case?","Unsaved checkpoints will be lost.",parent=self.window)

    def close(self):
        if self.allow_replace():
            self.window.destroy()

    def refresh_live(self):
        for child in self.current.winfo_children():
            child.destroy()
        self.done={}
        self.action_signature=self.session.actions()
        ttk.Label(self.current,text="Current actions — mark only steps you performed",style="Muted.TLabel").pack(anchor="w")
        for action in self.action_signature:
            var=tk.BooleanVar(value=False)
            self.done[action.id]=var
            ttk.Checkbutton(self.current,text=action.title+" / "+action.id.replace("_"," "),variable=var).pack(anchor="w")

    def new(self):
        if not self.allow_replace():
            return
        self.case=new_case(self.kind.get(),self.session)
        self.dirty=True
        self.refresh_live()
        self.render()

    def capture(self):
        if self.case is None:
            self.note.set("Start or open a case first.")
            return
        if self.session.actions()!=self.action_signature:
            self.refresh_live()
            self.note.set("Current actions changed. Review the new list before capturing.")
            return
        try:
            self.case=append_checkpoint(self.case,self.session,[k for k,v in self.done.items() if v.get()])
            self.dirty=True
            self.refresh_live()
            self.render()
        except ValueError:
            self.note.set("Checkpoint not captured. Case limit reached or action state changed.")

    def render(self):
        self.history.configure(state="normal")
        self.history.delete("1.0","end")
        for row in reversed(self.case["checkpoints"]):
            self.history.insert("end",row["captured_at"]+" (historical)\n")
            for _,title,instruction,status in report_actions(row):
                self.history.insert("end",f"{status.replace('_',' ')} — {title}: {instruction}\n")
            self.history.insert("end","\n")
        self.history.configure(state="disabled")
        self.note.set(f"{len(self.case['checkpoints'])}/{MAX_CHECKPOINTS} checkpoints; completion is self-reported. Historical observations are not live.")

    def save(self):
        if self.case is None:
            return
        path=filedialog.asksaveasfilename(parent=self.window,defaultextension=".svxsc",filetypes=[("Sentinel encrypted case","*.svxsc")])
        if not path:
            return
        password=simpledialog.askstring("Case passphrase","Independent passphrase (15+ characters)",show="*",parent=self.window)
        if password is None:
            return
        if password!=simpledialog.askstring("Confirm","Repeat passphrase",show="*",parent=self.window):
            self.note.set("Passphrases did not match.")
            return
        try:
            save_case(path,self.case,password)
            self.dirty=False
            self.note.set("Encrypted case copy saved and readback verified.")
        except (OSError,ValueError,TypeError):
            self.note.set("Save not verified. Choose a new filename; inspect any new output.")

    def open(self):
        path=filedialog.askopenfilename(parent=self.window,filetypes=[("Sentinel encrypted case","*.svxsc")])
        if not path:
            return
        password=simpledialog.askstring("Open case","Case passphrase",show="*",parent=self.window)
        if password is None:
            return
        try:
            case=open_case(path,password)
            if not self.allow_replace():
                return
            self.case=case
            self.dirty=False
            self.kind.set(case["kind"])
            self.refresh_live()
            self.render()
        except (OSError,ValueError,TypeError):
            self.note.set("Case not authenticated. Existing case and live observations unchanged.")
