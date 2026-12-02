"""Separate local verification panel; no automatic checks."""
import tkinter as tk
from tkinter import ttk,filedialog,messagebox
from ready_checks import RestoreDrill,lock_policy,POLICY_SOURCE


class Checks:
    def __init__(self,parent):
        self.window=tk.Toplevel(parent)
        self.window.title("Ready | Verify a safety step")
        self.window.geometry("660x520")
        self.window.minsize(600,480)
        self.window.transient(parent)
        self.drill=RestoreDrill()
        shell=ttk.Frame(self.window,padding=16)
        shell.pack(fill="both",expand=True)
        ttk.Label(shell,text="Verify a safety step",style="Title.TLabel").pack(anchor="w")
        ttk.Label(shell,text="Only these narrow checks are measured. Other steps remain self-reported.",wraplength=550,style="Muted.TLabel").pack(anchor="w",pady=(0,10))
        a=ttk.LabelFrame(shell,text="1  |  Practice a backup restore",padding=10)
        a.pack(fill="x",pady=(0,10))
        ttk.Label(a,text="Create a harmless practice file. Back it up using your usual service, then restore a separate copy. Keep this window open.",wraplength=530).pack(anchor="w")
        buttons=ttk.Frame(a)
        buttons.pack(fill="x",pady=6)
        ttk.Button(buttons,text="Create practice file",command=self.create).pack(side="left",padx=(0,6))
        self.verify_button=ttk.Button(buttons,text="Check restored copy",command=self.verify,state="disabled")
        self.verify_button.pack(side="left")
        self.drill_status=tk.StringVar(value="Not tested")
        ttk.Label(a,textvariable=self.drill_status,wraplength=530,style="Muted.TLabel").pack(anchor="w",fill="x")
        b=ttk.LabelFrame(shell,text="2  |  Windows inactivity-lock policy",padding=10)
        b.pack(fill="x")
        ttk.Label(b,text="Read one local Windows setting. No administrator access requested; no changes made.",wraplength=530).pack(anchor="w")
        ttk.Button(b,text="Check local policy",command=self.policy).pack(anchor="w",pady=6)
        self.policy_status=tk.StringVar(value="Not tested")
        ttk.Label(b,textvariable=self.policy_status,wraplength=530,style="Muted.TLabel").pack(anchor="w",fill="x")
        ttk.Label(shell,text="A matching practice copy does not prove backup completeness or origin. A configured policy does not prove the screen actually locks. No account recovery is automatically verified.",wraplength=550,style="Muted.TLabel").pack(anchor="w",pady=10)

    def create(self):
        if self.drill.expected is not None and not messagebox.askyesno("Start a new drill?","The previous practice result will be replaced.",parent=self.window):
            return
        path=filedialog.asksaveasfilename(parent=self.window,initialfile="ready-practice.txt",defaultextension=".txt",filetypes=[("Practice file","*.txt")])
        if not path:
            return
        try:
            self.drill.create(path)
            self.verify_button.configure(state="normal")
            self.drill_status.set("Practice file created. Back it up and restore a separate copy.")
        except (OSError,ValueError):
            self.drill_status.set("Practice file not created. Choose a new filename.")

    def verify(self):
        path=filedialog.askopenfilename(parent=self.window,title="Select only the restored practice file",filetypes=[("Practice file","*.txt")])
        if not path:
            return
        try:
            result=self.drill.verify(path)
        except (OSError,ValueError):
            result="unreadable"
        self.drill_status.set({
            "match":"VERIFIED: practice bytes match. Backup origin and other files are not verified.",
            "original_or_alias":"Not verified: select a separate restored copy, not the original or its alias.",
            "different":"Not verified: the selected copy differs from the practice file.",
            "unreadable":"Not verified: the selected file could not be read within the practice-file limit.",
        }[result])

    def policy(self):
        result=lock_policy()
        self.policy_status.set({
            "unsupported":"Not verified: this specific policy check is Windows-only.",
            "unknown":"Not verified: this policy is unavailable or could not be read. Other lock settings may apply.",
            "not_enabled_by_policy":"This policy is set to zero. Other locking mechanisms may apply; review Windows sign-in settings.",
            "configured":f"OBSERVED: inactivity-lock policy = {result['seconds']} seconds. Actual locking behavior not tested.",
        }[result["status"]])
