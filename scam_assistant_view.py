"""A plain-language, offline warning-sign assistant."""
import tkinter as tk
from tkinter import ttk
from scam_assistant import review_message,MAX_TEXT,SOURCE


class ScamAssistant:
    def __init__(self,root,on_result=None):
        self.window=tk.Toplevel(root)
        self.window.title("SecureVault | Message review")
        self.window.geometry("760x620")
        self.window.minsize(650,540)
        self.window.transient(root)
        self.on_result=on_result
        shell=ttk.Frame(self.window,padding=14)
        shell.pack(fill="both",expand=True)
        ttk.Label(shell,text="Review a suspicious message",style="Section.TLabel").pack(anchor="w")
        ttk.Label(shell,text="Paste a redacted message. Remove names, codes, account details and private links first. Nothing is sent or saved.",wraplength=650,style="Muted.TLabel").pack(anchor="w",pady=(0,5))
        self.input=tk.Text(shell,height=5,wrap="word",undo=False,exportselection=False)
        self.input.pack(fill="x",pady=4)
        controls=ttk.Frame(shell)
        controls.pack(fill="x",pady=4)
        ttk.Button(controls,text="Review message",command=self.inspect).pack(side="left")
        ttk.Button(controls,text="Clear",command=self.clear).pack(side="right")
        self.summary=tk.StringVar(value="Not reviewed")
        ttk.Label(shell,textvariable=self.summary,style="Section.TLabel").pack(anchor="w",pady=4)
        self.output=tk.Text(shell,wrap="word",height=8,undo=False,exportselection=False,padx=8,pady=8)
        self.output.pack(fill="both",expand=True)
        self.output.configure(state="disabled")
        ttk.Label(shell,text="English wording rules only • not a fraud verdict • no link visits",wraplength=650,style="Muted.TLabel").pack(anchor="w",pady=(5,0))
        self.window.protocol("WM_DELETE_WINDOW",self.close)

    def render(self,text):
        self.output.configure(state="normal")
        self.output.delete("1.0","end")
        self.output.insert("1.0",text)
        self.output.configure(state="disabled")

    def inspect(self):
        text=self.input.get("1.0",f"1.0 + {MAX_TEXT+1} chars")
        self.input.delete("1.0","end")
        result=review_message(text)
        del text
        self.summary.set({"review":"Warning signs to review","inconclusive":"No supported signs found — inconclusive","unavailable":"Review unavailable"}[result["status"]])
        lines=[result["action"],""]
        for item in result["findings"]:
            lines.extend([item["title"],item["advice"],""])
        lines.extend([result["limitation"],"",f"Reference: {SOURCE}"])
        self.render("\n".join(lines))
        if self.on_result:
            self.on_result(result["status"])

    def clear(self):
        self.input.delete("1.0","end")
        self.render("")
        self.summary.set("Not reviewed")
        if self.on_result:
            self.on_result(None)

    def close(self):
        self.input.delete("1.0","end")
        self.window.destroy()
