"""Explicit one-message analysis. No automatic collection, links or history."""
import tkinter as tk
from tkinter import ttk, simpledialog
import json
import time
from guardian_tools import inspect_upi, inspect_sender, call_coach, recovery_blast_radius, PaymentRiskWindow, incident_steps
from scam_assistant import review_message,MAX_TEXT


class MessageReview:
    def __init__(self,root,on_result=lambda _:None):
        self.window=tk.Toplevel(root)
        self.window.title("Nexus | Message review")
        self.window.geometry("760x650")
        self.window.minsize(650,560)
        self.window.transient(root)
        self.on_result=on_result
        self.risk_window=PaymentRiskWindow()
        shell=ttk.Frame(self.window,padding=14)
        shell.pack(fill="both",expand=True)
        ttk.Label(shell,text="Understand a suspicious message",style="Section.TLabel").pack(anchor="w")
        ttk.Label(shell,text="Paste one message you received. Remove personal details, codes and private links first. Limited English, Hindi, Gujarati and Hinglish indicators; nothing is sent online.",wraplength=620,style="Muted.TLabel").pack(anchor="w",pady=(0,5))
        self.input=tk.Text(shell,height=5,wrap="word",undo=False)
        self.input.pack(fill="x")
        actions=ttk.Frame(shell)
        actions.pack(fill="x",pady=5)
        ttk.Button(actions,text="Review message",command=self.run).pack(side="left")
        ttk.Button(actions,text="Clear",command=self.clear).pack(side="left",padx=6)
        tools=ttk.Frame(shell)
        tools.pack(fill="x",pady=(0,5))
        for label, command in (("UPI intent",self.upi),("Sender",self.sender),("Call coach",self.coach),("Before paying",self.before_payment),("Help now",self.help_now),("Account risk",self.account_risk)):
            ttk.Button(tools,text=label,command=command).pack(side="left",padx=(0,3))
        self.status=tk.StringVar(value="No message reviewed")
        ttk.Label(shell,textvariable=self.status,style="Section.TLabel").pack(anchor="w",pady=4)
        self.result=tk.Text(shell,height=8,wrap="word",undo=False,padx=8,pady=6)
        self.result.pack(fill="both",expand=True)
        self.result.configure(state="disabled")
        ttk.Label(shell,text="No safety verdict. No inbox access, sender verification or automatic reporting.",wraplength=620,style="Muted.TLabel").pack(anchor="w",pady=5)

    def render(self,text):
        self.result.configure(state="normal")
        self.result.delete("1.0","end")
        self.result.insert("1.0",text)
        self.result.configure(state="disabled")

    def run(self):
        # Avoid copying unbounded input into Python; discard after every attempt.
        value=self.input.get("1.0",f"1.0+{MAX_TEXT+1}c")
        self.input.delete("1.0","end")
        try:
            result=review_message(value)
        except ValueError:
            self.status.set("Input not reviewed")
            self.render("Enter a nonempty message of at most 4096 characters.")
            self.on_result(None)
            return
        self.status.set("Warning signs to review" if result["status"]=="review" else "Inconclusive — not a safety verdict")
        lines=[]
        for row in result["findings"]:
            lines.extend([row["title"],row["why"],""])
        if not lines:
            lines.append("No supported warning indicators found.\n")
        lines.extend(["WHAT TO DO NEXT",result["next"],"",result["limitation"],"",result["reference"]])
        self.render("\n".join(lines))
        self.on_result(result["status"])
        self.risk_window.add(int(time.monotonic()), "message", result["status"]=="review")

    def clear(self):
        self.input.delete("1.0","end")
        self.status.set("No message reviewed")
        self.render("")
        self.on_result(None)

    def upi(self):
        value=self.input.get("1.0",f"1.0+{MAX_TEXT+1}c").strip()
        self.input.delete("1.0","end")
        try:
            result=inspect_upi(value)
        except ValueError as exc:
            self.status.set("Payment intent not interpreted")
            self.render(str(exc)+". Do not assume the request is safe.")
            return
        self.status.set("Money direction: SEND")
        self.render("Recipient (unverified): "+result["payee"]+"\nAmount: "+(result["amount"]+" INR" if result["amount"] else "Not specified")+"\n\n"+result["action"])

    def sender(self):
        value=self.input.get("1.0", "1.0+33c").strip()
        self.input.delete("1.0","end")
        try:
            result=inspect_sender(value)
        except ValueError as exc:
            self.render(str(exc))
            return
        self.status.set("Sender format only")
        self.render("Format: "+result["format"]+"\nCategory: "+(result["category"] or "Unknown")+"\n\nNo sender identity has been verified.")

    def coach(self):
        dialog=tk.Toplevel(self.window)
        dialog.title("Call coach")
        dialog.transient(self.window)
        selections={}
        for key,label in (("otp","Asked for an OTP, PIN or password"),("remote","Asked to install an app or share my screen"),("arrest","Threatened arrest or impersonated police"),("payment","Pressured me to send money"),("secrecy","Told me not to speak to anyone")):
            selections[key]=tk.BooleanVar(master=dialog)
            ttk.Checkbutton(dialog,text=label,variable=selections[key]).pack(anchor="w",padx=12,pady=4)
        def finish():
            result=call_coach([key for key,value in selections.items() if value.get()])
            self.status.set("Call warning signs" if result["actions"] else "No selected signs — not a safety verdict")
            self.render("\n\n".join(result["actions"]+[result["limitation"]]))
            self.risk_window.add(int(time.monotonic()),"call",bool(result["actions"]))
            dialog.destroy()
        ttk.Button(dialog,text="Review my answers",command=finish).pack(pady=10)

    def before_payment(self):
        result=self.risk_window.check_payment(int(time.monotonic()))
        self.status.set("Pause before paying" if result["pause"] else "No recent risk recorded")
        self.render(result["action"]+"\n\nRecent warning channels: "+(", ".join(result["reasons"]) or "None")+"\nOnly reviews performed in this window are considered. No payment app or phone is monitored.")

    def help_now(self):
        dialog=tk.Toplevel(self.window)
        dialog.title("Help now")
        dialog.transient(self.window)
        ttk.Label(dialog,text="What happened?").pack(anchor="w",padx=12,pady=8)
        def finish(kind):
            self.status.set("Incident response steps")
            self.render("\n\n".join(f"{i+1}. {s}" for i,s in enumerate(incident_steps(kind))))
            dialog.destroy()
        for kind,label in (("payment","I sent money"),("credentials","I shared credentials"),("remote-access","I allowed remote access"),("other","Something else")):
            ttk.Button(dialog,text=label,command=lambda k=kind:finish(k)).pack(fill="x",padx=12,pady=4)

    def account_risk(self):
        value=simpledialog.askstring("Account recovery paths",'Use aliases only (no passwords or personal data). JSON example: {"mail":[["sim"]],"bank":[["mail","pin"]]}',parent=self.window)
        if value is None:
            return
        factors=simpledialog.askstring("Scenario","Which factor aliases were compromised? Separate with commas.",parent=self.window)
        if factors is None:
            return
        try:
            if len(value)>16000 or len(factors)>4096:
                raise ValueError("Input too large")
            graph=json.loads(value)
            result=recovery_blast_radius(graph,[x.strip() for x in factors.split(",") if x.strip()])
        except (ValueError,TypeError,RecursionError):
            self.status.set("Account graph not reviewed")
            self.render("Use a JSON object mapping account aliases to lists of alternative required factors.")
            return
        self.status.set("Account recovery scenario")
        self.render("Affected account aliases: "+(", ".join(result["affected"]) or "None in this scenario")+"\n\n"+result["limitation"])
