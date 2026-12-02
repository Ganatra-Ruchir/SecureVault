"""Explicit one-message analysis. No automatic collection, links or history."""
import tkinter as tk
from tkinter import ttk
from scam_assistant import review_message,MAX_TEXT


class MessageReview:
    def __init__(self,root,on_result=lambda _:None):
        self.window=tk.Toplevel(root)
        self.window.title("Nexus | Message review")
        self.window.geometry("760x650")
        self.window.minsize(650,560)
        self.window.transient(root)
        self.on_result=on_result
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

    def clear(self):
        self.input.delete("1.0","end")
        self.status.set("No message reviewed")
        self.render("")
        self.on_result(None)
