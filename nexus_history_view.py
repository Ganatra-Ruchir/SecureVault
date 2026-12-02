"""User-controlled recurring review and selected-copy verification."""
import tkinter as tk
from tkinter import ttk,filedialog,simpledialog,messagebox
from nexus_history import snapshot,append_review,save_history,open_history,compare_pair,MAX_REVIEWS


class ReviewCycle:
    def __init__(self,app,parent):
        self.app=app
        self.root=app.root
        self.frame=parent
        self.rows=[]
        self.comparison="not_checked"
        self.dirty=False
        self.note=tk.StringVar(value="No saved review loaded. Capture explicitly after checking your device.")
        ttk.Label(parent,text="Review history",style="Section.TLabel").pack(anchor="w")
        ttk.Label(parent,text="Compare your progress over time. Only limited review statuses and counts are saved.",wraplength=650,style="Muted.TLabel").pack(anchor="w",pady=(0,5))
        controls=ttk.Frame(parent)
        controls.pack(fill="x",pady=5)
        for title,command in (("Capture review",self.capture),("Save encrypted",self.save),("Open history",self.open),("New history",self.clear)):
            ttk.Button(controls,text=title,command=command).pack(side="left",padx=(0,4))
        self.copy_result=tk.StringVar(value="Copy check: not checked")
        copy=ttk.Frame(parent)
        copy.pack(fill="x",pady=5)
        ttk.Button(copy,text="Compare two files",command=self.compare).pack(side="left")
        ttk.Label(copy,textvariable=self.copy_result,wraplength=450).pack(side="left",padx=8,fill="x",expand=True)
        ttk.Label(parent,textvariable=self.note,wraplength=650,style="Muted.TLabel").pack(side="bottom",fill="x",pady=5)
        ttk.Label(parent,text="Historical observations are not live checks. Matching bytes are not proof of safety or a successful provider backup.",wraplength=650,style="Muted.TLabel").pack(side="bottom",fill="x")
        table=ttk.Frame(parent)
        table.pack(fill="both",expand=True)
        self.tree=ttk.Treeview(table,columns=("date","device","link","signs","privacy","copy"),show="headings",height=5)
        for key,title,width in (("date","Review (UTC)",155),("device","Device",100),("link","Link",90),("signs","Signs",55),("privacy","Privacy",65),("copy","Copy",100)):
            self.tree.heading(key,text=title)
            self.tree.column(key,width=width,minwidth=60)
        bar=ttk.Scrollbar(table,command=self.tree.yview)
        self.tree.configure(yscrollcommand=bar.set)
        bar.pack(side="right",fill="y")
        self.tree.pack(fill="both",expand=True)

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for row in reversed(self.rows):
            self.tree.insert("","end",values=(row["created"][:16].replace("T"," "),row["device"].replace("_"," "),row["link"].replace("_"," "),row["signs"],f"{row['privacy']}/6",row["comparison"].replace("_"," ")))

    def capture(self):
        if self.app.device_pending:
            self.note.set("Device check in progress; capture after the result.")
            return
        try:
            self.rows=append_review(self.rows,snapshot(*self.app.review_args(),comparison=self.comparison))
            self.dirty=True
            self.refresh()
            self.note.set(f"Captured {len(self.rows)}/{MAX_REVIEWS}. Save encrypted to retain history.")
        except ValueError as exc:
            self.note.set(str(exc))

    def compare(self):
        first=filedialog.askopenfilename(parent=self.root,title="Select your known-good document or backup copy")
        if not first:
            return
        second=filedialog.askopenfilename(parent=self.root,title="Select a separate later copy")
        if not second:
            return
        self.comparison=compare_pair(first,second)
        self.copy_result.set({"match":"Copy check: bytes match","different":"Copy check: bytes differ","unavailable":"Copy check: unavailable or same file"}[self.comparison])

    def allow_replace(self):
        return not self.dirty or messagebox.askyesno("Discard unsaved review history?","Current captured reviews will be lost.",parent=self.root)

    def clear(self):
        if self.allow_replace():
            self.rows=[]
            self.dirty=False
            self.refresh()
            self.note.set("New empty history. Current session checks remain unchanged.")

    def save(self):
        if not self.rows:
            self.note.set("Capture a review first.")
            return
        path=filedialog.asksaveasfilename(parent=self.root,defaultextension=".svxn",filetypes=[("Encrypted review history","*.svxn")])
        if not path:
            return
        password=simpledialog.askstring("Encrypt history","Independent passphrase (15+ characters)",show="*",parent=self.root)
        if password is None:
            return
        if password!=simpledialog.askstring("Confirm","Repeat passphrase",show="*",parent=self.root):
            self.note.set("Passphrases did not match.")
            return
        try:
            save_history(path,self.rows,password)
            self.dirty=False
            self.note.set("Encrypted history saved to a new file. Keep the passphrase separately.")
        except (OSError,ValueError,TypeError):
            self.note.set("History not saved. Choose a new filename and valid passphrase.")

    def open(self):
        path=filedialog.askopenfilename(parent=self.root,filetypes=[("Encrypted review history","*.svxn")])
        if not path:
            return
        password=simpledialog.askstring("Open history","History passphrase",show="*",parent=self.root)
        if password is None:
            return
        try:
            rows=open_history(path,password)
            if not self.allow_replace():
                return
            self.rows=rows
            self.dirty=False
            self.refresh()
            self.note.set("Authenticated history opened. Current session checks have not been changed.")
        except (OSError,ValueError,TypeError):
            self.note.set("History not authenticated; current history unchanged.")
