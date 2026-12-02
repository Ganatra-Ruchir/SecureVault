"""Guided multi-document emergency kit, no persistent plaintext state."""
import tkinter as tk
from tkinter import ttk,filedialog,messagebox,simpledialog
from emergency_kit import create_kit,inspect_kit,recover_kit,rekey_kit,PartialRecovery


class KitWindow:
    def __init__(self,root):
        self.window=tk.Toplevel(root)
        self.window.title("SecureVault | Emergency kit")
        self.window.geometry("720x540")
        self.window.minsize(650,490)
        self.window.transient(root)
        shell=ttk.Frame(self.window,padding=14)
        shell.pack(fill="both",expand=True)
        ttk.Label(shell,text="Emergency document kit",style="Title.TLabel").pack(anchor="w")
        ttk.Label(shell,text="Keep a portable encrypted copy of important documents. Select up to 30 files, 32 MiB total (16 MiB each).",wraplength=600,style="Muted.TLabel").pack(anchor="w",pady=(0,6))
        actions=ttk.Frame(shell)
        actions.pack(fill="x",pady=5)
        for title,fn in (("Create kit",self.create),("Verify kit",self.verify),("Recover all",self.recover),("New passphrase",self.rekey)):
            ttk.Button(actions,text=title,command=fn).pack(side="left",padx=(0,5))
        self.status=tk.StringVar(value="Choose an operation. No documents have been read.")
        ttk.Label(shell,textvariable=self.status,wraplength=600,justify="left").pack(side="bottom",fill="x",pady=6)
        ttk.Label(shell,text="Original files remain unchanged. Recovery creates plaintext in a new folder. Keep the passphrase separately; an old kit keeps its old passphrase.",wraplength=600,style="Muted.TLabel").pack(side="bottom",fill="x",pady=5)
        table=ttk.Frame(shell)
        table.pack(fill="both",expand=True)
        self.tree=ttk.Treeview(table,columns=("name","size"),show="headings",height=6)
        self.tree.heading("name",text="Portable recovery filename")
        self.tree.heading("size",text="Bytes")
        self.tree.column("name",width=430)
        self.tree.column("size",width=100,anchor="e")
        bar=ttk.Scrollbar(table,command=self.tree.yview)
        self.tree.configure(yscrollcommand=bar.set)
        bar.pack(side="right",fill="y")
        self.tree.pack(fill="both",expand=True)

    def password(self,confirm=False):
        value=simpledialog.askstring("Kit passphrase","Independent passphrase (15+ characters)",show="*",parent=self.window)
        if value is None:
            return None
        if confirm and value!=simpledialog.askstring("Confirm passphrase","Repeat new passphrase",show="*",parent=self.window):
            self.status.set("Passphrases did not match.")
            return None
        return value

    def source(self):
        return filedialog.askopenfilename(parent=self.window,title="Choose encrypted kit",filetypes=[("Emergency kit","*.svxk")])

    def target(self):
        return filedialog.asksaveasfilename(parent=self.window,title="Choose a NEW kit filename",defaultextension=".svxk",filetypes=[("Emergency kit","*.svxk")])

    def clear_table(self):
        self.tree.delete(*self.tree.get_children())

    def create(self):
        paths=filedialog.askopenfilenames(parent=self.window,title="Select important documents you own")
        if not paths:
            return
        target=self.target()
        if not target:
            return
        password=self.password(confirm=True)
        if password is None:
            return
        self.clear_table()
        try:
            result=create_kit(paths,target,password)
            self.status.set(f"Created and readback verified: {result['count']} documents, {result['bytes']:,} bytes. Originals unchanged.")
        except (OSError,ValueError,TypeError):
            self.status.set("Kit not verified. Check file limits, passphrase and new destination; inspect any new output before retrying.")

    def verify(self):
        source=self.source()
        if not source:
            return
        password=self.password()
        if password is None:
            return
        self.clear_table()
        try:
            rows=inspect_kit(source,password)
            for row in rows:
                self.tree.insert("","end",values=(row["name"],f"{row['size']:,}"))
            self.status.set(f"Authenticated all {len(rows)} documents. No plaintext files created. Names use portable numbered labels.")
        except (OSError,ValueError,TypeError):
            self.status.set("Kit not authenticated. No plaintext files created.")

    def recover(self):
        source=self.source()
        if not source:
            return
        if not messagebox.askyesno("Recover plaintext files?","This creates a new folder containing unencrypted copies. Choose a trusted private location. No originals are changed.",parent=self.window):
            return
        parent=filedialog.askdirectory(parent=self.window,title="Choose private parent folder for recovered files",mustexist=True)
        if not parent:
            return
        password=self.password()
        if password is None:
            return
        self.clear_table()
        try:
            result=recover_kit(source,parent,password)
            self.status.set(f"Readback verified: {result['verified']}/{result['total']} files. New folder: {result['folder']}")
        except PartialRecovery as exc:
            self.status.set(f"INCOMPLETE: {exc.verified}/{exc.total} verified. Inspect plaintext output at {exc.folder}; keep the original kit.")
        except (OSError,ValueError,TypeError):
            self.status.set("Recovery not verified. Check passphrase, kit and private destination.")

    def rekey(self):
        source=self.source()
        if not source:
            return
        target=self.target()
        if not target:
            return
        old=self.password()
        if old is None:
            return
        new=self.password(confirm=True)
        if new is None:
            return
        self.clear_table()
        try:
            result=rekey_kit(source,target,old,new)
            self.status.set(f"New kit readback verified: {result['count']} files. Old kit still uses old passphrase.")
        except (OSError,ValueError,TypeError):
            self.status.set("New kit not verified. Original kit unchanged; inspect any new output.")
