"""Single-document protection and recovery panel."""
import tkinter as tk
from tkinter import ttk,filedialog,simpledialog,messagebox
from document_safe import protect,verify,recover
from emergency_kit_view import KitWindow


class DocumentSafe:
    def __init__(self,root,parent):
        self.root=root
        self.frame=parent
        ttk.Label(parent,text="Document safe",style="Section.TLabel").pack(anchor="w")
        ttk.Label(parent,text="Protect one selected document in a new encrypted envelope. Original files are never deleted or modified.",style="Muted.TLabel",wraplength=650).pack(anchor="w",pady=(2,8))
        for title,desc,fn in (
            ("Protect a document","Create a separate encrypted copy of an important file (up to 16 MiB).",self.protect),
            ("Verify an encrypted copy","Confirm that an envelope can be authenticated with its passphrase.",self.verify),
            ("Recover a document","Recover an authenticated copy into a new file you choose.",self.recover),
        ):
            cell=ttk.Frame(parent,style="Card.TFrame",padding=10)
            cell.pack(fill="x",pady=3)
            ttk.Button(cell,text=title,command=fn,width=25).pack(side="left",padx=(0,8))
            ttk.Label(cell,text=desc,style="Card.TLabel",wraplength=410).pack(side="left",fill="x",expand=True)
        ttk.Button(parent,text="Emergency kit — multiple documents",command=self.open_kit).pack(anchor="w",pady=5)
        self.status=tk.StringVar(value="Choose an operation to begin.")
        ttk.Label(parent,textvariable=self.status,wraplength=650).pack(anchor="w",pady=8)
        ttk.Label(parent,text="Keep the passphrase separately. Losing it prevents recovery. Recovered files are plaintext; use a trusted private folder. This is not a malware scan or a backup of every file.",style="Muted.TLabel",wraplength=650).pack(anchor="w")

    def open_kit(self):
        if getattr(self,'kit',None) is not None and self.kit.window.winfo_exists():
            self.kit.window.lift()
            return
        self.kit=KitWindow(self.root)

    def password(self,confirm=False):
        p=simpledialog.askstring("Document passphrase","Independent passphrase (15+ characters)",show="*",parent=self.root)
        if p is None:
            return None
        if confirm and p!=simpledialog.askstring("Confirm passphrase","Repeat passphrase",show="*",parent=self.root):
            self.status.set("Passphrases did not match.")
            return None
        return p

    def protect(self):
        source=filedialog.askopenfilename(parent=self.root,title="Choose one document you own")
        if not source:
            return
        target=filedialog.asksaveasfilename(parent=self.root,title="New encrypted copy",defaultextension=".svxd",filetypes=[("Encrypted document","*.svxd")])
        if not target:
            return
        password=self.password(confirm=True)
        if password is None:
            return
        try:
            result=protect(source,target,password)
            self.status.set(f"Encrypted copy created and readback verified ({result['size']:,} bytes). Original unchanged.")
        except (OSError,ValueError,TypeError,RuntimeError):
            self.status.set("Protection not verified. Check the input, passphrase and new destination; inspect any newly created file.")

    def envelope(self):
        return filedialog.askopenfilename(parent=self.root,title="Choose encrypted document",filetypes=[("Encrypted document","*.svxd")])

    def verify(self):
        source=self.envelope()
        if not source:
            return
        password=self.password()
        if password is None:
            return
        try:
            result=verify(source,password)
            self.status.set(f"Authenticated envelope ({result['size']:,} bytes). No plaintext file created.")
        except (OSError,ValueError,TypeError,RuntimeError):
            self.status.set("Envelope not authenticated. Check the file and passphrase.")

    def recover(self):
        source=self.envelope()
        if not source:
            return
        if not messagebox.askyesno("Recover plaintext?","Select a trusted private location. The recovered file will not be encrypted by this app. The encrypted copy is unchanged.",parent=self.root):
            return
        target=filedialog.asksaveasfilename(parent=self.root,title="Choose a NEW recovered filename and appropriate extension")
        if not target:
            return
        password=self.password()
        if password is None:
            return
        try:
            result=recover(source,target,password)
            self.status.set(f"Recovered new copy; readback verified ({result['size']:,} bytes). Encrypted original unchanged.")
        except (OSError,ValueError,TypeError,RuntimeError):
            self.status.set("Recovery not verified. Check passphrase and destination; inspect any new file before use.")
