"""Local vault workspace. All interaction and metrics stay in this process."""
import argparse
from collections import Counter
from pathlib import Path
import time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog
from tkinter import font as tkfont

from password_generator import PasswordGenerator
from vault import SecureVault
from durable_storage import PublicationUncertain
from backup_worker import verify_in_worker

BG = "#F2F1ED"
PAPER = "#FFFFFF"
INK = "#202435"
MUTED = "#526071"
BORDER = "#D5D8E0"
ACCENT = "#3549A5"
DARK = "#212B53"
LAVENDER = "#E8EBFA"
WARN = "#8C491A"
IDLE_SECONDS = 300


def health_records(vault):
    """Return derived labels only, never expose passwords to the table model."""
    entries = [(name, vault.get_password(name)) for name in vault.list_services()]
    counts = Counter(entry["password"] for _, entry in entries)
    return [(name, entry.get("category") or "Uncategorized",
             len(entry["password"]) < 15, counts[entry["password"]] > 1)
            for name, entry in entries]


class Desktop:
    def __init__(self, root, vault, clock=time.monotonic, idle_seconds=IDLE_SECONDS, *, create_mode=None):
        self.root, self.vault, self.clock = root, vault, clock
        self.idle_seconds = idle_seconds
        self.opened_existing = (not create_mode) if create_mode is not None else vault.vault_file.exists()
        self.last_activity = clock()
        self.selected = None
        self.timer = self.reveal_timer = None
        self.animation_timer = None
        self.motion = tk.BooleanVar(value=False)
        root.title("SecureVault | Private by design")
        root.geometry("1120x760")
        root.minsize(800, 650)
        root.configure(bg=BG)
        self.family = tkfont.nametofont("TkDefaultFont").actual("family")
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("TFrame", background=BG)
        style.configure("Paper.TFrame", background=PAPER)
        style.configure("Brand.TFrame", background=DARK)
        style.configure("Brand.TLabel", background=DARK, foreground="white", font=(self.family, 10, "bold"))
        style.configure("BrandMuted.TLabel", background=DARK, foreground="#DCE2FF", font=(self.family, 9))
        style.configure("Brand.TButton", background=DARK, foreground="white", bordercolor="#7786B9")
        style.map("Brand.TButton", background=[("active", ACCENT)], foreground=[("active", "white")])
        style.configure("TCheckbutton", background=BG, foreground=INK)
        style.map("TCheckbutton", background=[("active", BG)])
        style.configure("TLabel", background=BG, foreground=INK, font=(self.family, 10))
        style.configure("Title.TLabel", font=(self.family, 26, "bold"))
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("Paper.TLabel", background=PAPER, foreground=INK)
        style.configure("PaperMuted.TLabel", background=PAPER, foreground=MUTED)
        style.configure("Section.TLabel", background=PAPER, foreground=INK, font=(self.family, 13, "bold"))
        style.configure("TButton", padding=(10, 7), foreground=INK, background=PAPER, bordercolor=BORDER)
        style.map("TButton", background=[("active", LAVENDER)], bordercolor=[("focus", ACCENT)])
        style.configure("Primary.TButton", background=ACCENT, foreground="white", bordercolor=ACCENT)
        style.map("Primary.TButton", background=[("active", DARK)], foreground=[("active", "white")])
        style.configure("Metric.TButton", padding=(9, 7), font=(self.family, 11, "bold"), anchor="w")
        style.configure("ActiveMetric.TButton", padding=(9, 7), font=(self.family, 11, "bold"), background=LAVENDER, bordercolor=ACCENT, anchor="w")
        style.configure("TEntry", padding=5, fieldbackground=PAPER, bordercolor=BORDER)
        style.map("TEntry", bordercolor=[("focus", ACCENT)])
        style.configure("TCombobox", padding=4)
        style.configure("Treeview", rowheight=36, font=(self.family, 10), background=PAPER, fieldbackground=PAPER, foreground=INK, borderwidth=0)
        style.configure("Treeview.Heading", background=BG, foreground=MUTED, relief="flat", font=(self.family, 9, "bold"))
        style.map("Treeview", background=[("selected", LAVENDER)], foreground=[("selected", INK)])
        self.body = ttk.Frame(root, padding=18)
        self.body.pack(fill="both", expand=True)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.bind_all("<KeyPress>", self.activity, add="+")
        root.bind_all("<ButtonPress>", self.activity, add="+")
        root.bind("<Control-l>", lambda _: self.lock_screen())
        root.bind("<Control-f>", self.focus_search)
        self.lock_screen()
        self.timer = root.after(500, self.tick)

    def focus_search(self, _event=None):
        if self.vault.is_unlocked and self.ready():
            self.search_field.focus_set()
        return "break"

    def activity(self, _event=None):
        if self.expired():
            self.lock_screen()
        self.last_activity = self.clock()

    def expired(self):
        return self.vault.is_unlocked and self.clock() - self.last_activity >= self.idle_seconds

    def tick(self):
        if self.expired():
            self.lock_screen()
        if self.vault.is_unlocked:
            remaining = max(0, int(self.idle_seconds - (self.clock() - self.last_activity)))
            self.session_text.set(f"Auto-lock in {remaining//60}:{remaining%60:02d}")
        self.timer = self.root.after(500, self.tick)

    def cancel_timer(self, name):
        timer = getattr(self, name, None)
        if timer is not None:
            self.root.after_cancel(timer)
            setattr(self, name, None)

    def clear(self):
        self.cancel_timer("reveal_timer")
        self.cancel_timer("animation_timer")
        if getattr(self, "search", None) is not None:
            self.search.trace_remove("write", self.search_trace)
        for key in ("master", "confirm", "search", "service", "username", "password", "category", "category_filter", "status", "session_text", "result_text"):
            variable = getattr(self, key, None)
            if variable is not None:
                variable.set("")
                setattr(self, key, None)
        for widget in self.body.winfo_children():
            widget.destroy()
        self.selected = None
        self.visible = {}
        self.chart_data = (0,0)

    def artwork(self, canvas, progress=1):
        canvas.delete("all")
        w, h = max(canvas.winfo_width(), 1), max(canvas.winfo_height(), 1)
        cx, cy = w/2, h*.44
        radius = min(w, h)*.32
        for i in range(7):
            r = radius*(.35+i*.15)
            canvas.create_oval(cx-r,cy-r,cx+r,cy+r,outline="#53649C",width=1)
        canvas.create_line(0,cy,w,cy,fill="#53649C")
        canvas.create_line(cx,0,cx,h,fill="#53649C")
        r = radius*.6
        canvas.create_arc(cx-r,cy-r*1.45,cx+r,cy+r*.55,start=0,extent=180*progress,style="arc",outline="#DCE2FF",width=5)
        canvas.create_rectangle(cx-r*1.35,cy-r*.4,cx+r*1.35,cy+r*1.4,fill=DARK,outline="#DCE2FF",width=3)
        canvas.create_oval(cx-4,cy+5,cx+4,cy+13,fill="#DCE2FF",outline="")
        canvas.create_line(cx,cy+10,cx,cy+23,fill="#DCE2FF",width=3)
        canvas.create_text(22,22,anchor="nw",text="S / V    —    PRIVATE BY DESIGN",fill="#DCE2FF",font=(self.family,9,"bold"))
        canvas.create_text(22,h-66,anchor="sw",text="01    /    LOCAL VAULT",fill="#C7D0F5",font=(self.family,10))
        canvas.create_text(22,h-23,anchor="sw",text="Your data stays here.",fill="white",font=(self.family,18,"bold"))

    def animate_art(self, canvas, frame=0):
        self.animation_timer = None
        if not self.motion.get() or not canvas.winfo_exists():
            if canvas.winfo_exists():
                self.artwork(canvas)
            return
        self.artwork(canvas, min(1, (frame+1)/10))
        if frame < 9:
            self.animation_timer = self.root.after(28, lambda: self.animate_art(canvas,frame+1))

    def lock_screen(self):
        self.vault.lock()
        self.clear()
        self.body.columnconfigure(0, weight=5, uniform="lock")
        self.body.columnconfigure(1, weight=4, uniform="lock")
        self.body.rowconfigure(0, weight=1)
        art = tk.Canvas(self.body,bg=DARK,highlightthickness=0,takefocus=False)
        art.grid(row=0,column=0,sticky="nsew",padx=(0,24))
        art.bind("<Configure>",lambda _: self.artwork(art))
        form = ttk.Frame(self.body)
        form.grid(row=0,column=1,sticky="ew")
        ttk.Label(form,text="SECUREVAULT   /   OFFLINE",style="Muted.TLabel").pack(anchor="w")
        ttk.Label(form,text="A place for\nwhat matters.",style="Title.TLabel").pack(anchor="w",pady=(20,10))
        ttk.Label(form,text="Encrypted storage on this device.\nNo account. No sync. No network.",style="Muted.TLabel").pack(anchor="w",pady=(0,24))
        self.master,self.confirm,self.status = (tk.StringVar() for _ in range(3))
        ttk.Label(form,text="Master password").pack(anchor="w")
        entry = ttk.Entry(form,textvariable=self.master,show="*",exportselection=False)
        entry.pack(fill="x",pady=(4,10))
        self.creating = not self.opened_existing
        if self.creating:
            ttk.Label(form,text="Confirm new password (15+ characters)").pack(anchor="w")
            confirmation = ttk.Entry(form,textvariable=self.confirm,show="*",exportselection=False)
            confirmation.pack(fill="x",pady=(4,10))
            confirmation.bind("<Return>",lambda _: self.unlock())
        ttk.Button(form,text="Create vault" if self.creating else "Open vault",style="Primary.TButton",command=self.unlock).pack(fill="x",pady=(8,0))
        ttk.Button(form,text="Verify or recover backup",command=self.recover_backup).pack(fill="x",pady=(5,0))
        if self.opened_existing:
            ttk.Button(form,text="Create upgraded vault copy",command=self.migrate_copy).pack(fill="x",pady=(5,0))
        ttk.Label(form,textvariable=self.status,wraplength=280).pack(anchor="w",pady=8)
        ttk.Checkbutton(form,text="Optional lock artwork animation",variable=self.motion,
                        command=lambda: (self.cancel_timer("animation_timer"),self.animate_art(art))).pack(anchor="w")
        ttk.Label(form,text="Experimental preview • synthetic data only",style="Muted.TLabel",wraplength=280).pack(anchor="w",pady=(14,0))
        entry.bind("<Return>",lambda _: self.unlock())
        entry.focus_set()

    def unlock(self):
        if self.master is None:
            return
        master, confirmation = self.master.get(),self.confirm.get()
        self.master.set("")
        self.confirm.set("")
        if self.creating and master != confirmation:
            self.status.set("Passwords do not match.")
            return
        if not self.vault.unlock(master,create=self.creating,create_only=self.creating):
            self.status.set("Unable to open vault. Check password, file and permissions.")
            return
        self.opened_existing = True
        self.last_activity = self.clock()
        self.workspace()

    def workspace(self):
        self.clear()
        # Lock screen uses grid; the workspace uses one packed container.
        shell = ttk.Frame(self.body)
        shell.pack(fill="both",expand=True)
        header = ttk.Frame(shell,style="Brand.TFrame",padding=(14,9))
        header.pack(fill="x")
        ttk.Label(header,text="S / V     SECUREVAULT",style="Brand.TLabel").pack(side="left")
        self.session_text = tk.StringVar(value="Auto-lock enabled")
        ttk.Label(header,textvariable=self.session_text,style="BrandMuted.TLabel").pack(side="left",padx=14)
        ttk.Button(header,text="Lock · Ctrl+L",style="Brand.TButton",command=self.lock_screen).pack(side="right")
        ttk.Button(header,text="Backup",style="Brand.TButton",command=self.backup).pack(side="right",padx=4)
        ttk.Button(header,text="Rekey",style="Brand.TButton",command=self.rekey).pack(side="right",padx=4)
        titlebar=ttk.Frame(shell)
        titlebar.pack(fill="x",pady=(10,6))
        ttk.Label(titlebar,text="Credential library",style="Title.TLabel").pack(side="left")
        ttk.Label(titlebar,text="01 / LOCAL WORKSPACE",style="Muted.TLabel").pack(side="right")
        metrics = ttk.Frame(shell)
        metrics.pack(fill="x",pady=(0,7))
        self.filter = "All"
        self.metric_buttons = {}
        for i, key in enumerate(("All","Review","Short","Reused")):
            metrics.columnconfigure(i,weight=1,uniform="metric")
            btn=ttk.Button(metrics,text=key,style="Metric.TButton",command=lambda k=key:self.set_filter(k))
            btn.grid(row=0,column=i,sticky="nsew",padx=(0 if i==0 else 4,0))
            self.metric_buttons[key]=btn
        health_row=ttk.Frame(shell)
        health_row.pack(fill="x",pady=(0,9))
        self.health=ttk.Label(health_row,style="Muted.TLabel")
        self.health.pack(side="left")
        self.chart_data=(0,0)
        self.health_chart=tk.Canvas(health_row,height=12,width=110,bg=BG,highlightthickness=0,takefocus=False)
        self.health_chart.pack(side="right",fill="x",expand=True,padx=(12,0))
        self.health_chart.bind("<Configure>",lambda _:self.draw_health())
        panes = ttk.Panedwindow(shell,orient="horizontal")
        panes.pack(fill="both",expand=True)
        left,right = ttk.Frame(panes,padding=12,style="Paper.TFrame"),ttk.Frame(panes,padding=12,style="Paper.TFrame")
        panes.add(left,weight=3)
        panes.add(right,weight=2)
        ttk.Label(left,text="Browse entries",style="Section.TLabel").pack(anchor="w")
        self.search=tk.StringVar()
        ttk.Label(left,text="Search service or category · Ctrl+F",style="PaperMuted.TLabel").pack(anchor="w",pady=(8,2))
        self.search_field=ttk.Entry(left,textvariable=self.search)
        self.search_field.pack(fill="x")
        self.category_filter=tk.StringVar(value="All categories")
        ttk.Label(left,text="Category filter",style="PaperMuted.TLabel").pack(anchor="w",pady=(5,2))
        self.category_select=ttk.Combobox(left,textvariable=self.category_filter,state="readonly")
        self.category_select.pack(fill="x",pady=(0,6))
        self.category_select.bind("<<ComboboxSelected>>",lambda _:self.refresh())
        self.result_text=tk.StringVar()
        self.result_label=ttk.Label(left,textvariable=self.result_text,style="PaperMuted.TLabel",wraplength=240)
        self.result_label.pack(side="bottom",fill="x",pady=(6,0))
        table=ttk.Frame(left,style="Paper.TFrame")
        table.pack(fill="both",expand=True)
        self.tree=ttk.Treeview(table,columns=("category","status"),show="tree headings",selectmode="browse",height=5)
        self.tree.heading("#0",text="Service",anchor="w")
        self.tree.heading("category",text="Category",anchor="w")
        self.tree.heading("status",text="Check",anchor="w")
        self.tree.tag_configure("flagged",foreground=WARN)
        self.tree.tag_configure("clear",foreground=MUTED)
        self.tree.column("#0",width=150,minwidth=80)
        self.tree.column("category",width=100,minwidth=65)
        self.tree.column("status",width=85,minwidth=70)
        scrollbar=ttk.Scrollbar(table,command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right",fill="y")
        self.tree.pack(fill="both",expand=True)
        self.tree.bind("<<TreeviewSelect>>",self.select)

        self.search_trace=self.search.trace_add("write",lambda *_: self.refresh() if self.vault.is_unlocked and self.search is not None else None)
        toolbar=ttk.Frame(right,style="Paper.TFrame")
        toolbar.pack(fill="x")
        self.editor_title=ttk.Label(toolbar,text="New entry",style="Section.TLabel")
        self.editor_title.pack(side="left")
        ttk.Button(toolbar,text="+ New",command=self.new_entry).pack(side="right")
        self.service,self.username,self.password,self.category,self.status=(tk.StringVar() for _ in range(5))
        footer=ttk.Frame(right,style="Paper.TFrame")
        footer.pack(side="bottom",fill="x",pady=(8,0))
        self.save_button=ttk.Button(footer,text="Save entry",style="Primary.TButton",command=self.save)
        self.save_button.pack(fill="x")
        self.status_label=ttk.Label(footer,textvariable=self.status,style="PaperMuted.TLabel",wraplength=245)
        self.status_label.pack(fill="x",pady=(4,0))
        form=ttk.Frame(right,style="Paper.TFrame")
        form.pack(fill="x",pady=(12,0))
        form.columnconfigure(1,weight=1)
        self.fields=[]
        for i,(name,var) in enumerate((("Service",self.service),("Username",self.username),("Category",self.category),("Password",self.password))):
            ttk.Label(form,text=name,style="PaperMuted.TLabel").grid(row=i,column=0,sticky="w",padx=(0,8),pady=5)
            field=ttk.Entry(form,textvariable=var,show="*" if name=="Password" else "",exportselection=False,width=12)
            field.grid(row=i,column=1,sticky="ew",pady=5)
            self.fields.append(field)
            if name=="Password":
                self.password_field=field
                for event in ("<<Copy>>","<<Cut>>","<Control-c>","<Control-x>"):
                    field.bind(event,lambda _: "break")
        actions=ttk.Frame(right,style="Paper.TFrame")
        actions.pack(fill="x",pady=(8,0))
        self.generate_button=ttk.Button(actions,text="Generate",command=self.generate)
        self.generate_button.pack(side="left")
        self.reveal_button=ttk.Button(actions,text="Reveal 5s",command=self.reveal)
        self.reveal_button.pack(side="left",padx=4)
        self.refresh()
        self.search_field.focus_set()

    def set_filter(self,key):
        if self.ready():
            self.filter=key
            self.refresh()

    def draw_health(self):
        if not self.vault.is_unlocked or not self.health_chart.winfo_exists():
            return
        total, review = self.chart_data
        canvas=self.health_chart
        canvas.delete("all")
        w=max(canvas.winfo_width(),1)
        canvas.create_rectangle(0,3,w,9,fill=BORDER,outline="")
        if total:
            canvas.create_rectangle(0,3,w*review/total,9,fill=WARN,outline="")
            canvas.create_rectangle(w*review/total,3,w,9,fill=ACCENT,outline="")

    def refresh(self):
        if not self.vault.is_unlocked or self.expired():
            return
        records=health_records(self.vault)
        counts={"All":len(records),"Review":sum(s or r for _,_,s,r in records),
                "Short":sum(s for _,_,s,_ in records),"Reused":sum(r for _,_,_,r in records)}
        for key,btn in self.metric_buttons.items():
            labels={"All":"All entries","Review":"Needs review","Short":"Short passwords","Reused":"Reused passwords"}
            btn.configure(text=f"{counts[key]:02d}\n{labels[key]}",style="ActiveMetric.TButton" if key==self.filter else "Metric.TButton")
        self.chart_data=(counts["All"],counts["Review"])
        self.health.configure(text=f'{counts["Review"]} of {counts["All"]} need review · short/reused overlap · no breach scan')
        self.draw_health()
        categories=["All categories"]+sorted({c for _,c,_,_ in records if c!="All categories"},key=str.casefold)
        self.category_select.configure(values=categories)
        if self.category_filter.get() not in categories:
            self.category_filter.set("All categories")
        self.tree.delete(*self.tree.get_children())
        self.visible={}
        q=self.search.get().casefold()
        cat=self.category_filter.get()
        for service,category,short,reused in sorted(records,key=lambda row:row[0].casefold()):
            if q not in service.casefold() and q not in category.casefold():
                continue
            if cat!="All categories" and category!=cat:
                continue
            if not {"All":True,"Review":short or reused,"Short":short,"Reused":reused}[self.filter]:
                continue
            status="Both" if short and reused else "Short" if short else "Reused" if reused else "No flags"
            item=self.tree.insert("","end",text=service,values=(category,status),tags=("flagged" if short or reused else "clear",))
            self.visible[item]=service
        self.result_text.set(f"{len(self.visible)} of {len(records)} entries" if self.visible else "No matching entries" if records else "Your vault is empty. Add an entry to begin.")


    def ready(self):
        if not self.vault.is_unlocked or self.expired():
            self.lock_screen()
            return False
        return True

    def mask(self):
        self.reveal_timer=None
        if self.vault.is_unlocked and getattr(self,"password_field",None) is not None and self.password_field.winfo_exists():
            self.password_field.configure(show="*")

    def select(self,_event=None):
        if not self.ready():
            return
        ids=self.tree.selection()
        if not ids or ids[0] not in self.visible:
            return
        service=self.visible[ids[0]]
        item=self.vault.get_password(service)
        self.cancel_timer("reveal_timer")
        self.mask()
        self.selected=service
        self.editor_title.configure(text="Edit entry")
        self.service.set(service)
        self.username.set(item["username"])
        self.password.set(item["password"])
        self.category.set(item.get("category",""))
        self.status.set("")

    def new_entry(self):
        if not self.ready():
            return
        self.cancel_timer("reveal_timer")
        self.mask()
        self.selected=None
        self.editor_title.configure(text="New entry")
        for variable in (self.service,self.username,self.password,self.category,self.status):
            variable.set("")
        self.tree.selection_remove(*self.tree.selection())

    def generate(self):
        if self.ready():
            self.cancel_timer("reveal_timer")
            self.mask()
            self.password.set(PasswordGenerator().generate())
            self.status.set("Generated locally. Save to keep this password.")

    def reveal(self):
        if self.ready():
            self.cancel_timer("reveal_timer")
            self.password_field.configure(show="")
            self.reveal_timer=self.root.after(5000,self.mask)

    def save(self):
        if not self.ready():
            return
        service=self.service.get().strip()
        if self.selected is not None and service!=self.selected:
            self.status.set("Service name is fixed for edits. Use New to add a different service.")
            return
        if self.vault.get_password(service) is not None:
            if not messagebox.askyesno("Replace entry?","Replace the saved entry for this service?",parent=self.root):
                return
            if not self.ready():
                return
        try:
            self.vault.add_password(service,self.username.get(),self.password.get(),category=self.category.get())
        except PublicationUncertain:
            if not self.vault.is_unlocked:
                self.lock_screen()
            self.status.set("Write outcome uncertain. Reopen and authenticate before retrying.")
            return
        except (OSError,ValueError,RuntimeError,PermissionError):
            if not self.vault.is_unlocked:
                self.lock_screen()
            else:
                self.status.set("Unable to save. Check required fields and file access.")
            return
        self.refresh()
        self.new_entry()
        self.status.set("Entry saved.")

    def rekey(self):
        if not self.ready():
            return
        self.mask()
        if not messagebox.askyesno("Change master password?", "Use a separate encrypted backup before rotation. Older backups retain their old password. Any unsaved editor changes will be cleared. Continue?",parent=self.root):
            return
        current=simpledialog.askstring("Reauthenticate","Current master password",show="*",parent=self.root)
        if current is None or not self.ready():
            return
        new=simpledialog.askstring("New master password","New password (15–1024 characters)",show="*",parent=self.root)
        if new is None or not self.ready():
            return
        confirm=simpledialog.askstring("Confirm","Repeat new master password",show="*",parent=self.root)
        if confirm is None or not self.ready():
            return
        if new!=confirm:
            self.status.set("Passwords do not match; nothing changed.")
            return
        try:
            self.vault.change_master_password(current,new)
        except PublicationUncertain:
            if not self.vault.is_unlocked:
                self.lock_screen()
            self.status.set("Write outcome uncertain. Reopen and authenticate before retrying.")
            return
        except (OSError,ValueError,RuntimeError,PermissionError,TypeError):
            if not self.vault.is_unlocked:
                self.lock_screen()
            else:
                self.status.set("Password not changed. Check passphrase and storage.")
            return
        finally:
            del current,new,confirm
        self.lock_screen()
        self.status.set("Password changed. Open with the new password and create a new backup.")

    def migrate_copy(self):
        if self.vault.is_unlocked or not self.opened_existing:
            return
        if not messagebox.askyesno("Create separate upgraded copy?","Create an Argon2id SV3 encrypted copy of the selected vault. Original remains unchanged. Older versions cannot open the new format. Keep the original and its passphrase.",parent=self.root):
            return
        target=filedialog.asksaveasfilename(parent=self.root,title="Choose a new upgraded vault filename",defaultextension=".enc",filetypes=[("Encrypted vault","*.enc")])
        if not target:
            return
        current=simpledialog.askstring("Authenticate source","Existing master passphrase",show="*",parent=self.root)
        if current is None:
            return
        new=simpledialog.askstring("Protect new copy","New passphrase (15–1024 characters)",show="*",parent=self.root)
        if new is None:
            return
        confirm=simpledialog.askstring("Confirm","Repeat new passphrase",show="*",parent=self.root)
        if new!=confirm:
            self.status.set("Passphrases did not match.")
            return
        try:
            result=SecureVault.migrate_copy(self.vault.vault_file,target,current,new,legacy_salt_file=self.vault.salt_file)
            self.status.set(f"Upgraded copy verified: {result['entry_count']} entries. Original unchanged. Open the new file separately.")
        except (OSError,ValueError,TypeError,RuntimeError):
            self.status.set("Upgrade not verified. Keep the original; inspect any new output.")
        finally:
            del current,new,confirm

    def recover_backup(self):
        # Available only on the locked screen. Never open an active vault
        # or change its contents as a side effect of verification.
        if self.vault.is_unlocked:
            return
        source=filedialog.askopenfilename(parent=self.root,title="Select standalone encrypted backup",filetypes=[("Encrypted vault","*.enc")])
        if not source:
            return
        password=simpledialog.askstring("Verify backup","Backup master password",show="*",parent=self.root)
        if password is None:
            return
        try:
            result=verify_in_worker(source,password)
            self.status.set(f"Backup authenticated: {result['entry_count']} entries. Freshness not verified.")
            if messagebox.askyesno("Backup authenticated","Restore a separate encrypted copy to a NEW filename?",parent=self.root):
                target=filedialog.asksaveasfilename(parent=self.root,title="Restore to new file only",defaultextension=".enc",filetypes=[("Encrypted vault","*.enc")])
                if target:
                    verify_in_worker(source,password,target)
                    self.status.set("New encrypted copy restored. Open it separately; original files unchanged.")
        except (OSError,ValueError,TypeError,RuntimeError):
            self.status.set("Backup operation not verified. Check password, format and destination; inspect any new file before use.")
        finally:
            del password

    def backup(self):
        if not self.ready():
            return
        target=filedialog.asksaveasfilename(parent=self.root,title="Create encrypted backup (new file only)",defaultextension=".enc",filetypes=[("Encrypted vault","*.enc")])
        if not target or not self.ready():
            return
        try:
            self.vault.backup(target)
        except PublicationUncertain:
            if not self.vault.is_unlocked:
                self.lock_screen()
            self.status.set("Write outcome uncertain. Reopen and authenticate before retrying.")
            return
        except (OSError,ValueError,RuntimeError,PermissionError):
            if not self.vault.is_unlocked:
                self.lock_screen()
            else:
                self.status.set("Backup not verified. Check destination and format; inspect any new file before use.")
            return
        self.status.set("Encrypted backup created and readback verified.")

    def close(self):
        self.vault.lock()
        self.clear()
        self.cancel_timer("timer")
        self.root.destroy()


def main():
    import multiprocessing
    multiprocessing.freeze_support()
    parser=argparse.ArgumentParser(description="Experimental local SecureVault desktop")
    parser.add_argument("vault_file",type=Path,nargs="?")
    parser.add_argument("--legacy-salt",type=Path,default=Path("vault.salt"))
    parser.add_argument("--self-test",action="store_true",help="Run isolated synthetic startup check")
    args=parser.parse_args()
    if args.self_test:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=tk.Tk()
            vault=SecureVault(Path(tmp)/"synthetic.enc")
            app=Desktop(root,vault)
            try:
                root.update()
                app.master.set("synthetic self-test password")
                app.confirm.set("synthetic self-test password")
                app.unlock()
                if not vault.is_unlocked:
                    return 1
                app.service.set("example.invalid")
                app.username.set("synthetic")
                app.generate()
                app.save()
                if not vault.get_password("example.invalid"):
                    return 1
                app.lock_screen()
                if vault.is_unlocked:
                    return 1
                if verify_in_worker(vault.vault_file,"synthetic self-test password")["entry_count"]!=1:
                    return 1
                return 0
            finally:
                app.close()
    root=tk.Tk()
    create_mode=None
    if args.vault_file is None:
        root.withdraw()
        choice=messagebox.askyesnocancel("SecureVault", "Open an existing vault?\nChoose No to create a new encrypted file.",parent=root)
        if choice is None:
            root.destroy()
            return 0
        if choice:
            name=filedialog.askopenfilename(parent=root,title="Open existing vault",filetypes=[("Encrypted vault","*.enc"),("All files","*")])
        else:
            name=filedialog.asksaveasfilename(parent=root,title="Create a new vault",defaultextension=".enc",filetypes=[("Encrypted vault","*.enc")])
        if not name:
            root.destroy()
            return 0
        args.vault_file=Path(name)
        if (choice and not args.vault_file.is_file()) or (not choice and args.vault_file.exists()):
            messagebox.showerror("SecureVault","File selection does not match the requested action.",parent=root)
            root.destroy()
            return 1
        create_mode=not choice
        root.deiconify()
    Desktop(root,SecureVault(args.vault_file,args.legacy_salt),create_mode=create_mode)
    root.mainloop()
    return 0


if __name__=="__main__":
    raise SystemExit(main())
