"""Experimental local Tk desktop interface. No server, sync or telemetry."""
import argparse
from collections import Counter
from pathlib import Path
import time
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from password_generator import PasswordGenerator
from vault import SecureVault

BG = "#F4F2EC"
INK = "#202D36"
TEAL = "#176B68"
MUTED = "#495D65"
IDLE_SECONDS = 300


class Desktop:
    def __init__(self, root, vault, clock=time.monotonic, idle_seconds=IDLE_SECONDS):
        self.root, self.vault, self.clock = root, vault, clock
        self.idle_seconds = idle_seconds
        self.last_activity = clock()
        self.selected = None
        self.timer = None
        root.title("SecureVault | Local workspace")
        root.geometry("940x650")
        root.minsize(680, 520)
        root.configure(bg=BG)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=INK, font=("TkDefaultFont", 11))
        style.configure("Title.TLabel", font=("TkDefaultFont", 25, "bold"))
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("TButton", padding=(12, 8))
        style.configure("Primary.TButton", background=TEAL, foreground="white")
        style.map("Primary.TButton", background=[("active", "#125350")])
        style.configure("Treeview", rowheight=33, font=("TkDefaultFont", 11))
        self.body = ttk.Frame(root, padding=24)
        self.body.pack(fill="both", expand=True)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.bind_all("<KeyPress>", self.activity, add="+")
        root.bind_all("<ButtonPress>", self.activity, add="+")
        self.lock_screen()
        self.timer = root.after(500, self.tick)

    def activity(self, _event=None):
        # Do not revive a session after the inactivity deadline.
        if self.expired():
            self.lock_screen()
        self.last_activity = self.clock()

    def expired(self):
        return self.vault.is_unlocked and self.clock() - self.last_activity >= self.idle_seconds

    def tick(self):
        if self.expired():
            self.lock_screen()
        self.timer = self.root.after(500, self.tick)

    def clear(self):
        if getattr(self, 'search', None) is not None:
            self.search.trace_remove('write', self.search_trace)
        for widget in self.body.winfo_children():
            widget.destroy()
        for key in ("master", "confirm", "search", "service", "username", "password", "status"):
            variable = getattr(self, key, None)
            if variable is not None:
                variable.set("")
                setattr(self, key, None)
        self.selected = None
        self.visible = {}

    def lock_screen(self):
        self.vault.lock()
        self.clear()
        ttk.Label(self.body, text="SECUREVAULT  /  LOCAL", style="Muted.TLabel").pack(anchor="w")
        ttk.Label(self.body, text="Your private workspace.", style="Title.TLabel").pack(anchor="w", pady=(40, 12))
        ttk.Label(self.body, text="Encrypted on this device. No account or network connection.").pack(anchor="w")
        ttk.Label(self.body, text="Experimental software — use synthetic credentials.", style="Muted.TLabel").pack(anchor="w", pady=(4, 24))
        self.master = tk.StringVar()
        self.confirm = tk.StringVar()
        self.status = tk.StringVar()
        ttk.Label(self.body, text="Master password").pack(anchor="w")
        entry = ttk.Entry(self.body, textvariable=self.master, show="*", width=40)
        entry.pack(anchor="w", pady=(5, 12))
        if not self.vault.vault_file.exists():
            ttk.Label(self.body, text="Confirm new master password (15+ characters)").pack(anchor="w")
            ttk.Entry(self.body, textvariable=self.confirm, show="*", width=40).pack(anchor="w", pady=(5, 12))
        ttk.Button(self.body, text="Open vault", style="Primary.TButton", command=self.unlock).pack(anchor="w")
        ttk.Label(self.body, textvariable=self.status, wraplength=520).pack(anchor="w", pady=12)
        entry.bind("<Return>", lambda _: self.unlock())
        entry.focus_set()

    def unlock(self):
        master = self.master.get()
        confirmation = self.confirm.get()
        self.master.set("")
        self.confirm.set("")
        if not self.vault.vault_file.exists() and master != confirmation:
            self.status.set("Passwords do not match.")
            return
        if not self.vault.unlock(master):
            self.status.set("Unable to open vault. Check password, file and permissions.")
            return
        self.last_activity = self.clock()
        self.workspace()

    def workspace(self):
        self.clear()
        header = ttk.Frame(self.body)
        header.pack(fill="x")
        ttk.Label(header, text="SECUREVAULT  /  LOCAL", style="Muted.TLabel").pack(side="left")
        ttk.Button(header, text="Lock vault", command=self.lock_screen).pack(side="right")
        ttk.Button(header, text="Encrypted backup", command=self.backup).pack(side="right", padx=8)
        ttk.Label(self.body, text="Credential library", style="Title.TLabel").pack(anchor="w", pady=(12, 8))
        self.health = ttk.Label(self.body, style="Muted.TLabel", wraplength=600)
        self.health.pack(anchor="w", pady=(0, 12))
        panes = ttk.Panedwindow(self.body, orient="horizontal")
        panes.pack(fill="both", expand=True)
        left, right = ttk.Frame(panes, padding=(0, 0, 12, 0)), ttk.Frame(panes, padding=(12, 0, 0, 0))
        panes.add(left, weight=2)
        panes.add(right, weight=3)
        self.search = tk.StringVar()
        ttk.Label(left, text="Search services").pack(anchor="w")
        ttk.Entry(left, textvariable=self.search).pack(fill="x", pady=(4, 8))
        self.tree = ttk.Treeview(left, show="tree", selectmode="browse", height=7)
        scrollbar = ttk.Scrollbar(left, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.select)
        self.search_trace = self.search.trace_add("write", lambda *_: self.refresh() if self.vault.is_unlocked and self.search is not None else None)
        self.service, self.username, self.password, self.status = (tk.StringVar() for _ in range(4))
        for name, variable in (("Service", self.service), ("Username", self.username), ("Password", self.password)):
            ttk.Label(right, text=name).pack(anchor="w")
            field = ttk.Entry(right, textvariable=variable, show="*" if name == "Password" else "")
            field.pack(fill="x", pady=(4, 8))
            if name == "Password":
                self.password_field = field
        actions = ttk.Frame(right)
        actions.pack(fill="x")
        ttk.Button(actions, text="Generate", command=self.generate).pack(side="left")
        ttk.Button(actions, text="Reveal briefly", command=self.reveal).pack(side="left", padx=6)
        ttk.Button(right, text="Save entry", style="Primary.TButton", command=self.save).pack(fill="x", pady=(10, 4))
        ttk.Button(right, text="New entry", command=self.new_entry).pack(fill="x")
        ttk.Label(right, textvariable=self.status, wraplength=270).pack(anchor="w", pady=6)
        self.refresh()

    def refresh(self):
        if not self.vault.is_unlocked or self.expired():
            return
        self.tree.delete(*self.tree.get_children())
        services = self.vault.list_services()
        self.visible = {}
        for service in sorted(services, key=str.casefold):
            if self.search.get().casefold() in service.casefold():
                item = self.tree.insert("", "end", text=service)
                self.visible[item] = service
        values = [self.vault.get_password(s)["password"] for s in services]
        reused = sum(n for n in Counter(values).values() if n > 1)
        self.health.configure(text=f"{len(services)} entries   |   {sum(len(p)<15 for p in values)} short   |   {reused} reused   •   Local indicators only")

    def ready(self):
        if not self.vault.is_unlocked or self.expired():
            self.lock_screen()
            return False
        return True

    def select(self, _event=None):
        if not self.ready():
            return
        ids = self.tree.selection()
        if not ids or ids[0] not in self.visible:
            return
        service = self.visible[ids[0]]
        item = self.vault.get_password(service)
        self.selected = service
        self.service.set(service)
        self.username.set(item["username"])
        self.password.set(item["password"])
        self.password_field.configure(show="*")

    def new_entry(self):
        if not self.ready():
            return
        self.selected = None
        self.service.set("")
        self.username.set("")
        self.password.set("")
        self.status.set("")
        self.password_field.configure(show="*")
        self.tree.selection_remove(*self.tree.selection())

    def generate(self):
        if self.ready():
            self.password.set(PasswordGenerator().generate())
            self.password_field.configure(show="*")

    def reveal(self):
        if self.ready():
            field = self.password_field
            field.configure(show="")
            self.root.after(5000, lambda: field.configure(show="*") if field.winfo_exists() else None)

    def save(self):
        if not self.ready():
            return
        service = self.service.get().strip()
        if self.vault.get_password(service) is not None:
            if not messagebox.askyesno("Replace entry?", "Replace the saved entry for this service?", parent=self.root):
                return
            if not self.ready():
                return
        try:
            self.vault.add_password(service, self.username.get(), self.password.get())
        except (OSError, ValueError, RuntimeError, PermissionError):
            if not self.vault.is_unlocked:
                self.lock_screen()
            else:
                self.status.set("Unable to save. Existing entry preserved.")
            return
        self.refresh()
        self.new_entry()
        self.status.set("Entry saved.")

    def backup(self):
        if not self.ready():
            return
        target = filedialog.asksaveasfilename(parent=self.root, title="Create encrypted backup (new file only)",
                                             defaultextension=".enc", filetypes=[("Encrypted vault", "*.enc")])
        if not target or not self.ready():
            return
        try:
            self.vault.backup(target)
        except (OSError, ValueError, RuntimeError, PermissionError):
            if not self.vault.is_unlocked:
                self.lock_screen()
            else:
                self.status.set("Backup not created. Choose a new filename; legacy vaults require the original salt.")
            return
        self.status.set("Encrypted backup created. Keep it in a private location.")

    def close(self):
        self.vault.lock()
        self.clear()
        if self.timer is not None:
            self.root.after_cancel(self.timer)
        self.root.destroy()


def main():
    parser = argparse.ArgumentParser(description="Experimental local SecureVault desktop")
    parser.add_argument("vault_file", type=Path)
    parser.add_argument("--legacy-salt", type=Path, default=Path("vault.salt"))
    args = parser.parse_args()
    root = tk.Tk()
    Desktop(root, SecureVault(args.vault_file, args.legacy_salt))
    root.mainloop()


if __name__ == "__main__":
    main()
