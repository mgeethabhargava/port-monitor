import csv
import ctypes
import os
import shutil
import socket
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional

import psutil

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def is_admin() -> bool:
    """Return True if running with Administrator privileges on Windows or root on Linux."""
    if sys.platform.startswith("win"):
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def get_launch_command() -> List[str]:
    """Return the exact command needed to re-invoke the script or frozen binary."""
    if getattr(sys, "frozen", False):
        return [os.path.abspath(sys.executable)] + sys.argv[1:]
    return [sys.executable, os.path.abspath(sys.argv[0])] + sys.argv[1:]


def elevate_if_needed() -> None:
    """Relaunch the app with Administrator/root privileges if not already elevated."""
    if is_admin():
        return

    # Prevent infinite relaunch loops
    if os.environ.get("PORT_MONITOR_ELEVATED") == "1":
        return

    env = os.environ.copy()
    env["PORT_MONITOR_ELEVATED"] = "1"

    if sys.platform.startswith("win"):
        if getattr(sys, "frozen", False):
            exe = os.path.abspath(sys.executable)
            params = subprocess.list2cmdline(sys.argv[1:])
        else:
            exe = sys.executable
            params = subprocess.list2cmdline([os.path.abspath(sys.argv[0])] + sys.argv[1:])

        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe, params, None, 1
        )
        if rc > 32:
            sys.exit(0)
        return

    # Linux: prefer graphical polkit prompt (pkexec), fallback to sudo
    target_cmd = get_launch_command()

    if shutil.which("pkexec"):
        pk_cmd = ["pkexec", "env"]
        for var in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS"):
            if var in os.environ:
                pk_cmd.append(f"{var}={os.environ[var]}")
        pk_cmd.append("PORT_MONITOR_ELEVATED=1")
        pk_cmd.extend(target_cmd)
        try:
            subprocess.Popen(pk_cmd)
            sys.exit(0)
        except Exception:
            pass

    if shutil.which("sudo"):
        try:
            res = subprocess.run(["sudo", "-n", "true"], check=False)
            if res.returncode == 0:
                os.execvpe("sudo", ["sudo", "-E", "PORT_MONITOR_ELEVATED=1"] + target_cmd, env)
        except Exception:
            pass


def sanitize_csv_cell(value: object) -> str:
    """Prevent spreadsheet formula injection (CWE-1236) on export."""
    text = "" if value is None else str(value)
    if text.startswith(FORMULA_PREFIXES):
        return "'" + text
    return text


def get_service_name(port: int, proto: str) -> str:
    """Resolve IANA service name for a port and protocol ('tcp' or 'udp')."""
    if port <= 0:
        return "-"
    try:
        return socket.getservbyport(port, proto)
    except (OSError, ValueError):
        return "unknown"


def get_process_name(pid: Optional[int], cache: Dict[int, str]) -> str:
    """Safely resolve process/app name from PID within a single scan."""
    if not pid or pid <= 0:
        return "system"
    if pid in cache:
        return cache[pid]

    try:
        name = psutil.Process(pid).name() or "unknown"
    except psutil.NoSuchProcess:
        name = "ended"
    except psutil.AccessDenied:
        name = "N/A (permission)"
    except Exception:
        name = "unknown"

    clean_name = "".join(ch for ch in name if ch.isprintable()).strip() or "unknown"
    cache[pid] = clean_name
    return clean_name


def format_addr(addr) -> str:
    """Format (ip, port) tuple cleanly for IPv4 and IPv6."""
    if not addr:
        return "-"
    ip = addr.ip or ("*" if addr.family == socket.AF_INET else "::")
    if ":" in ip and not ip.startswith("["):
        return f"[{ip}]:{addr.port}"
    return f"{ip}:{addr.port}"


def fetch_connections(include_udp: bool = False) -> List[dict]:
    """Collect LISTENING and ESTABLISHED connections across Windows and Linux."""
    rows: List[dict] = []
    proc_cache: Dict[int, str] = {}
    target_states = {psutil.CONN_LISTEN, psutil.CONN_ESTABLISHED}
    allowed_protos = {"tcp", "udp"} if include_udp else {"tcp"}

    conns = psutil.net_connections(kind="inet")

    for c in conns:
        proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
        if proto not in allowed_protos:
            continue

        if proto == "tcp":
            if c.status not in target_states:
                continue
            state_label = "LISTENING" if c.status == psutil.CONN_LISTEN else "ESTABLISHED"
        else:
            if not c.laddr:
                continue
            state_label = "LISTENING (UDP)"

        local_ip = c.laddr.ip if c.laddr and c.laddr.ip else "*"
        local_port = c.laddr.port if c.laddr else 0
        remote_str = format_addr(c.raddr) if c.raddr else "-"

        rows.append(
            {
                "state": state_label,
                "proto": proto.upper(),
                "app": get_process_name(c.pid, proc_cache),
                "pid": str(c.pid) if c.pid else "-",
                "service": get_service_name(local_port, proto),
                "ip": local_ip,
                "port": local_port,
                "remote": remote_str,
            }
        )

    return rows


class PortMonitorApp:
    def __init__(self, root: tk.Tk, elevated: bool) -> None:
        self.root = root
        self.elevated = elevated
        role_tag = "ADMIN / ROOT" if elevated else "STANDARD USER"
        self.root.title(f"Port & Connection Monitor [{role_tag}] - {sys.platform}")
        self.root.geometry("1080x620")
        self.root.minsize(840, 460)

        self.all_rows: List[dict] = []
        self.filtered_rows: List[dict] = []
        self.sort_col: str = "state"
        self.sort_reverse: bool = False
        self.after_id: Optional[str] = None
        self._scan_in_progress: bool = False

        self._setup_styles()
        self._build_ui()
        self.refresh_data()

    def _setup_styles(self) -> None:
        style = ttk.Style(self.root)
        available = style.theme_names()
        for preferred in ("clam", "vista", "aqua", "default"):
            if preferred in available:
                style.theme_use(preferred)
                break

        font_family = "Segoe UI" if sys.platform.startswith("win") else "Sans"
        style.configure("Treeview", rowheight=26, font=(font_family, 10))
        style.configure("Treeview.Heading", font=(font_family, 10, "bold"))

    def _build_ui(self) -> None:
        toolbar = ttk.Frame(self.root, padding=(10, 8))
        toolbar.pack(fill=tk.X)

        ttk.Label(toolbar, text="Search:").pack(side=tk.LEFT, padx=(0, 4))
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.apply_filters())
        search_entry = ttk.Entry(toolbar, textvariable=self.search_var, width=26)
        search_entry.pack(side=tk.LEFT, padx=(0, 12))

        ttk.Label(toolbar, text="State:").pack(side=tk.LEFT, padx=(0, 4))
        self.state_var = tk.StringVar(value="ALL")
        state_combo = ttk.Combobox(
            toolbar,
            textvariable=self.state_var,
            values=["ALL", "LISTENING", "ESTABLISHED"],
            state="readonly",
            width=14,
        )
        state_combo.pack(side=tk.LEFT, padx=(0, 12))
        state_combo.bind("<<ComboboxSelected>>", lambda *_: self.apply_filters())

        self.udp_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            toolbar,
            text="Include UDP",
            variable=self.udp_var,
            command=self.refresh_data,
        ).pack(side=tk.LEFT, padx=(0, 12))

        self.auto_refresh_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            toolbar,
            text="Auto-refresh (3s)",
            variable=self.auto_refresh_var,
            command=self._toggle_timer,
        ).pack(side=tk.LEFT, padx=(0, 12))

        ttk.Button(toolbar, text="Export CSV", command=self.export_csv).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(toolbar, text="Refresh Now", command=self.refresh_data).pack(side=tk.RIGHT)

        table_frame = ttk.Frame(self.root, padding=(10, 0, 10, 6))
        table_frame.pack(fill=tk.BOTH, expand=True)

        columns = ("state", "proto", "app", "pid", "service", "ip", "port", "remote")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")

        headings = {
            "state": ("State", 130, tk.W),
            "proto": ("Proto", 65, tk.CENTER),
            "app": ("App Name", 195, tk.W),
            "pid": ("PID", 75, tk.CENTER),
            "service": ("Service Name", 130, tk.W),
            "ip": ("Local IP Address", 165, tk.W),
            "port": ("Port", 80, tk.CENTER),
            "remote": ("Remote Address", 205, tk.W),
        }

        for col, (label, width, anchor) in headings.items():
            self.tree.heading(col, text=label, command=lambda c=col: self.sort_by(c))
            self.tree.column(col, width=width, anchor=anchor)

        self.tree.tag_configure("listening", background="#eef8f0")
        self.tree.tag_configure("established", background="#eef4fc")

        vsb = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        hsb = ttk.Scrollbar(table_frame, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")

        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)

        self.status_var = tk.StringVar(value="Ready")
        status_bar = ttk.Label(
            self.root, textvariable=self.status_var, relief=tk.SUNKEN, anchor=tk.W, padding=(10, 4)
        )
        status_bar.pack(fill=tk.X, side=tk.BOTTOM)

    def refresh_data(self) -> None:
        if self._scan_in_progress:
            self._schedule_next()
            return

        self._scan_in_progress = True
        include_udp = self.udp_var.get()

        def worker() -> None:
            try:
                rows = fetch_connections(include_udp=include_udp)
                self.root.after(0, lambda: self._on_scan_success(rows))
            except psutil.AccessDenied:
                self.root.after(0, self._on_scan_access_denied)
            except Exception as exc:
                self.root.after(0, lambda err=exc: self._on_scan_error(err))

        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_success(self, rows: List[dict]) -> None:
        self._scan_in_progress = False
        self.all_rows = rows
        self.apply_filters()
        self._schedule_next()

    def _on_scan_access_denied(self) -> None:
        self._scan_in_progress = False
        self.auto_refresh_var.set(False)
        messagebox.showerror(
            "Permission Denied",
            "Access denied reading system sockets.\nRun as Administrator (Windows) or with sudo/pkexec (Linux).",
        )

    def _on_scan_error(self, exc: Exception) -> None:
        self._scan_in_progress = False
        self.status_var.set(f"Scan error: {exc}")
        self._schedule_next()

    def apply_filters(self) -> None:
        query = self.search_var.get().strip().lower()
        state_filter = self.state_var.get()

        results = []
        for r in self.all_rows:
            if state_filter != "ALL" and not r["state"].startswith(state_filter):
                continue
            if query:
                haystack = f"{r['app']} {r['service']} {r['ip']} {r['port']} {r['remote']} {r['pid']}".lower()
                if query not in haystack:
                    continue
            results.append(r)

        def sort_key(item: dict):
            if self.sort_col == "port":
                return int(item["port"])
            if self.sort_col == "pid":
                return int(item["pid"]) if item["pid"].isdigit() else -1
            return str(item[self.sort_col]).lower()

        results.sort(key=sort_key, reverse=self.sort_reverse)
        self.filtered_rows = results
        self._render_tree()

    def _render_tree(self) -> None:
        selected_vals = None
        sel = self.tree.selection()
        if sel:
            selected_vals = self.tree.item(sel[0], "values")

        self.tree.delete(*self.tree.get_children())

        listening_count = 0
        established_count = 0

        for r in self.filtered_rows:
            if r["state"].startswith("LISTENING"):
                listening_count += 1
                tag = "listening"
            else:
                established_count += 1
                tag = "established"

            vals = (r["state"], r["proto"], r["app"], r["pid"], r["service"], r["ip"], r["port"], r["remote"])
            item_id = self.tree.insert("", tk.END, values=vals, tags=(tag,))
            if selected_vals and vals == tuple(str(v) for v in selected_vals):
                self.tree.selection_set(item_id)

        priv_label = "Admin/Root" if self.elevated else "Non-Admin"
        self.status_var.set(
            f"[{priv_label}] Showing {len(self.filtered_rows)} connections  |  "
            f"Listening: {listening_count}  |  Established: {established_count}"
        )

    def sort_by(self, col: str) -> None:
        if self.sort_col == col:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_col = col
            self.sort_reverse = False
        self.apply_filters()

    def export_csv(self) -> None:
        if not self.filtered_rows:
            messagebox.showinfo("Export CSV", "No rows to export.")
            return

        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            initialfile="active_ports.csv",
        )
        if not path:
            return

        fieldnames = ["state", "proto", "app", "pid", "service", "ip", "port", "remote"]
        try:
            with open(path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                for row in self.filtered_rows:
                    writer.writerow({k: sanitize_csv_cell(row.get(k, "")) for k in fieldnames})
            messagebox.showinfo("Export Complete", f"Saved {len(self.filtered_rows)} entries to:\n{path}")
        except OSError as exc:
            messagebox.showerror("Export Failed", f"Could not write CSV file:\n{exc}")

    def _toggle_timer(self) -> None:
        if self.auto_refresh_var.get():
            self._schedule_next()
        elif self.after_id:
            self.root.after_cancel(self.after_id)
            self.after_id = None

    def _schedule_next(self) -> None:
        if self.after_id:
            self.root.after_cancel(self.after_id)
            self.after_id = None
        if self.auto_refresh_var.get():
            self.after_id = self.root.after(3000, self.refresh_data)


def main() -> None:
    elevate_if_needed()
    elevated = is_admin()
    root = tk.Tk()
    PortMonitorApp(root, elevated=elevated)
    root.mainloop()


if __name__ == "__main__":
    main()
