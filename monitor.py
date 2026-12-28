import os
import time
from datetime import datetime
from pathlib import Path

import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

BASE_DIR = Path(__file__).resolve().parent
WATCH_FOLDER = (BASE_DIR / "test_folder").resolve()
LOG_FILE = BASE_DIR / "security_log.txt"

TIME_WINDOW = 5
THRESHOLD = 3
ALERT_COOLDOWN = 3
EVENT_DEBOUNCE = 0.3
AUTO_TERMINATE = True
PROTECTED_PROCESSES = {
    "system",
    "system idle process",
    "svchost.exe",
    "csrss.exe",
    "lsass.exe",
    "wininit.exe",
    "services.exe",
    "smss.exe",
    "dwm.exe",
    "explorer.exe",
    "code.exe",
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "conhost.exe",
    "windowsterminal.exe",
}

PYTHON_EXECUTABLES = {"python.exe", "python3.exe", "pythonw.exe", "python"}

TRUSTED_SCRIPTS = {
    "monitor.py",
    "decryptor.py",
}


def is_path_inside(child_path, parent_dir):
    try:
        Path(child_path).resolve().relative_to(parent_dir)
        return True
    except (ValueError, OSError):
        return False


def get_script_name(cmdline):
    for arg in cmdline[1:]:
        if arg.lower().endswith(".py"):
            return Path(arg).name.lower()
    return None


def find_suspicious_processes():
    """Return lists of (process, reason) suspects and allowed trusted matches."""
    own_pid = os.getpid()
    parent_pid = os.getppid()
    suspects = []
    allowed = []
    open_file_candidates = []

    # Pass 1: Fast cmdline check (completes in a few milliseconds)
    for proc in psutil.process_iter(["pid", "name", "cmdline", "exe"]):
        try:
            pid = proc.info["pid"]
            name = (proc.info["name"] or "").lower()
            cmdline = proc.info["cmdline"] or []
            exe = (proc.info["exe"] or "").lower()

            if pid <= 4 or pid == own_pid or pid == parent_pid:
                continue

            if name in PROTECTED_PROCESSES:
                continue

            script_name = get_script_name(cmdline)
            if script_name in TRUSTED_SCRIPTS:
                if script_name != "monitor.py":
                    allowed.append((proc, script_name))
                continue

            if name in PYTHON_EXECUTABLES:
                try:
                    cwd = proc.cwd()
                except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                    cwd = None

                matched = False
                for arg in cmdline[1:]:
                    arg_lower = arg.lower()
                    if "test_folder" in arg_lower:
                        suspects.append((proc, f"references target folder ({arg})"))
                        matched = True
                        break

                    if arg_lower.endswith(".py"):
                        candidate = Path(arg)
                        if not candidate.is_absolute() and cwd:
                            candidate = Path(cwd) / candidate
                        if is_path_inside(candidate, BASE_DIR):
                            suspects.append((proc, f"active script in project ({candidate.name})"))
                            matched = True
                            break

                if matched:
                    continue

            # Keep non-Windows user processes as fallback candidates for open_files()
            if exe and not exe.startswith(("c:\\windows\\", "c:\\program files\\")):
                open_file_candidates.append(proc)

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    if suspects:
        return suspects, allowed

    # Pass 2: Fallback open-handle inspection with a strict time budget
    deadline = time.time() + 1.5
    for proc in open_file_candidates:
        if time.time() >= deadline:
            break
        try:
            for opened in proc.open_files():
                if is_path_inside(opened.path, WATCH_FOLDER):
                    suspects.append((proc, f"open handle on {opened.path}"))
                    break
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            continue

    return suspects, allowed


class FileIntegrityMonitor(FileSystemEventHandler):
    def __init__(self):
        self.recent_files = {}
        self.last_alert_time = 0

    def log_event(self, message):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_entry = f"[{timestamp}] {message}"
        print(log_entry, flush=True)
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(log_entry + "\n")

    def handle_threat_response(self):
        suspects, allowed = find_suspicious_processes()

        for proc, script_name in allowed:
            self.log_event(
                f"[ALLOWED] Trusted script detected: PID={proc.pid}, Script={script_name} (not terminated)"
            )

        if not suspects:
            if not allowed:
                self.log_event(
                    "[INFO] No active suspect process found (process may have already exited)."
                )
            return

        for proc, reason in suspects:
            try:
                name = proc.name()
                cmdline = " ".join(proc.cmdline())
                self.log_event(
                    f"[PROCESS DETECTED] PID={proc.pid}, Name={name}, Reason={reason}, Cmd={cmdline}"
                )

                if not AUTO_TERMINATE:
                    continue

                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except psutil.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)

                self.log_event(
                    f"[PROCESS TERMINATED] Stopped PID={proc.pid} ({name})."
                )
            except psutil.NoSuchProcess:
                self.log_event(
                    f"[INFO] Process PID={proc.pid} already exited before termination."
                )
            except psutil.AccessDenied:
                self.log_event(
                    f"[ERROR] Access denied while trying to stop PID={proc.pid}."
                )

    def _record_suspicious_change(self, file_path, action):
        now = time.time()
        last_seen = self.recent_files.get(file_path)
        if last_seen is not None and (now - last_seen) < EVENT_DEBOUNCE:
            return

        self.recent_files = {
            path: t for path, t in self.recent_files.items() if now - t <= TIME_WINDOW
        }
        self.recent_files[file_path] = now

        self.log_event(f"[WARNING] File {action}: {file_path}")

        if len(self.recent_files) >= THRESHOLD and (now - self.last_alert_time) >= ALERT_COOLDOWN:
            count = len(self.recent_files)
            self.log_event(
                f"[HIGH ALERT] Rapid mass modification detected! "
                f"{count} files changed within {TIME_WINDOW}s."
            )
            self.last_alert_time = now
            self.recent_files.clear()
            self.handle_threat_response()

    def on_modified(self, event):
        if not event.is_directory:
            self._record_suspicious_change(event.src_path, "modified")

    def on_created(self, event):
        if not event.is_directory:
            self.log_event(f"[INFO] File created: {event.src_path}")

    def on_deleted(self, event):
        if not event.is_directory:
            self.log_event(f"[ALERT] File deleted: {event.src_path}")

    def on_moved(self, event):
        if not event.is_directory:
            self._record_suspicious_change(
                event.dest_path, f"renamed/moved from {event.src_path}"
            )


if __name__ == "__main__":
    WATCH_FOLDER.mkdir(exist_ok=True)
    event_handler = FileIntegrityMonitor()
    observer = Observer()
    observer.schedule(event_handler, str(WATCH_FOLDER), recursive=False)
    observer.start()

    print(f"Monitoring '{WATCH_FOLDER}' for suspicious file activity...")
    print(f"Rule: {THRESHOLD}+ unique files changed within {TIME_WINDOW}s = HIGH ALERT")
    print(f"Auto-terminate suspect process: {AUTO_TERMINATE}")
    print(f"Logging to: '{LOG_FILE}' (Press Ctrl+C to stop)\n", flush=True)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping monitor...")
        observer.stop()
    observer.join()
