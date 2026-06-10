import os
import json
import time
import threading
import hashlib
import psutil
from logger import log_message

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")

with open(CONFIG_PATH, "r", encoding="utf-8") as f:
    config = json.load(f)

MONITORED_PATHS = config.get("monitored_paths", [])
SCAN_INTERVAL = config.get("scan_interval_seconds", 5)
PROCESS_MONITOR = config.get("process_monitor", True)
NETWORK_MONITOR = config.get("network_monitor", True)
FILE_MONITOR = bool(MONITORED_PATHS)

file_snapshots = {}


def hash_file(path: str):
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        return None


def monitor_files():
    log_message("File monitor started")
    while True:
        for path in MONITORED_PATHS:
            if not os.path.exists(path):
                continue
            for root, _, files in os.walk(path):
                for file in files:
                    full_path = os.path.join(root, file)
                    current_hash = hash_file(full_path)
                    previous_hash = file_snapshots.get(full_path)

                    if previous_hash and previous_hash != current_hash:
                        log_message(f"File changed: {full_path}", "WARNING")

                    file_snapshots[full_path] = current_hash
        time.sleep(SCAN_INTERVAL)


def monitor_processes():
    log_message("Process monitor started")
    known = {p.info['pid']: p.info['name'] for p in psutil.process_iter(['pid', 'name'])}

    while True:
        current = {p.info['pid']: p.info['name'] for p in psutil.process_iter(['pid', 'name'])}
        new_pids = set(current) - set(known)

        for pid in new_pids:
            log_message(f"New process: {current[pid]} (PID {pid})", "INFO")

        known = current
        time.sleep(SCAN_INTERVAL)


def monitor_network():
    log_message("Network monitor started")

    # Baseline existing connections first
    seen = set()

    for conn in psutil.net_connections(kind="inet"):
        if conn.raddr:
            seen.add((
                getattr(conn.laddr, "ip", ""),
                getattr(conn.laddr, "port", ""),
                getattr(conn.raddr, "ip", ""),
                getattr(conn.raddr, "port", "")
            ))

    while True:
        for conn in psutil.net_connections(kind="inet"):
            if not conn.raddr:
                continue

            signature = (
                getattr(conn.laddr, "ip", ""),
                getattr(conn.laddr, "port", ""),
                getattr(conn.raddr, "ip", ""),
                getattr(conn.raddr, "port", "")
            )

            if signature not in seen:
                seen.add(signature)
                log_message(
                    f"NEW Connection: {signature[0]}:{signature[1]} -> {signature[2]}:{signature[3]}",
                    "WARNING"
                )

        time.sleep(SCAN_INTERVAL)

def start_detectors():
    threads = []

    if FILE_MONITOR:
        threads.append(threading.Thread(target=monitor_files, daemon=True))
    if PROCESS_MONITOR:
        threads.append(threading.Thread(target=monitor_processes, daemon=True))
    if NETWORK_MONITOR:
        threads.append(threading.Thread(target=monitor_network, daemon=True))

    for thread in threads:
        thread.start()

    log_message("All enabled detectors started", "INFO")


def run_forever():
    start_detectors()
    while True:
        time.sleep(1)


if __name__ == "__main__":
    run_forever()
