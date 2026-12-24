import re
import sqlite3
import time
import urllib.request
from datetime import datetime
import psutil
from sigcheck import signer

NTFY = open(r"C:\pcwatch\ntfy.txt").read().strip()
EVERY = 10  # seconds between checks

db = sqlite3.connect(r"C:\pcwatch\security.db")
db.execute("""CREATE TABLE IF NOT EXISTS known (
    path TEXT, launched_by TEXT, first_seen TEXT, first_ip TEXT,
    PRIMARY KEY (path, launched_by))""")
db.execute("""CREATE TABLE IF NOT EXISTS trusted (
    pattern TEXT, launched_by TEXT, signed_by TEXT,
    PRIMARY KEY (pattern, launched_by, signed_by))""")


def pattern(path):
    # app-1.0.9275 becomes app-*, so a new version still matches
    return re.sub(r"\d+(\.\d+)+(-\d+)?", "*", path)


def trust(path, launched_by, signed_by):
    if signed_by.startswith("signed by"):
        row = (pattern(path), launched_by, signed_by)
        db.execute("INSERT OR IGNORE INTO trusted VALUES (?, ?, ?)", row)
        trusted.add(row)


def alert(text):
    req = urllib.request.Request(NTFY, data=text.encode("utf-8"),
                                 headers={"Title": "New program online"})
    urllib.request.urlopen(req, timeout=10).close()


def check():
    for c in psutil.net_connections(kind="inet"):
        if not c.raddr or not c.pid or c.raddr.ip in ("127.0.0.1", "::1"):
            continue
        try:
            p = psutil.Process(c.pid)
            name = p.name()
            parent = p.parent()
            launched_by = parent.name() if parent else "unknown"
            try:
                path = p.exe() or name
            except psutil.AccessDenied:
                path = name + " (path hidden)"
        except psutil.Error:
            continue

        if (path, launched_by) in known:
            continue

        now = datetime.now().isoformat(timespec="seconds")
        signed_by = signer(path)
        if (pattern(path), launched_by, signed_by) in trusted:
            print(f"{now} UPDATED, no ping: {path}")
        else:
            print(f"{now} NEW: {path}\n     from {launched_by} -> {c.raddr.ip}:{c.raddr.port}\n     {signed_by}")
            alert(f"{name} (launched by {launched_by})\n{signed_by}")
        db.execute("INSERT OR IGNORE INTO known VALUES (?, ?, ?, ?)",
                   (path, launched_by, now, c.raddr.ip))
        trust(path, launched_by, signed_by)
        db.commit()
        known.add((path, launched_by))


known = set(db.execute("SELECT path, launched_by FROM known"))
trusted = set(db.execute("SELECT pattern, launched_by, signed_by FROM trusted"))

if not trusted:
    print("First run: learning signers, give it a minute...")
    for path, launched_by in known:
        trust(path, launched_by, signer(path))
    db.commit()

print(f"Watching. {len(known)} known, {len(trusted)} trusted. Ctrl+C to stop.")
try:
    while True:
        try:
            check()
        except Exception as e:
            print("Problem, will retry:", e)
        time.sleep(EVERY)
except KeyboardInterrupt:
    print("Stopped.")
