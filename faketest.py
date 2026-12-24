import sqlite3

db = sqlite3.connect(r"C:\pcwatch\security.db")
d = db.execute(r"DELETE FROM known WHERE path LIKE '%\Discord.exe'").rowcount
c = db.execute(r"DELETE FROM known WHERE path LIKE '%\chrome.exe'").rowcount
t = db.execute(r"DELETE FROM trusted WHERE pattern LIKE '%\chrome.exe'").rowcount
db.commit()
db.close()
print(f"Discord: forgot {d} known. Chrome: forgot {c} known, {t} trusted.")