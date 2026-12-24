\# netwatch



A small Windows monitor that learns which programs on my PC normally go online, then sends an alert to my phone when something new shows up.



\## What it does



\* Checks active network connections every 10 seconds

\* Records each program's full path and what launched it

\* Checks the digital signature to see who published it

\* Sends a phone alert through ntfy when it sees something new

\* Stays quiet for normal updates if the folder, launcher and signer still match



\## Why paths and signatures



A process name proves nothing. Malware can call itself svchost.exe. It is much harder to fake the right folder and a valid signature at the same time.



\## A false alarm I had to fix



The first signature check flagged the Microsoft Store app (WinStore.App.exe) as not signed. A file claiming to be Microsoft with no signature looked bad, so I checked it before trusting it.



Store apps are signed as a whole package, not always file by file. Get-AppxPackage showed the package was Store signed, its status was Ok, and the folder matched. It was a false positive.



I changed sigcheck.py to check the package when an app file has no signature of its own. A file that was signed and then changed still gets flagged.



\## Testing



faketest.py makes netwatch forget two programs:



| Test | Expected | Result |

|---|---|---|

| Discord, forgotten but signer still trusted (acts like an update) | No alert | Passed |

| Chrome, forgotten completely | Alert | Passed |



\## Setup



Needs Windows and Python 3. The scripts expect to live in C:\\pcwatch.



```powershell

cd C:\\pcwatch

python -m venv venv

.\\venv\\Scripts\\pip.exe install -r requirements.txt

Set-Content ntfy.txt "https://ntfy.sh/your-private-topic"

.\\venv\\Scripts\\python.exe netwatch.py

```



Pick a topic name that is hard to guess. Anyone who knows it can read the alerts. I run it hidden at login with Task Scheduler and pythonw.exe.



\## Known limits



\* It can miss a connection that opens and closes between checks

\* Whatever is running the first time gets learned as normal, so run sigcheck.py and review the list

\* A file swapped out at a path it already knows is not checked again

\* A valid signature shows who published a file, not that it is safe



\## Built with



Python, psutil, SQLite and PowerShell. Code written with help from Claude, then run and tested on my own PC.

