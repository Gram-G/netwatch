import os
import sqlite3
import subprocess

PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CMD = r"""
$path = $env:NW_PATH
$s = Get-AuthenticodeSignature -LiteralPath $path
$pkg = $null
if ($s.Status -eq 'NotSigned' -and $path -like '*\WindowsApps\*') {
    $pkg = Get-AppxPackage | Where-Object {
        $path.StartsWith($_.InstallLocation + '\', 'OrdinalIgnoreCase') -and
        [string]$_.Status -eq 'Ok' -and
        [string]$_.SignatureKind -in 'Store', 'System'
    } | Select-Object -First 1
}
if ($s.Status -eq 'Valid') {
    'signed by ' + $s.SignerCertificate.GetNameInfo('SimpleName', $false)
} elseif ($pkg) {
    'signed by ' + $pkg.SignatureKind + ' package ' + $pkg.Name
} else {
    'NOT TRUSTED: ' + $s.Status
}
"""


def signer(path):
    if not os.path.isfile(path):
        return "no file to check"
    env = dict(os.environ)
    env.pop("PSMODULEPATH", None)
    env["NW_PATH"] = path
    try:
        out = subprocess.run([PS, "-NoProfile", "-NonInteractive", "-Command", CMD],
                             env=env, capture_output=True, text=True, timeout=30,
                             creationflags=subprocess.CREATE_NO_WINDOW)
        return out.stdout.strip() or "signature check failed"
    except subprocess.TimeoutExpired:
        return "signature check timed out"


if __name__ == "__main__":
    db = sqlite3.connect(r"C:\pcwatch\security.db")
    for (path,) in db.execute("SELECT DISTINCT path FROM known ORDER BY path").fetchall():
        print(f"{signer(path)}\n     {path}")
    db.close()
