"""Read-only Windows posture checks, no account inventory or configuration changes."""
import ctypes
import json
from pathlib import Path
import subprocess
import sys

# Separate fixed commands so an unavailable provider does not erase other results.
CHECKS={
    "secure_boot": "Confirm-SecureBootUEFI -ErrorAction Stop | ConvertTo-Json -Compress",
    "tpm_ready": "(Get-Tpm -ErrorAction Stop).TpmReady | ConvertTo-Json -Compress",
    "defender_realtime": "(Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled | ConvertTo-Json -Compress",
    "defender_tamper_protection": "(Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected | ConvertTo-Json -Compress",
    "system_volume_encryption": "((Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus -eq 'On') | ConvertTo-Json -Compress",
}


def powershell():
    buf=ctypes.create_unicode_buffer(32768)
    n=ctypes.windll.kernel32.GetSystemDirectoryW(buf,len(buf))
    if not 0<n<len(buf):
        raise OSError("System directory unavailable")
    return Path(buf.value)/"WindowsPowerShell"/"v1.0"/"powershell.exe"


def observe(name, runner=subprocess.run, platform=None):
    if name not in CHECKS:
        raise ValueError("Unknown posture check")
    if (sys.platform if platform is None else platform)!="win32":
        return {"status":"unsupported","value":None}
    try:
        exe=powershell()
        response=runner([str(exe),"-NoLogo","-NoProfile","-NonInteractive","-Command",CHECKS[name]],
                        capture_output=True,text=True,timeout=8,check=True,
                        creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
        if len(response.stdout)>4096:
            raise ValueError("Unexpected output")
        value=json.loads(response.stdout)
        if type(value) is not bool:
            raise ValueError("Not an observed boolean")
        return {"status":"observed","value":value}
    except (OSError,ValueError,AttributeError,subprocess.SubprocessError):
        return {"status":"unknown","value":None}


def review():
    return {name:observe(name) for name in CHECKS}


def priorities(observations):
    labels={"system_volume_encryption":"Review Windows device encryption or BitLocker.",
            "defender_realtime":"Review Windows Security real-time protection.",
            "defender_tamper_protection":"Review Windows Security tamper protection.",
            "secure_boot":"Review Secure Boot with your device documentation.",
            "tpm_ready":"Review TPM readiness in Windows Security."}
    # Deterministic order, no invented risk percentage.
    return [labels[k] for k in labels if observations.get(k)=={"status":"observed","value":False}][:3]


if __name__=="__main__":
    observations=review()
    print(json.dumps({"checks":observations,"next_actions":priorities(observations)},indent=2))
