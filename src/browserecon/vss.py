"""Volume Shadow Copy helper (Windows, Administrator only).

A shadow copy is a point-in-time, read-only snapshot of a volume. Files a running
browser keeps locked (History, Network\\Cookies) can be read from the snapshot
without touching the live originals. Uses PowerShell CIM, so pywin32 is not needed.
"""
from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path


class VSSError(Exception):
    pass


@dataclass
class ShadowCopy:
    shadow_id: str
    device_object: str   # \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN
    volume: str          # e.g. C:\

    def map_path(self, live_path: str | Path) -> Path:
        """C:\\Users\\x\\... -> \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopyN\\Users\\x\\..."""
        live = str(Path(live_path).resolve())
        drive, rest = os.path.splitdrive(live)
        if drive.upper().rstrip("\\") != self.volume.upper().rstrip("\\"):
            raise VSSError(f"{live} is not on shadowed volume {self.volume}")
        return Path(self.device_object + rest)


def _ps(script: str) -> str:
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300,
    )
    if proc.returncode != 0:
        raise VSSError(proc.stderr.strip() or "PowerShell failed")
    return proc.stdout.strip()


def create(volume: str = "C:\\") -> ShadowCopy:
    if os.name != "nt":
        raise VSSError("Volume Shadow Copy is only available on Windows")
    vol = volume if volume.endswith("\\") else volume + "\\"
    script = (
        f"$r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create "
        f"-Arguments @{{Volume='{vol}'; Context='ClientAccessible'}}; "
        "if ($r.ReturnValue -ne 0) { throw ('Create failed: ' + $r.ReturnValue) }; "
        "$s = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID }; "
        "@{id=$s.ID; device=$s.DeviceObject} | ConvertTo-Json -Compress"
    )
    data = json.loads(_ps(script))
    return ShadowCopy(data["id"], data["device"], vol)


def delete(shadow: ShadowCopy) -> None:
    _ps(f"Get-CimInstance Win32_ShadowCopy | Where-Object {{ $_.ID -eq '{shadow.shadow_id}' }} "
        "| Remove-CimInstance")
