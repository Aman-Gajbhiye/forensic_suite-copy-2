import platform
import subprocess
import plistlib
import os
import sys
from dataclasses import dataclass
from typing import List, Optional

@dataclass
class SystemInfo:
    hostname: str
    model: str
    chip: str
    macos_version: str
    serial_number: str
    mode: str  # 'live' or 'mock'
    system_filevault_state: str

@dataclass
class VolumeInfo:
    device_node: str
    volume_name: str
    mount_point: Optional[str]
    filesystem: str
    size_bytes: int
    is_internal: bool
    filevault_status: str       # 'unlocked', 'locked', 'not_encrypted', 'unknown'
    accessible: bool
    encryption_detail: str
    encryption_type: str        # 'FileVault 2 (XTS-AES-128)', 'Hardware AES-256', 'None', 'Unknown'
    can_acquire: bool           # True only if accessible AND not locked
    apfs_role: str              # 'Data', 'System', 'Preboot', 'Recovery', 'VM', 'None', 'Unknown'


class DiskDetector:
    def __init__(self, mode: str = "live"):
        self.mode = mode
        # Auto-fallback to mock if not on macOS or diskutil is missing
        if self.mode == "live":
            if platform.system() != "Darwin" or not self._is_tool_installed("diskutil"):
                self.mode = "mock"

    def _is_tool_installed(self, name: str) -> bool:
        try:
            subprocess.run(["which", name], capture_output=True, check=True)
            return True
        except subprocess.CalledProcessError:
            return False

    def get_system_info(self) -> SystemInfo:
        if self.mode == "mock":
            return SystemInfo(
                hostname="MBP-Forensic-Mock",
                model="MacBook Pro (14-inch, 2021)",
                chip="Apple M1 Pro",
                macos_version="13.5 (Mock)",
                serial_number="C02XX0XXQ05X",
                mode="mock",
                system_filevault_state="FileVault is On (Mock)"
            )

        # Live mode
        try:
            result = subprocess.run(
                ["system_profiler", "SPHardwareDataType", "-xml"],
                capture_output=True, text=False, timeout=15
            )
            if result.returncode == 0:
                plist = plistlib.loads(result.stdout)
                hw_items = plist[0].get("_items", [{}])[0]

                hostname = platform.node()
                model = hw_items.get("machine_model", "Unknown")
                chip = hw_items.get("cpu_type", "Apple Silicon")
                macos_version = platform.mac_ver()[0]
                serial_number = hw_items.get("serial_number", "Unknown")

                # Check system-wide FileVault status
                fv_status = "Unknown"
                try:
                    fv_res = subprocess.run(
                        ["fdesetup", "status"], capture_output=True, text=True, timeout=5
                    )
                    if fv_res.returncode == 0:
                        fv_status = fv_res.stdout.strip()
                except Exception as e:
                    print(f"Warning: fdesetup status failed: {e}", file=sys.stderr)

                return SystemInfo(hostname, model, chip, macos_version, serial_number, self.mode, fv_status)
        except Exception as e:
            print(f"Warning: system_profiler failed: {e}", file=sys.stderr)

        return SystemInfo(
            platform.node(), "Unknown", "Unknown",
            platform.mac_ver()[0], "Unknown", self.mode, "Unknown"
        )

    def get_volumes(self) -> List[VolumeInfo]:
        if self.mode == "mock":
            return [
                VolumeInfo(
                    device_node="disk3s3s1",
                    volume_name="Macintosh HD",
                    mount_point="/",
                    filesystem="APFS",
                    size_bytes=512110190592,
                    is_internal=True,
                    filevault_status="unlocked",
                    accessible=True,
                    encryption_detail="FileVault is On (Unlocked — key loaded in Secure Enclave)",
                    encryption_type="FileVault 2 (XTS-AES-128) + Hardware AES-256",
                    can_acquire=True,
                    apfs_role="System"
                ),
                VolumeInfo(
                    device_node="disk3s5",
                    volume_name="Macintosh HD - Data",
                    mount_point="/System/Volumes/Data",
                    filesystem="APFS",
                    size_bytes=512110190592,
                    is_internal=True,
                    filevault_status="unlocked",
                    accessible=True,
                    encryption_detail="FileVault is On (Unlocked — this is the user data volume)",
                    encryption_type="FileVault 2 (XTS-AES-128) + Hardware AES-256",
                    can_acquire=True,
                    apfs_role="Data"
                ),
                VolumeInfo(
                    device_node="disk4s2",
                    volume_name="EXTERNAL_BACKUP",
                    mount_point=None,
                    filesystem="APFS",
                    size_bytes=1024209346560,
                    is_internal=False,
                    filevault_status="locked",
                    accessible=False,
                    encryption_detail="Encrypted (Locked — volume key NOT in memory)",
                    encryption_type="FileVault 2 (XTS-AES-128)",
                    can_acquire=False,
                    apfs_role="None"
                ),
                VolumeInfo(
                    device_node="disk3s1",
                    volume_name="Preboot",
                    mount_point=None,
                    filesystem="APFS",
                    size_bytes=524288000,
                    is_internal=True,
                    filevault_status="not_encrypted",
                    accessible=False,
                    encryption_detail="Not Encrypted (APFS Preboot — boot metadata only)",
                    encryption_type="None",
                    can_acquire=False,
                    apfs_role="Preboot"
                ),
            ]

        # Live mode — BUG 4 FIX:
        # Use the flat 'AllDisks' list instead of relying only on the
        # nested APFSVolumes key, which can be absent for some container layouts.
        volumes = []
        try:
            result = subprocess.run(
                ["diskutil", "list", "-plist"],
                capture_output=True, text=False, timeout=15
            )
            if result.returncode == 0:
                plist = plistlib.loads(result.stdout)

                # AllDisks is a flat list of every device node string (e.g., 'disk0', 'disk0s1', ...)
                all_disks_flat = plist.get("AllDisks", [])

                seen = set()
                for device_node in all_disks_flat:
                    if not device_node or device_node in seen:
                        continue
                    seen.add(device_node)

                    # Skip whole-disk containers (no 's' partition suffix) — they have no file data
                    # e.g. 'disk0', 'disk3' are containers; 'disk3s1', 'disk3s3s1' are volumes
                    # We still try to get info but skip if it has no filesystem.
                    vol_info = self._get_volume_details(device_node)
                    if vol_info:
                        volumes.append(vol_info)

        except Exception as e:
            print(f"Error enumerating volumes: {e}")

        return volumes

    def _get_volume_details(self, device_node: str) -> Optional[VolumeInfo]:
        try:
            result = subprocess.run(
                ["diskutil", "info", "-plist", device_node],
                capture_output=True, text=False, timeout=10
            )
            if result.returncode != 0:
                return None

            info = plistlib.loads(result.stdout)

            filesystem = info.get("FilesystemType", info.get("FilesystemName", ""))

            # Skip entries with no meaningful filesystem (e.g. whole disk containers)
            if not filesystem and not info.get("VolumeName"):
                return None

            volume_name = info.get("VolumeName", "")
            if not volume_name:
                volume_name = info.get("MediaName", "Untitled")

            mount_point = info.get("MountPoint") or None
            size_bytes = info.get("TotalSize", 0)
            is_internal = info.get("Internal", False)

            # Encryption detection via diskutil info plist
            encrypted = info.get("Encryption", False)
            # Also check FileVault-specific key
            filevault_enabled = info.get("FileVaultEnabled", False)
            is_encrypted = encrypted or filevault_enabled

            accessible = bool(mount_point)

            # Determine APFS role (APFSVolumeRole key) — important for forensic context
            apfs_role_raw = info.get("APFSVolumeRole", "")
            role_map = {
                "": "None",
                "System": "System",
                "User": "Data",
                "Data": "Data",
                "Preboot": "Preboot",
                "Recovery": "Recovery",
                "VM": "VM",
            }
            apfs_role = role_map.get(apfs_role_raw, apfs_role_raw if apfs_role_raw else "None")

            if is_encrypted:
                if accessible:
                    filevault_status = "unlocked"
                    encryption_detail = "FileVault is On (Unlocked — volume key loaded in Secure Enclave)"
                    encryption_type = "FileVault 2 (XTS-AES-128) + Hardware AES-256"
                else:
                    filevault_status = "locked"
                    encryption_detail = "Encrypted (Locked — volume key NOT in memory, contents inaccessible)"
                    encryption_type = "FileVault 2 (XTS-AES-128)"
            else:
                filevault_status = "not_encrypted"
                encryption_detail = "Not Encrypted"
                # All Apple Silicon Macs still have hardware AES at storage controller level
                encryption_type = "Hardware AES-256 (Storage Controller)" if is_internal else "None"

            can_acquire = accessible and filevault_status in ("unlocked", "not_encrypted")

            return VolumeInfo(
                device_node=device_node,
                volume_name=volume_name,
                mount_point=mount_point,
                filesystem=filesystem,
                size_bytes=size_bytes,
                is_internal=is_internal,
                filevault_status=filevault_status,
                accessible=accessible,
                encryption_detail=encryption_detail,
                encryption_type=encryption_type,
                can_acquire=can_acquire,
                apfs_role=apfs_role
            )
        except Exception as e:
            print(f"Warning: diskutil info failed for {device_node}: {e}", file=sys.stderr)
            return None


def match_volume_for_path(volumes: List[VolumeInfo], path: str) -> Optional[VolumeInfo]:
    """
    Resolves the given source path to the detected volume that actually contains it,
    via longest-prefix match against each volume's mount_point.
    Returns None if no mounted volume matches.
    """
    abs_path = os.path.abspath(path)
    matched_volume = None
    longest_prefix = -1

    for vol in volumes:
        if vol.mount_point:
            mp = vol.mount_point.rstrip(os.sep)
            if abs_path.startswith(mp):
                # Ensure we match on a directory boundary (not a partial name)
                rest = abs_path[len(mp):]
                if rest == "" or rest.startswith(os.sep):
                    if len(mp) > longest_prefix:
                        longest_prefix = len(mp)
                        matched_volume = vol

    return matched_volume
