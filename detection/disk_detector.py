import platform
import subprocess
import plistlib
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

@dataclass
class VolumeInfo:
    device_node: str
    volume_name: str
    mount_point: Optional[str]
    filesystem: str
    size_bytes: int
    is_internal: bool
    filevault_status: str  # 'unlocked', 'locked', 'not_encrypted', 'unknown'
    accessible: bool
    encryption_detail: str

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
                mode="mock"
            )

        # Live mode
        try:
            # Note: system_profiler can be slow, but this is a simple implementation
            result = subprocess.run(["system_profiler", "SPHardwareDataType", "-xml"], capture_output=True, text=False)
            if result.returncode == 0:
                plist = plistlib.loads(result.stdout)
                hw_items = plist[0].get("_items", [{}])[0]
                
                hostname = platform.node()
                model = hw_items.get("machine_model", "Unknown")
                chip = hw_items.get("cpu_type", "Apple Silicon")
                macos_version = platform.mac_ver()[0]
                serial_number = hw_items.get("serial_number", "Unknown")
                
                return SystemInfo(hostname, model, chip, macos_version, serial_number, self.mode)
        except Exception:
            pass
        
        return SystemInfo(platform.node(), "Unknown", "Unknown", platform.mac_ver()[0], "Unknown", self.mode)

    def get_volumes(self) -> List[VolumeInfo]:
        if self.mode == "mock":
            return [
                VolumeInfo(
                    device_node="disk3s1",
                    volume_name="Macintosh HD",
                    mount_point="/",
                    filesystem="APFS",
                    size_bytes=512110190592,
                    is_internal=True,
                    filevault_status="unlocked",
                    accessible=True,
                    encryption_detail="FileVault is On (Unlocked)"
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
                    encryption_detail="Encrypted (Locked)"
                )
            ]

        # Live mode
        volumes = []
        try:
            result = subprocess.run(["diskutil", "list", "-plist"], capture_output=True, text=False)
            if result.returncode == 0:
                plist = plistlib.loads(result.stdout)
                for disk_and_parts in plist.get("AllDisksAndPartitions", []):
                    # We look at partitions or top level volumes
                    parts = disk_and_parts.get("Partitions", [disk_and_parts])
                    for part in parts:
                        device_node = part.get("DeviceIdentifier", "")
                        if not device_node:
                            continue
                            
                        # Get details for this specific volume
                        vol_info = self._get_volume_details(device_node)
                        if vol_info:
                            volumes.append(vol_info)
        except Exception as e:
            print(f"Error enumerating volumes: {e}")
            
        return volumes
        
    def _get_volume_details(self, device_node: str) -> Optional[VolumeInfo]:
        try:
            result = subprocess.run(["diskutil", "info", "-plist", device_node], capture_output=True, text=False)
            if result.returncode != 0:
                return None
                
            info = plistlib.loads(result.stdout)
            
            # Filter out non-mountable things like EFI or preboot if preferred, 
            # but for forensics we might want to list everything. 
            # We'll stick to actual volumes that have sizes and filesystems.
            filesystem = info.get("FilesystemType", info.get("FilesystemName", ""))
            
            volume_name = info.get("VolumeName", "")
            if not volume_name:
                volume_name = "Untitled"
                
            mount_point = info.get("MountPoint", None)
            size_bytes = info.get("TotalSize", 0)
            is_internal = info.get("Internal", False)
            
            encrypted = info.get("Encryption", False)
            # A volume is accessible if it's mounted
            accessible = bool(mount_point)
            
            if encrypted:
                if accessible:
                    filevault_status = "unlocked"
                    encryption_detail = "Encrypted (Unlocked)"
                else:
                    filevault_status = "locked"
                    encryption_detail = "Encrypted (Locked)"
            else:
                filevault_status = "not_encrypted"
                encryption_detail = "Not Encrypted"
                
            return VolumeInfo(
                device_node=device_node,
                volume_name=volume_name,
                mount_point=mount_point,
                filesystem=filesystem,
                size_bytes=size_bytes,
                is_internal=is_internal,
                filevault_status=filevault_status,
                accessible=accessible,
                encryption_detail=encryption_detail
            )
        except Exception:
            return None
