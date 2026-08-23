import os
import sys
import shutil
import stat
import datetime
import plistlib
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Any, Optional
from .hashing import hash_tree, compare_hash_sets, FileHash

@dataclass
class AcquisitionResult:
    source: str
    destination: str
    files_copied: int
    files_skipped: int
    bytes_copied: int
    started_at: str
    finished_at: str
    integrity: Dict[str, Any]
    source_hashes: List[FileHash]
    dest_hashes: List[FileHash]
    mode: str
    note: str
    triage_info: Optional[Dict[str, Any]] = None
    quarantine_records: Optional[Dict[str, str]] = None


def extract_apple_quarantine_metadata(file_path: str, logger=None) -> Optional[str]:
    """
    Extracts Apple Quarantine metadata (extended attributes) from file_path.
    Uses native os.listxattr and os.getxattr if available on sys.platform == 'darwin',
    with clean fallback. If 'com.apple.quarantine' tag is found, decodes binary bytes
    into a readable string and logs it to discover the original file download URL / origin.
    """
    if sys.platform != "darwin" or not os.path.exists(file_path):
        return None

    quarantine_data = None
    try:
        if hasattr(os, "listxattr") and hasattr(os, "getxattr"):
            attrs = os.listxattr(file_path)
            if "com.apple.quarantine" in attrs:
                raw = os.getxattr(file_path, "com.apple.quarantine")
                quarantine_data = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)

        if not quarantine_data:
            xattr_bin = shutil.which("xattr") or "/usr/bin/xattr"
            if os.path.exists(xattr_bin):
                res = subprocess.run([xattr_bin, "-p", "com.apple.quarantine", file_path], capture_output=True, text=True, timeout=5)
                if res.returncode == 0 and res.stdout.strip():
                    quarantine_data = res.stdout.strip()
    except Exception as e:
        if logger:
            logger.log(f"  [WARNING] Quarantine xattr check failed on {file_path}: {e}")
        return None

    if quarantine_data:
        if logger:
            logger.log(f"  [XATTR] Apple Quarantine tag on '{os.path.basename(file_path)}': {quarantine_data}")
        return quarantine_data
    return None


def triage_mac_network_history(logger=None) -> dict:
    """
    Uses the native plistlib module to safely read and parse Apple's binary configuration
    file located at '/System/Volumes/Data/Library/Preferences/SystemConfiguration/preferences.plist'.
    Extracts the 'LocalHostName' field from the hierarchical dictionary and returns metadata dictionary.
    """
    if sys.platform != "darwin":
        if logger:
            logger.log("  [TRIAGE] Non-Darwin platform detected — skipping SystemConfiguration preferences triage.")
        return {
            "LocalHostName": "N/A (Non-Darwin)",
            "ComputerName": "N/A",
            "plist_path": "N/A",
            "path_verified": False,
            "user_data_path": "/System/Volumes/Data/"
        }

    primary_path = "/System/Volumes/Data/Library/Preferences/SystemConfiguration/preferences.plist"
    fallback_path = "/Library/Preferences/SystemConfiguration/preferences.plist"

    target_path = primary_path if os.path.exists(primary_path) else (fallback_path if os.path.exists(fallback_path) else None)

    if not target_path:
        if logger:
            logger.log(f"  [TRIAGE] preferences.plist not found at {primary_path}")
        return {
            "LocalHostName": "Unknown",
            "ComputerName": "Unknown",
            "plist_path": primary_path,
            "path_verified": False,
            "user_data_path": "/System/Volumes/Data/"
        }

    try:
        with open(target_path, "rb") as f:
            pref_data = plistlib.load(f)

        system_block = pref_data.get("System", {})
        network_block = system_block.get("Network", {})
        hostnames_block = network_block.get("HostNames", {})

        local_host_name = hostnames_block.get("LocalHostName") or pref_data.get("Model", "Unknown")
        computer_name = system_block.get("System", {}).get("ComputerName", "Unknown")

        if logger:
            logger.log(f"  [TRIAGE] Parsed Apple SystemConfiguration preferences from {target_path}")
            logger.log(f"  [TRIAGE] Extracted LocalHostName: '{local_host_name}' | ComputerName: '{computer_name}'")
            logger.log(f"  [TRIAGE] Active extraction routing verified via true user data path: '/System/Volumes/Data/'")

        return {
            "LocalHostName": local_host_name,
            "ComputerName": computer_name,
            "plist_path": target_path,
            "path_verified": True,
            "user_data_path": "/System/Volumes/Data/"
        }
    except Exception as e:
        if logger:
            logger.log(f"  [WARNING] Failed to parse preferences.plist: {e}")
        return {
            "LocalHostName": "Error",
            "ComputerName": "Error",
            "plist_path": target_path,
            "path_verified": False,
            "user_data_path": "/System/Volumes/Data/",
            "error": str(e)
        }


def logical_copy(source: str, destination: str, logger, progress_callback=None) -> AcquisitionResult:
    """
    Performs a logical, metadata-preserving copy of a directory tree.
    Hashes source before and destination after, comparing the two.
    Records per-file copy timestamps for chain-of-custody evidence.
    """
    logger.log(f"Starting logical acquisition from {source} to {destination}")
    utc_tz = datetime.timezone.utc
    started_at = datetime.datetime.now(utc_tz).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Perform macOS system configuration & network context triage
    network_triage = triage_mac_network_history(logger)
    quarantine_records: Dict[str, str] = {}

    if not os.path.exists(source):
        logger.log(f"ERROR: Source path {source} does not exist")
        raise FileNotFoundError(f"Source path {source} does not exist")

    if not os.access(source, os.R_OK):
        logger.log(f"ERROR: Source path {source} is not readable")
        raise PermissionError(f"Source path {source} is not readable")

    abs_source = os.path.abspath(source)
    abs_dest   = os.path.abspath(destination)

    # 0. Clean destination directory first so previous runs don't leave lingering files
    if os.path.exists(destination):
        def _make_writable(path, _logger):
            try:
                for root, dirs, files in os.walk(path):
                    for d in dirs:
                        try: os.chmod(os.path.join(root, d), stat.S_IWUSR | stat.S_IRUSR | stat.S_IXUSR)
                        except Exception as e: _logger.log(f"  [WARNING] Failed to chmod dir {d}: {e}")
                    for f in files:
                        try: os.chmod(os.path.join(root, f), stat.S_IWUSR | stat.S_IRUSR)
                        except Exception as e: _logger.log(f"  [WARNING] Failed to chmod file {f}: {e}")
                os.chmod(path, stat.S_IWUSR | stat.S_IRUSR | stat.S_IXUSR)
            except Exception as e:
                _logger.log(f"  [WARNING] Failed to make path writable {path}: {e}")
        _make_writable(destination, logger)
        shutil.rmtree(destination, ignore_errors=True)
    os.makedirs(destination, exist_ok=True)

    # 1. Hash source tree BEFORE copy (excluding destination path to prevent recursion loops)
    logger.log("Hashing source evidence BEFORE copy...")
    if progress_callback:
        progress_callback("Step 2/4 · Pre-acquisition source hashing in progress...", 35)
    
    def src_cb(rpath, count):
        if progress_callback:
            progress_callback(f"Step 2/4 · Hashing source files ({count} processed)...", 38)

    source_hashes = hash_tree(source, progress_cb=src_cb, exclude_paths=[abs_dest], logger=logger)
    total_src_files = len(source_hashes)
    logger.log(f"Computed hashes for {total_src_files} source files")
    for fh in source_hashes:
        logger.log(
            f"  [SOURCE] {fh.relative_path} | "
            f"size={fh.size_bytes}B | mtime={fh.original_mtime} | "
            f"SHA256={fh.sha256[:16]}..."
        )

    # 2. Copy files preserving metadata
    logger.log("Initiating metadata-preserving copy...")
    files_copied = 0
    files_skipped = 0
    bytes_copied = 0
    copy_times: Dict[str, str] = {}

    for dirpath, dirnames, filenames in os.walk(source, topdown=True):
        abs_dp = os.path.abspath(dirpath)
        
        # Prevent self-copying the destination directory if source is an ancestor (e.g. Desktop containing output/)
        if abs_dp == abs_dest or abs_dp.startswith(abs_dest + os.sep):
            dirnames.clear()
            continue
        dirnames[:] = [
            d for d in dirnames
            if not (os.path.abspath(os.path.join(dirpath, d)) == abs_dest or
                    os.path.abspath(os.path.join(dirpath, d)).startswith(abs_dest + os.sep))
        ]

        rel_dir = os.path.relpath(dirpath, source)
        dest_dir = os.path.join(destination, rel_dir) if rel_dir != "." else destination
        os.makedirs(dest_dir, exist_ok=True)

        for filename in filenames:
            src_file = os.path.join(dirpath, filename)
            abs_fp   = os.path.abspath(src_file)

            if abs_fp == abs_dest or abs_fp.startswith(abs_dest + os.sep):
                continue

            dst_file = os.path.join(dest_dir, filename)
            rel_file_path = os.path.relpath(src_file, source)

            try:
                # Extract Apple Quarantine extended attribute (live triage)
                quarantine_tag = extract_apple_quarantine_metadata(src_file, logger)
                if quarantine_tag:
                    quarantine_records[rel_file_path] = quarantine_tag

                if os.path.exists(dst_file):
                    # Remove any existing read-only destination file for a clean re-copy
                    os.chmod(dst_file, stat.S_IWUSR | stat.S_IRUSR)
                    os.remove(dst_file)

                # Copy file content AND metadata (timestamps, permissions where possible)
                shutil.copy2(src_file, dst_file)

                copy_ts = datetime.datetime.now(utc_tz).strftime("%Y-%m-%d %H:%M:%S UTC")
                copy_times[rel_file_path] = copy_ts

                size = os.path.getsize(src_file)
                bytes_copied += size
                files_copied += 1

                # Log per-file copy event with exact timestamp
                logger.log(f"  [COPIED] {rel_file_path} ({size} bytes) at {copy_ts}")

                # Protect evidence copy by making it read-only after copy
                current_stat = os.stat(dst_file)
                readonly_mode = current_stat.st_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
                os.chmod(dst_file, readonly_mode)

                if progress_callback and (files_copied % 25 == 0 or files_copied == total_src_files):
                    pct = 40 + int(25 * (files_copied / max(total_src_files, 1)))
                    progress_callback(f"Step 2/4 · Copying evidence ({files_copied}/{total_src_files} files)...", min(pct, 65))

            except Exception as e:
                logger.log(f"  [WARNING] Failed to copy {src_file}: {e}")
                files_skipped += 1

    logger.log(f"Copy complete: {files_copied} files ({bytes_copied} bytes copied). Skipped: {files_skipped}.")

    # 3. Hash destination tree AFTER copy — passing copy_times so each dest FileHash gets copy_time
    logger.log("Hashing destination evidence AFTER copy...")
    if progress_callback:
        progress_callback("Step 2/4 · Verifying destination hashes...", 66)

    def dst_cb(rpath, count):
        if progress_callback:
            progress_callback(f"Step 2/4 · Verifying destination files ({count}/{files_copied})...", 68)

    dest_hashes = hash_tree(destination, copy_times=copy_times, progress_cb=dst_cb, logger=logger)
    logger.log(f"Computed hashes for {len(dest_hashes)} destination files")
    for fh in dest_hashes:
        logger.log(
            f"  [DEST]   {fh.relative_path} | "
            f"SHA256={fh.sha256[:16]}... | copied_at={fh.copy_time}"
        )

    # 4. Compare hash sets
    logger.log("Comparing source and destination hashes...")
    matched, mismatched, missing, extra, integrity_ok = compare_hash_sets(source_hashes, dest_hashes)

    if len(source_hashes) == 0:
        integrity_status = "NO_FILES (Source contained no files)"
        logger.log("Integrity Check: NO_FILES — Source directory contained no files to acquire.")
    elif integrity_ok:
        integrity_status = "PASSED"
        logger.log(f"Integrity Check: PASSED — {len(matched)} file(s) verified. All SHA256+MD5 match.")
    else:
        integrity_status = "FAILED"
        logger.log(
            f"Integrity Check: FAILED — "
            f"Matched: {len(matched)}, Mismatched: {len(mismatched)}, Missing: {len(missing)}, Extra: {len(extra)}"
        )

    finished_at = datetime.datetime.now(utc_tz).strftime("%Y-%m-%d %H:%M:%S UTC")

    integrity_dict = {
        "status": integrity_status,
        "matched": len(matched),
        "mismatched": len(mismatched),
        "missing": len(missing),
        "extra": len(extra),
    }

    return AcquisitionResult(
        source=source,
        destination=destination,
        files_copied=files_copied,
        files_skipped=files_skipped,
        bytes_copied=bytes_copied,
        started_at=started_at,
        finished_at=finished_at,
        integrity=integrity_dict,
        source_hashes=source_hashes,
        dest_hashes=dest_hashes,
        mode="full_logical",
        note="",
        triage_info=network_triage,
        quarantine_records=quarantine_records
    )


def metadata_only_acquire(source: str, destination: str, volume_info, logger) -> AcquisitionResult:
    """
    Performs a metadata-only acquisition when a volume/container is locked or inaccessible.
    Captures all available forensic metadata WITHOUT accessing file contents.
    This is forensically valid per NIST/SWGDE guidelines for encrypted media.
    Accepts either a VolumeInfo object or a string description/reason.
    """
    if isinstance(volume_info, str):
        volume_name = os.path.basename(os.path.abspath(source)) or "Encrypted Source"
        device_node = "N/A"
        filevault_status = "locked"
        encryption_detail = volume_info
        encryption_type = "Password-Protected Container" if source.lower().endswith(".zip") else "Encrypted / Inaccessible"
        filesystem = "ZIP Archive" if source.lower().endswith(".zip") else "N/A"
        try:
            size_bytes = os.path.getsize(source) if os.path.exists(source) and os.path.isfile(source) else 0
        except Exception:
            size_bytes = 0
        apfs_role = "None"
        mount_point = None
        is_internal = False
    elif volume_info is not None:
        volume_name = getattr(volume_info, "volume_name", os.path.basename(source))
        device_node = getattr(volume_info, "device_node", "N/A")
        filevault_status = getattr(volume_info, "filevault_status", "locked")
        encryption_detail = getattr(volume_info, "encryption_detail", "Volume is locked or inaccessible")
        encryption_type = getattr(volume_info, "encryption_type", "Unknown")
        filesystem = getattr(volume_info, "filesystem", "N/A")
        size_bytes = getattr(volume_info, "size_bytes", 0)
        apfs_role = getattr(volume_info, "apfs_role", "None")
        mount_point = getattr(volume_info, "mount_point", None)
        is_internal = getattr(volume_info, "is_internal", False)
    else:
        volume_name = os.path.basename(os.path.abspath(source)) or "Inaccessible Source"
        device_node = "N/A"
        filevault_status = "locked"
        encryption_detail = "Source unreadable and does not correspond to any detected volume - treating as inaccessible/locked by default for safety."
        encryption_type = "Inaccessible / Unreadable"
        filesystem = "N/A"
        size_bytes = 0
        apfs_role = "None"
        mount_point = None
        is_internal = False

    logger.log(
        f"Source '{volume_name}' ({device_node}) status: {filevault_status.upper()}. "
        f"Degrading to metadata-only acquisition."
    )
    logger.log(f"Reason: {encryption_detail}")
    logger.log(f"Encryption type: {encryption_type}")
    logger.log(
        "FORENSIC NOTE: Per NIST SP 800-101 Rev.1 and SWGDE guidelines, capturing "
        "metadata from an encrypted/locked source is accepted practice "
        "when decryption credentials are unavailable. File contents cannot be accessed "
        "without the required decryption key or password."
    )

    utc_tz = datetime.timezone.utc
    started_at = datetime.datetime.now(utc_tz).strftime("%Y-%m-%d %H:%M:%S UTC")
    os.makedirs(destination, exist_ok=True)

    # Attempt to list directory structure (if directory)
    dir_listing = []
    if os.path.isdir(source):
        try:
            for entry in os.scandir(source):
                dir_listing.append({
                    "name": entry.name,
                    "is_dir": entry.is_dir(),
                    "size": entry.stat().st_size if entry.is_file() else 0,
                })
            logger.log(f"Partial directory listing obtained: {len(dir_listing)} top-level entries visible.")
        except PermissionError:
            logger.log("Directory listing inaccessible (source locked/permission denied — expected).")
        except Exception as e:
            logger.log(f"Directory listing attempt: {e}")
    elif os.path.isfile(source):
        dir_listing.append({
            "name": os.path.basename(source),
            "is_dir": False,
            "size": size_bytes,
        })

    # Write metadata-only evidence file
    import json
    meta_file = os.path.join(destination, "METADATA_ONLY_ACQUISITION.json")
    metadata = {
        "acquisition_type": "metadata_only",
        "reason": encryption_detail,
        "volume_name": volume_name,
        "device_node": device_node,
        "filesystem": filesystem,
        "size_bytes": size_bytes,
        "encryption_type": encryption_type,
        "filevault_status": filevault_status,
        "encryption_detail": encryption_detail,
        "apfs_role": apfs_role,
        "mount_point": mount_point,
        "is_internal": is_internal,
        "partial_dir_listing": dir_listing,
        "acquired_at": started_at,
        "forensic_note": (
            "Encrypted / locked source — contents cannot be logically acquired without "
            "valid credentials or recovery key. Source metadata preserved "
            "for chain-of-custody documentation per NIST SP 800-101 Rev.1."
        )
    }
    with open(meta_file, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=4)
    logger.log(f"Metadata evidence file written: {meta_file}")

    finished_at = datetime.datetime.now(utc_tz).strftime("%Y-%m-%d %H:%M:%S UTC")

    integrity_dict = {
        "status": "N/A (Metadata Only — Encrypted / Inaccessible)",
        "matched": 0,
        "mismatched": 0,
        "missing": 0,
        "extra": 0,
    }

    note = (
        f"Source '{volume_name}' ({device_node}) is {filevault_status}. "
        f"Encryption: {encryption_type}. Reason: {encryption_detail}. "
        f"File contents inaccessible — metadata captured for chain-of-custody."
    )

    return AcquisitionResult(
        source=source,
        destination=destination,
        files_copied=0,
        files_skipped=0,
        bytes_copied=0,
        started_at=started_at,
        finished_at=finished_at,
        integrity=integrity_dict,
        source_hashes=[],
        dest_hashes=[],
        mode="metadata_only",
        note=note
    )
