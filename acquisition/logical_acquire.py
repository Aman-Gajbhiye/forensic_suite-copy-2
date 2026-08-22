import os
import shutil
import stat
import datetime
from dataclasses import dataclass
from typing import Dict, List, Any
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

def logical_copy(source: str, destination: str, logger) -> AcquisitionResult:
    """
    Performs a logical, metadata-preserving copy of a directory tree.
    Hashes source before and destination after, comparing the two.
    """
    logger.log(f"Starting logical acquisition from {source} to {destination}")
    started_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    
    if not os.path.exists(source):
        logger.log(f"ERROR: Source path {source} does not exist")
        raise FileNotFoundError(f"Source path {source} does not exist")
        
    if not os.access(source, os.R_OK):
        logger.log(f"ERROR: Source path {source} is not readable")
        raise PermissionError(f"Source path {source} is not readable")
        
    # 1. Hash source tree BEFORE copy
    logger.log("Hashing source evidence BEFORE copy...")
    source_hashes = hash_tree(source)
    logger.log(f"Computed hashes for {len(source_hashes)} source files")
    
    # Create destination directory
    os.makedirs(destination, exist_ok=True)
    
    # 2. Copy files preserving metadata
    logger.log("Initiating metadata-preserving copy...")
    files_copied = 0
    files_skipped = 0
    bytes_copied = 0
    
    for dirpath, _, filenames in os.walk(source):
        # Determine relative path from source root
        rel_dir = os.path.relpath(dirpath, source)
        dest_dir = os.path.join(destination, rel_dir) if rel_dir != "." else destination
        
        # Ensure destination directory structure exists
        os.makedirs(dest_dir, exist_ok=True)
        
        for filename in filenames:
            src_file = os.path.join(dirpath, filename)
            dst_file = os.path.join(dest_dir, filename)
            
            try:
                # Copy file content and metadata (timestamps, permissions if possible)
                shutil.copy2(src_file, dst_file)
                size = os.path.getsize(src_file)
                bytes_copied += size
                files_copied += 1
                
                # Protect evidence copy by making it read-only
                # We do this after copying to ensure it can't be accidentally modified
                current_stat = os.stat(dst_file)
                # Remove write permissions for owner, group, and others
                readonly_mode = current_stat.st_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
                os.chmod(dst_file, readonly_mode)
                
            except Exception as e:
                logger.log(f"Warning: Failed to copy {src_file}: {e}")
                files_skipped += 1
                
    logger.log(f"Copied {files_copied} files ({bytes_copied} bytes). Skipped {files_skipped} files.")
    
    # 3. Hash destination tree AFTER copy
    logger.log("Hashing destination evidence AFTER copy...")
    dest_hashes = hash_tree(destination)
    logger.log(f"Computed hashes for {len(dest_hashes)} destination files")
    
    # 4. Compare hash sets
    logger.log("Comparing source and destination hashes...")
    matched, mismatched, missing, integrity_ok = compare_hash_sets(source_hashes, dest_hashes)
    
    if integrity_ok:
        logger.log("Integrity Check: PASSED. All files copied and verified successfully.")
    else:
        logger.log(f"Integrity Check: FAILED. Mismatched: {len(mismatched)}, Missing: {len(missing)}")
        
    finished_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    
    integrity_dict = {
        "status": "PASSED" if integrity_ok else "FAILED",
        "matched": len(matched),
        "mismatched": len(mismatched),
        "missing": len(missing)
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
        dest_hashes=dest_hashes
    )
