import hashlib
import os
from dataclasses import dataclass
from typing import List, Tuple

@dataclass
class FileHash:
    relative_path: str
    size_bytes: int
    sha256: str
    md5: str
    original_mtime: str
    original_ctime: str
    hash_time: str
    copy_time: str | None = None

def hash_file(path: str) -> Tuple[str, str, str, str, str]:
    """
    Computes SHA256 and MD5 hashes of a single file, and extracts timestamps.
    Returns (sha256_hex, md5_hex, mtime_iso, ctime_iso, hash_time_iso).
    """
    sha256_hash = hashlib.sha256()
    md5_hash = hashlib.md5()
    
    # Read in 64KB chunks to handle files efficiently
    with open(path, "rb") as f:
        for byte_block in iter(lambda: f.read(65536), b""):
            sha256_hash.update(byte_block)
            md5_hash.update(byte_block)
            
    import datetime
    utc_tz = datetime.timezone.utc
    
    hash_time = datetime.datetime.now(utc_tz).strftime("%Y-%m-%d %H:%M:%S UTC")
    stat_info = os.stat(path)
    mtime = datetime.datetime.fromtimestamp(stat_info.st_mtime, tz=utc_tz).strftime("%Y-%m-%d %H:%M:%S UTC")
    ctime = datetime.datetime.fromtimestamp(stat_info.st_ctime, tz=utc_tz).strftime("%Y-%m-%d %H:%M:%S UTC")
            
    return sha256_hash.hexdigest(), md5_hash.hexdigest(), mtime, ctime, hash_time

def hash_tree(root: str, copy_times: dict = None, progress_cb = None, exclude_paths: list = None, logger = None) -> List[FileHash]:
    """
    Recursively hashes every file in the given directory tree.
    Optionally accepts copy_times to populate the copy_time field.
    Excludes any paths in exclude_paths to prevent self-recursive loops.
    Returns a list of FileHash objects.
    """
    if copy_times is None:
        copy_times = {}
    hashes = []
    
    abs_root = os.path.abspath(root)
    abs_excludes = [os.path.abspath(p) for p in (exclude_paths or []) if p]

    # Walk the directory tree (topdown allows modifying dirnames in-place)
    for dirpath, dirnames, filenames in os.walk(root, topdown=True):
        abs_dp = os.path.abspath(dirpath)
        
        # Prune excluded directories
        if abs_excludes:
            dirnames[:] = [
                d for d in dirnames
                if not any(
                    os.path.abspath(os.path.join(dirpath, d)) == ex or
                    os.path.abspath(os.path.join(dirpath, d)).startswith(ex + os.sep)
                    for ex in abs_excludes if ex != abs_root
                )
            ]

        for filename in filenames:
            full_path = os.path.join(dirpath, filename)
            abs_fp = os.path.abspath(full_path)
            
            if abs_excludes and any(abs_fp == ex or abs_fp.startswith(ex + os.sep) for ex in abs_excludes if ex != abs_root):
                continue

            # Calculate path relative to the root for consistent comparison
            rel_path = os.path.relpath(full_path, root)
            
            try:
                size_bytes = os.path.getsize(full_path)
                sha256_hex, md5_hex, mtime, ctime, htime = hash_file(full_path)
                copy_time = copy_times.get(rel_path)
                
                hashes.append(FileHash(
                    relative_path=rel_path,
                    size_bytes=size_bytes,
                    sha256=sha256_hex,
                    md5=md5_hex,
                    original_mtime=mtime,
                    original_ctime=ctime,
                    hash_time=htime,
                    copy_time=copy_time
                ))
                if progress_cb and len(hashes) % 25 == 0:
                    progress_cb(rel_path, len(hashes))
            except Exception as e:
                if logger:
                    logger.log(f"  [ERROR] Failed to read/hash file {full_path}: {e}")
                
    # Sort for consistent ordering
    hashes.sort(key=lambda x: x.relative_path)
    return hashes

def compare_hash_sets(source_hashes: List[FileHash], dest_hashes: List[FileHash]) -> Tuple[List[FileHash], List[FileHash], List[FileHash], List[FileHash], bool]:
    """
    Compares source and destination hash sets.
    Returns (matched, mismatched, missing_in_dest, extra_in_dest, integrity_ok).
    """
    matched = []
    mismatched = []
    missing = []
    extra = []
    
    # Build a lookup dictionary for destination hashes by relative path
    dest_dict = {h.relative_path: h for h in dest_hashes}
    src_dict = {h.relative_path: h for h in source_hashes}
    
    for src in source_hashes:
        if src.relative_path not in dest_dict:
            missing.append(src)
        else:
            dst = dest_dict[src.relative_path]
            # Compare sizes and hashes
            if src.size_bytes == dst.size_bytes and src.sha256 == dst.sha256 and src.md5 == dst.md5:
                matched.append(src)
            else:
                mismatched.append(src)
                
    for dst in dest_hashes:
        if dst.relative_path not in src_dict:
            extra.append(dst)
            
    integrity_ok = len(mismatched) == 0 and len(missing) == 0 and len(extra) == 0 and len(source_hashes) > 0
    
    return matched, mismatched, missing, extra, integrity_ok
