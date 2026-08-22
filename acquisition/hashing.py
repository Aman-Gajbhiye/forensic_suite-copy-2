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

def hash_file(path: str) -> Tuple[str, str]:
    """
    Computes SHA256 and MD5 hashes of a single file.
    Returns (sha256_hex, md5_hex).
    """
    sha256_hash = hashlib.sha256()
    md5_hash = hashlib.md5()
    
    # Read in chunks to handle large files efficiently
    with open(path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
            md5_hash.update(byte_block)
            
    return sha256_hash.hexdigest(), md5_hash.hexdigest()

def hash_tree(root: str) -> List[FileHash]:
    """
    Recursively hashes every file in the given directory tree.
    Returns a list of FileHash objects.
    """
    hashes = []
    
    # Walk the directory tree
    for dirpath, _, filenames in os.walk(root):
        for filename in filenames:
            full_path = os.path.join(dirpath, filename)
            # Calculate path relative to the root for consistent comparison
            rel_path = os.path.relpath(full_path, root)
            
            try:
                size_bytes = os.path.getsize(full_path)
                sha256_hex, md5_hex = hash_file(full_path)
                
                hashes.append(FileHash(
                    relative_path=rel_path,
                    size_bytes=size_bytes,
                    sha256=sha256_hex,
                    md5=md5_hex
                ))
            except Exception as e:
                # Handle cases where a file cannot be read (e.g., permissions)
                print(f"Error hashing {full_path}: {e}")
                
    # Sort for consistent ordering
    hashes.sort(key=lambda x: x.relative_path)
    return hashes

def compare_hash_sets(source_hashes: List[FileHash], dest_hashes: List[FileHash]) -> Tuple[List[FileHash], List[FileHash], List[FileHash], bool]:
    """
    Compares source and destination hash sets.
    Returns (matched, mismatched, missing_in_dest, integrity_ok).
    """
    matched = []
    mismatched = []
    missing = []
    
    # Build a lookup dictionary for destination hashes by relative path
    dest_dict = {h.relative_path: h for h in dest_hashes}
    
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
                
    integrity_ok = len(mismatched) == 0 and len(missing) == 0 and len(source_hashes) > 0
    
    return matched, mismatched, missing, integrity_ok
