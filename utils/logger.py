import datetime
import sys
from typing import List

class AuditLogger:
    """
    AuditLogger class: every .log(message) call appends a UTC timestamped line 
    to a file AND prints it AND keeps it in memory (for embedding in the report) 
    — this is the chain-of-custody trail.
    """
    def __init__(self, filepath: str = None):
        self.filepath = filepath
        self.logs: List[str] = []

    def log(self, message: str):
        utc_tz = datetime.timezone.utc
        timestamp = datetime.datetime.now(utc_tz).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"
        log_entry = f"[{timestamp}] {message}"
        
        # Keep in memory
        self.logs.append(log_entry)
        
        # Print to stdout
        print(log_entry)
        
        # Append to file if a filepath is set
        if self.filepath:
            try:
                with open(self.filepath, "a") as f:
                    f.write(log_entry + "\n")
            except Exception as e:
                print(f"[!] Failed to write log to {self.filepath}: {e}", file=sys.stderr)

    def get_logs(self) -> List[str]:
        return self.logs
