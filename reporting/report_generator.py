import os
import json
import datetime
from jinja2 import Environment, FileSystemLoader
from dataclasses import asdict
from typing import List, Optional, Union, Dict, Any

from detection.disk_detector import SystemInfo, VolumeInfo
from acquisition.logical_acquire import AcquisitionResult

def generate_report(
    case_id: str,
    investigator: str,
    dest_dir: str,
    sys_info: SystemInfo,
    volumes: List[VolumeInfo],
    acquisition: AcquisitionResult,
    e01_status: dict,
    audit_log: List[str],
    matched_volume: Optional[Union[dict, VolumeInfo]] = None
) -> dict:
    """
    Generates HTML, JSON report, and JSON hash manifest in the dest_dir.
    Returns a dict with paths to the generated files.
    """
    utc_tz = datetime.timezone.utc
    timestamp = datetime.datetime.now(utc_tz).strftime("%Y-%m-%d %H:%M:%S UTC")
    
    # Ensure destination directory exists
    os.makedirs(dest_dir, exist_ok=True)
    
    # 1. Setup Jinja2 environment
    current_dir = os.path.dirname(os.path.abspath(__file__))
    template_dir = os.path.join(current_dir, "templates")
    env = Environment(loader=FileSystemLoader(template_dir))
    template = env.get_template("report_template.html")
    
    # Format matched_volume if provided
    matched_vol_dict = None
    if matched_volume is not None:
        if hasattr(matched_volume, "__dataclass_fields__"):
            matched_vol_dict = asdict(matched_volume)
        elif isinstance(matched_volume, dict):
            matched_vol_dict = matched_volume
    
    # 2. Prepare data dictionary for rendering
    # Convert dataclasses to dicts for JSON serialization
    report_data = {
        "case_id": case_id,
        "investigator": investigator,
        "timestamp": timestamp,
        "sys_info": asdict(sys_info),
        "volumes": [asdict(v) for v in volumes],
        "matched_volume": matched_vol_dict,
        "acquisition": asdict(acquisition),
        "e01_status": e01_status,
        "audit_log": audit_log
    }
    
    # 3. Render and save HTML
    html_output = template.render(**report_data)
    html_path = os.path.join(dest_dir, "acquisition_report.html")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_output)
        
    # 4. Save full JSON report
    json_path = os.path.join(dest_dir, "acquisition_report.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=4)
        
    # 5. Save standalone hash manifest
    manifest_path = os.path.join(dest_dir, "hash_manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump([asdict(h) for h in acquisition.dest_hashes], f, indent=4)
        
    return {
        "html_report": html_path,
        "json_report": json_path,
        "hash_manifest": manifest_path
    }
