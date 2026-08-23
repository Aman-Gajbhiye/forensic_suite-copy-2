import argparse
import sys
import os
import json
import zipfile
from dataclasses import asdict

from detection.disk_detector import DiskDetector, match_volume_for_path
from acquisition.logical_acquire import logical_copy, metadata_only_acquire
from acquisition.e01_wrapper import wrap_in_e01
from reporting.report_generator import generate_report
from utils.logger import AuditLogger

def run_detect(args):
    detector = DiskDetector(mode="mock" if args.mock else "live")
    sys_info = detector.get_system_info()
    volumes = detector.get_volumes()
    
    output = {
        "system_info": asdict(sys_info),
        "volumes": [asdict(v) for v in volumes]
    }
    
    print(json.dumps(output, indent=4))
    
    if args.dest:
        os.makedirs(args.dest, exist_ok=True)
        with open(os.path.join(args.dest, "detection.json"), "w") as f:
            json.dump(output, f, indent=4)
        print(f"Detection saved to {args.dest}/detection.json")

def run_acquire(args):
    # Ensure source exists
    if not os.path.exists(args.source):
        print(f"Error: Source {args.source} does not exist.")
        sys.exit(1)
        
    case_dir = os.path.join(args.dest, args.case)
    os.makedirs(case_dir, exist_ok=True)
    
    # Initialize logger
    log_path = os.path.join(case_dir, "audit_log.txt")
    logger = AuditLogger(filepath=log_path)
    logger.log(f"Starting acquisition for Case: {args.case}, Investigator: {args.investigator}")
    
    # 1. Detection Phase
    logger.log("Running system detection...")
    detector = DiskDetector(mode="mock" if args.mock else "live")
    sys_info = detector.get_system_info()
    volumes = detector.get_volumes()
    
    # 2. Acquisition Phase
    acquired_data_dir = os.path.join(case_dir, "acquired_data")
    
    matched_volume = match_volume_for_path(volumes, args.source)
    if matched_volume:
        logger.log(f"Source matched to volume: {matched_volume.volume_name} ({matched_volume.device_node})")
    else:
        logger.log(f"Warning: Source {args.source} did not match any detected volume.")
        
    try:
        if matched_volume and matched_volume.filevault_status == "locked":
            acquisition_result = metadata_only_acquire(args.source, acquired_data_dir, matched_volume, logger)
        elif not os.access(args.source, os.R_OK):
            if matched_volume:
                logger.log("Source is not readable. Attempting metadata-only acquisition as fallback.")
                acquisition_result = metadata_only_acquire(args.source, acquired_data_dir, matched_volume, logger)
            else:
                logger.log("Warning: Source unreadable and does not correspond to any detected volume - treating as inaccessible/locked by default for safety.")
                acquisition_result = metadata_only_acquire(
                    args.source,
                    acquired_data_dir,
                    "Source unreadable and does not correspond to any detected volume - treating as inaccessible/locked by default for safety.",
                    logger
                )
        else:
            acquisition_result = logical_copy(args.source, acquired_data_dir, logger)
    except Exception as e:
        logger.log(f"Acquisition failed: {e}")
        sys.exit(1)
        
    # 3. E01 Wrapping (Optional)
    e01_status = {"status": "skipped", "reason": "Not requested", "output_file": None}
    if args.e01:
        e01_status = wrap_in_e01(acquired_data_dir, case_dir, args.case, logger)
        
    # 4. Reporting Phase
    logger.log("Generating reports...")
    report_paths = generate_report(
        case_id=args.case,
        investigator=args.investigator,
        dest_dir=case_dir,
        sys_info=sys_info,
        volumes=volumes,
        acquisition=acquisition_result,
        e01_status=e01_status,
        audit_log=logger.get_logs(),
        matched_volume=asdict(matched_volume) if matched_volume else None
    )
    
    logger.log(f"Reports generated: {report_paths}")
    logger.log("Acquisition pipeline completed.")

def run_acquire_encrypted(args):
    # Ensure source container exists
    if not os.path.exists(args.source):
        print(f"Error: Source container {args.source} does not exist.")
        sys.exit(1)
        
    case_dir = os.path.join(args.dest, args.case)
    os.makedirs(case_dir, exist_ok=True)
    
    # Initialize logger
    log_path = os.path.join(case_dir, "audit_log.txt")
    logger = AuditLogger(filepath=log_path)
    logger.log(f"Starting encrypted container acquisition for Case: {args.case}, Investigator: {args.investigator}")
    logger.log(f"Target container: {args.source}")
    
    # 1. Detection Phase
    logger.log("Running system detection...")
    detector = DiskDetector(mode="mock" if args.mock else "live")
    sys_info = detector.get_system_info()
    volumes = detector.get_volumes()
    
    matched_volume = match_volume_for_path(volumes, args.source)
    if matched_volume:
        logger.log(f"Source container matched to volume: {matched_volume.volume_name} ({matched_volume.device_node})")
    else:
        logger.log(f"Source container {args.source} treated as standalone file archive.")
        
    # 2. Acquisition Phase
    acquired_data_dir = os.path.join(case_dir, "acquired_data")
    
    if not args.password:
        logger.log("No password supplied for encrypted container. Degrading to metadata-only acquisition.")
        acquisition_result = metadata_only_acquire(
            args.source,
            acquired_data_dir,
            "Encrypted container - no password supplied. Content cannot be read without the correct key.",
            logger
        )
    else:
        staging_dir = os.path.join(case_dir, "_decrypt_staging")
        os.makedirs(staging_dir, exist_ok=True)
        try:
            with zipfile.ZipFile(args.source, 'r') as zf:
                zf.extractall(staging_dir, pwd=args.password.encode('utf-8'))
            
            # Check staging folder content
            extracted_items = [f for f in os.listdir(staging_dir) if not f.startswith('.')]
            if not extracted_items:
                raise RuntimeError("Staging directory is empty after extraction.")
                
            logger.log("Container unlocked successfully.")
            acquisition_result = logical_copy(staging_dir, acquired_data_dir, logger)
        except (RuntimeError, zipfile.BadZipFile, Exception) as e:
            logger.log(f"Extraction / decryption failed: {e}. Falling back to metadata-only acquisition.")
            acquisition_result = metadata_only_acquire(
                args.source,
                acquired_data_dir,
                "Incorrect password supplied.",
                logger
            )
            
    # 3. E01 Wrapping (Optional)
    e01_status = {"status": "skipped", "reason": "Not requested", "output_file": None}
    if args.e01:
        e01_status = wrap_in_e01(acquired_data_dir, case_dir, args.case, logger)
        
    # 4. Reporting Phase
    logger.log("Generating reports...")
    report_paths = generate_report(
        case_id=args.case,
        investigator=args.investigator,
        dest_dir=case_dir,
        sys_info=sys_info,
        volumes=volumes,
        acquisition=acquisition_result,
        e01_status=e01_status,
        audit_log=logger.get_logs(),
        matched_volume=asdict(matched_volume) if matched_volume else None
    )
    
    logger.log(f"Reports generated: {report_paths}")
    logger.log("Encrypted acquisition pipeline completed.")

def run_wrap_e01(args):
    if not os.path.exists(args.source):
        print(f"Error: Source {args.source} does not exist.")
        sys.exit(1)
        
    os.makedirs(args.dest, exist_ok=True)
    logger = AuditLogger()
    basename = os.path.basename(os.path.abspath(args.source))
    wrap_in_e01(args.source, args.dest, basename, logger)

def main():
    parser = argparse.ArgumentParser(description="macOS Forensic Acquisition Suite")
    subparsers = parser.add_subparsers(dest="command", required=True)
    
    # detect
    p_detect = subparsers.add_parser("detect", help="Detect system info and volumes")
    p_detect.add_argument("--dest", help="Directory to save JSON output", default=None)
    p_detect.add_argument("--mock", action="store_true", help="Run in mock mode")
    
    # acquire
    p_acquire = subparsers.add_parser("acquire", help="Run full acquisition pipeline")
    p_acquire.add_argument("--source", required=True, help="Source directory to acquire")
    p_acquire.add_argument("--case", required=True, help="Case ID")
    p_acquire.add_argument("--investigator", required=True, help="Investigator name")
    p_acquire.add_argument("--dest", required=True, help="Output destination folder")
    p_acquire.add_argument("--mock", action="store_true", help="Run detection in mock mode")
    p_acquire.add_argument("--e01", action="store_true", help="Wrap output in E01 container")
    
    # acquire-encrypted
    p_enc = subparsers.add_parser("acquire-encrypted", help="Acquire from password-protected encrypted container (.zip)")
    p_enc.add_argument("--source", required=True, help="Path to encrypted container (.zip)")
    p_enc.add_argument("--case", required=True, help="Case ID")
    p_enc.add_argument("--investigator", required=True, help="Investigator name")
    p_enc.add_argument("--dest", required=True, help="Output destination folder")
    p_enc.add_argument("--password", help="Password for container decryption", default=None)
    p_enc.add_argument("--mock", action="store_true", help="Run detection in mock mode")
    p_enc.add_argument("--e01", action="store_true", help="Wrap output in E01 container")
    
    # wrap-e01
    p_wrap = subparsers.add_parser("wrap-e01", help="Wrap existing folder in E01")
    p_wrap.add_argument("--source", required=True, help="Folder to wrap")
    p_wrap.add_argument("--dest", required=True, help="Destination directory for E01")
    
    args = parser.parse_args()
    
    if args.command == "detect":
        run_detect(args)
    elif args.command == "acquire":
        run_acquire(args)
    elif args.command == "acquire-encrypted":
        run_acquire_encrypted(args)
    elif args.command == "wrap-e01":
        run_wrap_e01(args)

if __name__ == "__main__":
    main()

