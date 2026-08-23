import os
import subprocess
import shutil
import tarfile
import tempfile

def wrap_in_e01(source_folder: str, dest_folder: str, basename: str, logger) -> dict:
    """
    Checks if ewfacquire is available. If yes, tars the source folder and wraps it 
    into an E01 file in the destination folder. If not, returns a skipped status.
    Must not crash if ewfacquire is missing.
    """
    logger.log("Checking for libewf/ewfacquire...")
    
    ewfacquire_path = shutil.which("ewfacquire")
    
    if not ewfacquire_path:
        logger.log("ewfacquire not found on PATH. Skipping E01 wrapping.")
        return {
            "status": "skipped",
            "reason": "libewf not installed",
            "output_file": None
        }
        
    logger.log(f"Found ewfacquire at {ewfacquire_path}. Starting E01 wrap...")
    
    e01_output_base = os.path.join(dest_folder, basename)
    
    try:
        # Create a temporary tar file
        fd, temp_tar_path = tempfile.mkstemp(suffix=".tar")
        os.close(fd)
        
        logger.log(f"Creating intermediate tarball at {temp_tar_path}...")
        with tarfile.open(temp_tar_path, "w") as tar:
            tar.add(source_folder, arcname=os.path.basename(source_folder))
            
        logger.log(f"Running ewfacquire on tarball...")
        # -u = unattended, -t = target, -f = format (default is encase6), -q = quiet
        cmd = [
            ewfacquire_path,
            "-u",
            "-t", e01_output_base,
            "-c", "fast",
            temp_tar_path
        ]
        
        result = subprocess.run(cmd, capture_output=True, text=True)
        
        # Clean up the intermediate tarball
        try:
            os.remove(temp_tar_path)
            logger.log("Removed intermediate tarball.")
        except OSError as e:
            logger.log(f"Warning: Failed to remove intermediate tarball at {temp_tar_path}: {e}")
            
        if result.returncode == 0:
            logger.log("E01 wrapping completed successfully.")
            return {
                "status": "success",
                "reason": "Successfully created E01 container",
                "output_file": f"{e01_output_base}.E01" # ewfacquire appends .E01
            }
        else:
            logger.log(f"ewfacquire failed with code {result.returncode}. Output: {result.stderr}")
            return {
                "status": "failed",
                "reason": f"ewfacquire exited with {result.returncode}",
                "output_file": None
            }
            
    except Exception as e:
        logger.log(f"Exception during E01 wrapping: {e}")
        return {
            "status": "error",
            "reason": str(e),
            "output_file": None
        }
