import streamlit as st
import os
import time
import platform
import streamlit.components.v1 as components

from detection.disk_detector import DiskDetector
from acquisition.logical_acquire import logical_copy
from acquisition.e01_wrapper import wrap_in_e01
from reporting.report_generator import generate_report
from utils.logger import AuditLogger

st.set_page_config(page_title="macOS Forensic Acquisition Suite", layout="wide")

def main():
    st.title("macOS Forensic Acquisition Suite")
    st.markdown("Digital forensics tool for Apple Silicon Macs with FileVault/APFS encryption (Logical Acquisition)")

    # Sidebar inputs
    st.sidebar.header("Case Configuration")
    case_id = st.sidebar.text_input("Case ID", value="DEMO-001")
    investigator = st.sidebar.text_input("Investigator Name", value="Test User")
    
    default_mock = platform.system() != "Darwin"
    mock_mode = st.sidebar.checkbox("Run in Mock Mode", value=default_mock, 
                                   help="Simulates macOS environment for demoing on other OSes.")
    
    source_path = st.sidebar.text_input("Source Path", value="sample_evidence/")
    e01_enabled = st.sidebar.checkbox("Wrap in E01 (Requires libewf)", value=False)
    
    dest_path = st.sidebar.text_input("Destination Path", value="./output")

    tab_detect, tab_acquire, tab_report = st.tabs(["1. Detect", "2. Acquire", "3. Report"])

    # --- TAB 1: DETECT ---
    with tab_detect:
        st.header("System & Volume Detection")
        if st.button("Run Detection"):
            with st.spinner("Detecting system information and volumes..."):
                detector = DiskDetector(mode="mock" if mock_mode else "live")
                sys_info = detector.get_system_info()
                volumes = detector.get_volumes()
                
                # Store in session state
                st.session_state.sys_info = sys_info
                st.session_state.volumes = volumes
                st.session_state.detection_run = True

        if st.session_state.get("detection_run", False):
            sys_info = st.session_state.sys_info
            st.subheader("System Information")
            cols = st.columns(5)
            cols[0].metric("Hostname", sys_info.hostname)
            cols[1].metric("Model", sys_info.model)
            cols[2].metric("Chip", sys_info.chip)
            cols[3].metric("macOS", sys_info.macos_version)
            cols[4].metric("Mode", sys_info.mode.upper())
            
            st.subheader("Volumes")
            for vol in st.session_state.volumes:
                with st.expander(f"{vol.volume_name} ({vol.device_node})"):
                    vcols = st.columns(4)
                    vcols[0].write(f"**Filesystem:** {vol.filesystem}")
                    vcols[1].write(f"**Size:** {vol.size_bytes / (1024**3):.2f} GB")
                    vcols[2].write(f"**Mount:** {vol.mount_point or 'Not mounted'}")
                    
                    # Colored badge for FileVault status
                    fv_status = vol.filevault_status
                    color = "green" if fv_status in ["unlocked", "not_encrypted"] else "orange" if fv_status == "locked" else "red"
                    vcols[3].markdown(f"**Encryption:** <span style='color:{color}; font-weight:bold;'>{vol.encryption_detail}</span>", unsafe_allow_html=True)

    # --- TAB 2: ACQUIRE ---
    with tab_acquire:
        st.header("Forensic Acquisition")
        
        if st.button("Run Full Pipeline (Detect -> Acquire -> Report)", type="primary"):
            if not os.path.exists(source_path):
                st.error(f"Source path '{source_path}' does not exist.")
            else:
                case_dir = os.path.join(dest_path, case_id)
                os.makedirs(case_dir, exist_ok=True)
                
                # Live logger
                log_path = os.path.join(case_dir, "audit_log.txt")
                logger = AuditLogger(filepath=log_path)
                
                log_container = st.empty()
                progress_bar = st.progress(0)
                
                def update_log_ui():
                    logs = "\n".join(logger.get_logs())
                    log_container.text_area("Audit Log", value=logs, height=300, key=str(time.time()))
                
                try:
                    # 1. Detection
                    logger.log("--- STARTING ACQUISITION PIPELINE ---")
                    progress_bar.progress(10)
                    detector = DiskDetector(mode="mock" if mock_mode else "live")
                    sys_info = detector.get_system_info()
                    volumes = detector.get_volumes()
                    update_log_ui()
                    
                    # 2. Acquisition
                    progress_bar.progress(30)
                    acquired_data_dir = os.path.join(case_dir, "acquired_data")
                    
                    # Instead of blocking entirely, we let logical_copy run 
                    # Note: for large directories, this will block the UI until complete.
                    # In a real app we might use threading, but for hackathon this is fine.
                    acquisition_result = logical_copy(source_path, acquired_data_dir, logger)
                    update_log_ui()
                    
                    # 3. E01 Wrap
                    progress_bar.progress(70)
                    e01_status = {"status": "skipped", "reason": "Not requested", "output_file": None}
                    if e01_enabled:
                        e01_status = wrap_in_e01(acquired_data_dir, case_dir, case_id, logger)
                    update_log_ui()
                    
                    # 4. Report Generation
                    progress_bar.progress(90)
                    report_paths = generate_report(
                        case_id=case_id,
                        investigator=investigator,
                        dest_dir=case_dir,
                        sys_info=sys_info,
                        volumes=volumes,
                        acquisition=acquisition_result,
                        e01_status=e01_status,
                        audit_log=logger.get_logs()
                    )
                    
                    progress_bar.progress(100)
                    logger.log("--- PIPELINE COMPLETED SUCCESSFULLY ---")
                    update_log_ui()
                    
                    st.session_state.report_paths = report_paths
                    st.session_state.acquisition_result = acquisition_result
                    
                    # Show integrity banner
                    if acquisition_result.integrity["status"] == "PASSED":
                        st.success("Integrity Check: PASSED. Hashes match.")
                    else:
                        st.error("Integrity Check: FAILED. Hashes mismatch.")
                        
                except Exception as e:
                    st.error(f"Pipeline failed: {e}")
                    logger.log(f"ERROR: {e}")
                    update_log_ui()

    # --- TAB 3: REPORT ---
    with tab_report:
        st.header("Acquisition Report")
        
        if st.session_state.get("report_paths"):
            paths = st.session_state.report_paths
            
            html_path = paths["html_report"]
            json_path = paths["json_report"]
            manifest_path = paths["hash_manifest"]
            
            # Downloads
            col1, col2, col3 = st.columns(3)
            with open(html_path, "r", encoding="utf-8") as f:
                html_data = f.read()
                col1.download_button("Download HTML Report", html_data, file_name="acquisition_report.html", mime="text/html")
                
            with open(json_path, "r", encoding="utf-8") as f:
                col2.download_button("Download JSON Report", f.read(), file_name="acquisition_report.json", mime="application/json")
                
            with open(manifest_path, "r", encoding="utf-8") as f:
                col3.download_button("Download Hash Manifest", f.read(), file_name="hash_manifest.json", mime="application/json")
                
            st.markdown("---")
            st.subheader("Report Preview")
            components.html(html_data, height=800, scrolling=True)
        else:
            st.info("Run the acquisition pipeline in Tab 2 to generate a report.")

if __name__ == "__main__":
    main()
