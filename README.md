# macOS Forensic Acquisition Suite (ForensIQ)

A digital forensics and chain-of-custody acquisition tool tailored for Apple Silicon (M1/M2/M3) Macs with FileVault & APFS encryption.

---

## Overview & Forensic Architecture

On modern Apple Silicon Macs, the internal SSD is protected by inline hardware AES-256 encryption tied to the Secure Enclave processor. When FileVault 2 is active, an additional APFS software encryption layer is applied. Because traditional raw bit-for-bit disk imaging (e.g. `dd` or raw block dumps) yields unreadable ciphertext or is blocked by system architecture, forensic practitioners rely on **logical acquisition** of unlocked volumes combined with cryptographic hashing and metadata verification (per NIST SP 800-101 Rev.1 and SWGDE standards).

This suite provides:
1. **Hardware & Volume Detection**: Live detection of APFS container structures, FileVault states (Unlocked, Locked, Clear), and hardware encryption details via `diskutil` and `system_profiler`.
2. **Logical Acquisition Engine**: Pre-copy and post-copy SHA-256 and MD5 cryptographic hashing with timestamp preservation.
3. **Password-Protected Container Decryption & Acquisition**: Genuine multi-outcome acquisition for encrypted containers (`.zip`), supporting unlocked full extraction and locked metadata capture.
4. **Source Volume Match Resolution**: Automatic resolution of source paths to APFS volume mount points, embedding volume attributes and FileVault states directly into generated reports.
5. **Standardized Reporting & Packaging**: Interactive HTML reports, JSON manifests, and optional E01 forensic wrapping via `libewf`.

---

## Project Structure

```
forensic_suite/
├── app.py                          # Streamlit GUI application (interactive demo)
├── main.py                         # Unified CLI entry point
├── packages.txt                    # System package dependencies (ewf-tools for E01)
├── requirements.txt                # Python dependencies (streamlit, jinja2)
├── create_locked_demo.sh           # Generator for encrypted demo container
├── sample_evidence_encrypted.zip   # Password-protected evidence container
├── sample_evidence/                # Sample unencrypted evidence directory
├── .gitignore                      # Git exclusion rules (secrets, output, pycache)
├── .streamlit/
│   ├── config.toml                 # Dark terminal green UI styling tokens
│   └── secrets.toml                # Local demo credentials (gitignored)
├── detection/
│   └── disk_detector.py            # Volume enumeration & APFS/FileVault inspector
├── acquisition/
│   ├── hashing.py                  # SHA-256/MD5 hashing engine with timestamps
│   ├── logical_acquire.py          # Metadata-preserving logical acquisition & fallback
│   └── e01_wrapper.py              # Optional E01 container packaging (libewf)
├── reporting/
│   ├── report_generator.py         # Generates HTML, JSON report, & hash manifest
│   └── templates/
│       └── report_template.html    # Forensic report template with volume matching
└── utils/
    └── logger.py                   # Timestamped audit logger (chain of custody)
```

---

## Installation & Setup

1. **Clone & Set Up Virtual Environment:**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

2. **Configure Secrets for Local Run:**
   Create `.streamlit/secrets.toml` (this file is gitignored):
   ```toml
   [demo_credentials]
   admin = "forensic2026"
   investigator = "chainofcustody"
   lead = "apple2026"
   ```

3. **Generate Demo Evidence:**
   Run the setup script to create the encrypted demo archive `sample_evidence_encrypted.zip` (Password: `DemoPass123!`):
   ```bash
   bash create_locked_demo.sh
   ```
   *(Use `bash create_locked_demo.sh --reset` to force recreate fresh test files).*

4. *(Optional) Install `libewf` for E01 wrapping locally:*
   ```bash
   brew install libewf
   ```

---

## Streamlit Community Cloud Deployment Guide

To deploy this application to **Streamlit Community Cloud** (free tier):

### Step 1: Push Repository to GitHub
Ensure the codebase is pushed to your GitHub repository on branch `main` (clean of test artifacts, with `.streamlit/secrets.toml` gitignored).

### Step 2: Create App on Streamlit Cloud
1. Navigate to **[https://share.streamlit.io](https://share.streamlit.io)** and sign in with GitHub.
2. Click **New app**.
3. Select your repository, set branch to `main`, and set **Main file path** to `app.py`.

### Step 3: Configure Cloud Secrets
In the Streamlit Cloud app deployment dashboard (or via **Settings → Secrets** from the app menu):
Paste the following TOML configuration into the secrets editor and click **Save**:

```toml
[demo_credentials]
admin = "forensic2026"
investigator = "chainofcustody"
lead = "apple2026"
```

### Step 4: System Dependencies (E01 Support)
The repository includes `packages.txt` specifying `ewf-tools`. Streamlit Cloud automatically installs `ewf-tools` via `apt-get` during container build, enabling true `.E01` container creation in the cloud. If package installation is bypassed on any cloud tier, E01 wrapping gracefully degrades to a skipped status without crashing.

### Step 5: Hosted Mock Mode
Because Streamlit Community Cloud runs on a Linux host without macOS disk-management tools (`diskutil`, `fdesetup`), the suite automatically runs in **Mock Mode** on the cloud:
- Hardware, APFS volumes, and FileVault states are simulated with full fidelity.
- All acquisition pipelines, multi-algorithm hashing (SHA-256 + MD5), encrypted container decryption, and chain-of-custody reports execute live.
- To run live hardware detection against real Apple Silicon disks, clone the repository and run locally on a Mac.

---

## Usage Guide

### 1. Interactive Streamlit Web UI

Launch the UI:
```bash
streamlit run app.py
```

> **Terminal / Hacker-Green Visual Theme**: The UI is styled in a high-contrast dark green terminal monospace aesthetic inspired by forensic analyst consoles.

#### ⚡ Authentication Gate & Demo Credentials
The Streamlit application features an access gate to simulate investigator authentication for hackathon demonstrations:

| Investigator / Role | Identifier | Password / Code |
| :--- | :--- | :--- |
| **System Admin** | `admin` | `forensic2026` |
| **Lead Investigator** | `investigator` | `chainofcustody` |
| **Forensic Lead** | `lead` | `apple2026` |

- **Detect Tab**: Click **Run Detection Scan** to inspect internal and external disks, APFS volume roles, and FileVault states.
- **Acquire Tab**: Toggle between **📁 Standard Folder / Volume** and **🔒 Encrypted Container (.zip)**. Input destination, optional password, and click run.
- **Report Tab**: View live preview and download generated `acquisition_report.html`, `acquisition_report.json`, and `hash_manifest.json`.

---

### 2. Command-Line Interface (CLI)

#### A. System & Volume Detection
```bash
# Live scan on macOS
python3 main.py detect

# Mock mode (for Linux / CI / demonstrations)
python3 main.py detect --mock --dest ./output
```

#### B. Standard Logical Acquisition
```bash
python3 main.py acquire \
    --source sample_evidence/ \
    --case CASE-001 \
    --investigator "Agent Smith" \
    --dest ./output
```

#### C. Encrypted Container Acquisition (`acquire-encrypted`)
The suite supports genuine container decryption and forensic fallback across three distinct outcomes:

- **Outcome 1: No Password Provided (Metadata-Only Fallback)**
  Captures container-level metadata without crashing:
  ```bash
  python3 main.py acquire-encrypted \
      --source sample_evidence_encrypted.zip \
      --case DEMO-NO-PASS \
      --investigator "Agent Smith" \
      --dest ./output
  ```

- **Outcome 2: Incorrect Password (Safe Fallback)**
  Catches decryption failure and records metadata with audit trail note:
  ```bash
  python3 main.py acquire-encrypted \
      --source sample_evidence_encrypted.zip \
      --case DEMO-WRONG-PASS \
      --investigator "Agent Smith" \
      --dest ./output \
      --password "IncorrectPassword999"
  ```

- **Outcome 3: Correct Password (Full Logical Extraction & Hash Verification)**
  Unlocks container (`DemoPass123!`), extracts evidence, computes pre/post SHA-256 & MD5 hashes, and validates integrity:
  ```bash
  python3 main.py acquire-encrypted \
      --source sample_evidence_encrypted.zip \
      --case DEMO-CORRECT-PASS \
      --investigator "Agent Smith" \
      --dest ./output \
      --password "DemoPass123!"
  ```

#### D. E01 Image Wrapping
```bash
python3 main.py wrap-e01 \
    --source ./output/CASE-001/acquired_data \
    --dest ./output/CASE-001/e01_image
```

---

## Key Forensic Features

### 1. Granular Timestamps in Hash Manifest
The hash engine (`acquisition/hashing.py`) records precise evidentiary timestamps:
- `original_mtime`: Modification time of the original source file.
- `original_ctime`: Creation / metadata status change time of the source file.
- `copy_time`: Exact UTC ISO-8601 timestamp when the acquired copy was written to destination media.

### 2. Source Volume Match in Reports
Every generated HTML report (`acquisition_report.html`) and JSON document includes a structured **Source Volume Match** section:
- **Matched Volume**: Displays volume name, APFS device node (`diskXsY`), mount point, APFS role (Data, System, Preboot, etc.), and FileVault encryption state.
- **Standalone/Unmatched Target**: If the target path does not resolve to an isolated APFS volume (e.g. standalone folder or file container), an informative amber status is displayed and preserved in the chain-of-custody report.

### 3. Graceful Fallback (Zero Hard Crashes)
Unreadable paths or locked volumes automatically trigger forensic metadata acquisition per NIST guidelines (`METADATA_ONLY_ACQUISITION.json`) rather than ungracefully exiting or corrupting evidence.

