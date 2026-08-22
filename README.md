# macOS Forensic Acquisition Suite

A digital forensics tool for Apple Silicon Macs with FileVault/APFS encryption.

## Problem Being Solved

On Apple Silicon Macs, the internal SSD is cryptographically bound to the Secure Enclave. Because of this, traditional raw bit-for-bit device imaging (e.g., using `dd` on the entire block device) of an unlocked-but-encrypted internal disk is no longer feasible the way it was on older Intel Macs with traditional hard drives. 

This tool addresses that real constraint by performing a **logical acquisition**. It acquires data at the file level while preserving critical metadata, hashing the evidence, and optionally wrapping it in a standard E01 forensic container. This methodology mirrors how real commercial forensic tools (like Cellebrite and Magnet AXIOM) handle modern Apple Silicon constraints.

## Architecture

```
forensic_suite/
├── app.py                          # Streamlit GUI entry point (primary demo)
├── main.py                         # CLI entry point (fallback / scriptable)
├── requirements.txt
├── README.md                       # Setup, usage, architecture explanation
├── detection/
│   └── disk_detector.py            # Volume enumeration + FileVault status
├── acquisition/
│   ├── hashing.py                  # SHA256/MD5 hashing engine
│   ├── logical_acquire.py          # Metadata-preserving copy engine
│   └── e01_wrapper.py              # Optional E01 packaging via libewf
├── reporting/
│   ├── report_generator.py         # Renders HTML + JSON report
│   └── templates/
│       └── report_template.html
├── utils/
│   └── logger.py                   # Audit trail logger (timestamped)
└── sample_evidence/                # Fake demo evidence folder
```

## Forensic Soundness Notes

- **Read-only Source Guarantee:** The acquisition engine explicitly confirms the source is readable and never opens it for writing.
- **Pre/Post Hashing:** Evidence is hashed (SHA256 and MD5) before the logical copy and after the copy to guarantee data integrity.
- **FileVault Status:** Encryption states are captured during the detection phase and logged at acquisition time.
- **Audit Trail:** Every action performed by the tool is timestamped and logged, providing a full chain-of-custody record embedded in the final HTML report.

## Setup

1. (Optional) Create a virtual environment:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```
2. Install the dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. (Optional) Install `libewf` via Homebrew for E01 wrapping support:
   ```bash
   brew install libewf
   ```

## Usage

### Streamlit GUI (Primary Demo)
Run the Streamlit application for the interactive demo:
```bash
streamlit run app.py
```
This will open a browser window with Tabs for Detect, Acquire, and Report.

### CLI (Fallback/Scriptable)
You can also use the CLI:

**Detection**
```bash
python3 main.py detect --mock
```

**Acquisition**
```bash
python3 main.py acquire --source sample_evidence --case DEMO-001 --investigator "Test User" --dest ./output --mock
```

**E01 Wrapping**
```bash
python3 main.py wrap-e01 --source ./output --dest ./e01_output
```
