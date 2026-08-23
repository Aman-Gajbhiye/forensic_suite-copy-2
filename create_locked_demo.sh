#!/bin/bash
set -e

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_ZIP="$DIR/sample_evidence_encrypted.zip"
TEMP_DIR="$DIR/.temp_locked_evidence"
PASSWORD="DemoPass123!"

RESET=false
if [ "$1" == "--reset" ] || [ "$1" == "-r" ]; then
    RESET=true
fi

if [ "$RESET" = true ] && [ -f "$TARGET_ZIP" ]; then
    echo "[-] Removing existing encrypted demo container: $TARGET_ZIP"
    rm -f "$TARGET_ZIP"
fi

if [ -f "$TARGET_ZIP" ] && [ "$RESET" = false ]; then
    echo "[✓] $TARGET_ZIP already exists. Use --reset to rebuild."
else
    echo "[+] Creating sample sensitive evidence files..."
    rm -rf "$TEMP_DIR"
    mkdir -p "$TEMP_DIR"

    cat << 'EOF' > "$TEMP_DIR/financial_audit_q1_2026.txt"
CONFIDENTIAL FINANCIAL AUDIT RECORD
Case Reference: SEC-2026-X88
Date: 2026-02-14
Classification: RESTRICTED // INTERNAL FORENSICS ONLY

Account Number: 4829-1092-4481-9920
Beneficiary: Apex Global Holdings Ltd. (Cayman Islands)
Transfer Amount: $4,850,000.00 USD
Routing Transit: 021000021
Transaction Hash: 7b8f9e1a2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6a7b8c9d0e1f2a3b

Notes: Offshore wire clearance unauthorized by board. Direct match with suspect ledger.
EOF

    cat << 'EOF' > "$TEMP_DIR/executive_chat_export.txt"
=== ENCRYPTED MESSAGING EXPORT (Signal v7.2) ===
Participants: [Suspect] J. Mercer, [Contact] Unknown-04
Export Date: 2026-02-18T08:12:00Z

[08:12:04] J. Mercer: "The server logs on the M1 staging Mac have been cleared."
[08:12:45] Unknown-04: "Did you remove the backup image from external storage?"
[08:13:20] J. Mercer: "Encrypted it in the zip container with the password DemoPass123! and locked the APFS partition."
[08:14:02] Unknown-04: "Understood. The recovery keys are deleted from iCloud Keychain."
EOF

    cat << 'EOF' > "$TEMP_DIR/auth_credentials.json"
{
  "environment": "production-aws-us-east-1",
  "api_access_key": "AKIAIOSFODNN7EXAMPLE",
  "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  "ssh_staging_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleFingerprintForForensics2026",
  "master_db_endpoint": "postgres://admin:ConfidentialPass99@db-prod.internal:5432/finance_core"
}
EOF

    echo "[+] Compressing evidence into password-protected container..."
    cd "$TEMP_DIR"
    zip -q -r -P "$PASSWORD" "$TARGET_ZIP" *
    cd "$DIR"
    rm -rf "$TEMP_DIR"
    echo "[✓] Encrypted container created: sample_evidence_encrypted.zip"
fi

echo ""
echo "================================================================================"
echo "  🔒 ENCRYPTED CONTAINER DEMO READY"
echo "================================================================================"
echo "  Container: sample_evidence_encrypted.zip"
echo "  Password:  $PASSWORD"
echo ""
echo "  Demo Commands (3-Outcome Workflow):"
echo ""
echo "  1. NO PASSWORD (Metadata-only fallback, zero crash):"
echo "     python3 main.py acquire-encrypted --source sample_evidence_encrypted.zip \\"
echo "         --case DEMO-NO-PASS --investigator \"Forensic Lead\" --dest ./output"
echo ""
echo "  2. WRONG PASSWORD (Metadata-only fallback, zero crash):"
echo "     python3 main.py acquire-encrypted --source sample_evidence_encrypted.zip \\"
echo "         --case DEMO-BAD-PASS --investigator \"Forensic Lead\" --dest ./output \\"
echo "         --password \"WrongPassword123\""
echo ""
echo "  3. CORRECT PASSWORD (Full logical acquisition & SHA-256 integrity verified):"
echo "     python3 main.py acquire-encrypted --source sample_evidence_encrypted.zip \\"
echo "         --case DEMO-CORRECT --investigator \"Forensic Lead\" --dest ./output \\"
echo "         --password \"$PASSWORD\""
echo "================================================================================"
