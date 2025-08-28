#
# PII Leak Scanner v1.0
# Author: vedant
#
# Purpose: Quick-response script to triage potential PII in CSV data dumps.
# Reads a CSV, parses the 'data_json' column, and flags records with PII.
# Generates a redacted CSV for safe analysis.
#

import sys
import json
import re
import pandas as pd

# --- PII Signatures (Regex) ---
# Using raw strings (r'...') and word boundaries (\b) to avoid common false positives.

# Tier 1 - Direct hits. If we see these, it's definitely PII.
PHONE_RE = re.compile(r'\b\d{10}\b')
AADHAR_RE = re.compile(r'\b\d{4}\s?\d{4}\s?\d{4}\b') # Handles with or without spaces
PASSPORT_RE = re.compile(r'\b[A-Z]{1}[0-9]{7}\b')
UPI_RE = re.compile(r'\b[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}\b')

# Tier 2 - Becomes PII when combined. Need 2 or more of these in the same payload.
# NOTE: These are intentionally a bit loose to catch variations. Expect some noise.
EMAIL_RE = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
# Simple check for a multi-word name. Won't catch everything but covers the basics.
FULL_NAME_RE = re.compile(r'\b[A-Z][a-z]+(\s[A-Z][a-z]+){1,}\b')

# Keys that we need to check for combinatorial PII.
COMBO_KEYS = ['name', 'email', 'address', 'ip_address', 'device_id']

# --- Masking Functions ---

def mask_number(num_str):
    """Masks a number, leaving the last 4 digits visible."""
    return f"{'X'*(len(num_str)-4)}{num_str[-4:]}"

def mask_phone(phone_str):
    """Masks a phone number, leaving first and last 2 digits."""
    return f"{phone_str[:2]}{'X'*6}{phone_str[-2:]}"

def mask_text(text_str):
    """Simple masking for text fields like names/emails."""
    if not text_str or len(text_str) < 3:
        return "[REDACTED]"
    # Show first char, mask the middle, show last char.
    return f"{text_str[0]}{'X'*(len(text_str)-2)}{text_str[-1]}"

# --- Main Logic ---

def process_payload(json_data):
    """
    Scans a single JSON payload (as a dict) for PII and redacts it.

    Returns a tuple: (redacted_dict, has_pii_flag)
    """
    pii_found = False
    combo_hits = 0
    combo_keys_found = []
    
    # Make a copy so we're not messing with the original data during the loop
    redacted_payload = json_data.copy()

    for key, value in json_data.items():
        # Skip empty fields.
        if not value:
            continue
        
        # All regex needs a string to work with.
        val_str = str(value)

        # Step 1: Check for the easy, standalone stuff first.
        if key == 'phone' and PHONE_RE.search(val_str):
            redacted_payload[key] = mask_phone(val_str)
            pii_found = True
        elif key == 'aadhar' and AADHAR_RE.search(val_str):
            redacted_payload[key] = mask_number(val_str.replace(" ", ""))
            pii_found = True
        elif key in ['passport', 'upi_id']: # These are less common, simple redaction is fine.
            redacted_payload[key] = "[REDACTED]"
            pii_found = True

        # Step 2: Tally up the potential combinatorial PII hits.
        if key in COMBO_KEYS:
            # Add some basic validation to reduce false positives
            is_valid_combo = False
            if key == 'name' and FULL_NAME_RE.search(val_str): is_valid_combo = True
            elif key == 'email' and EMAIL_RE.search(val_str): is_valid_combo = True
            elif key in ['address', 'ip_address', 'device_id']: is_valid_combo = True # Assume these are valid if present
            
            if is_valid_combo:
                combo_hits += 1
                combo_keys_found.append(key)
    
    # Step 3: Now, decide if the combo PII makes this record a finding.
    if combo_hits >= 2:
        pii_found = True
        # Go back and redact the fields that triggered this.
        for key in combo_keys_found:
            redacted_payload[key] = mask_text(str(json_data[key]))

    return redacted_payload, pii_found


# --- Script Runner ---
if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Error: Missing input file.")
        print("Usage: python3 pii_scanner_v1.py <path_to_your_data.csv>")
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = 'redacted_output.csv' # Keep it simple.

    print(f"[INFO] Starting scan on {input_file}...")
    
    try:
        df = pd.read_csv(input_file)
    except FileNotFoundError:
        print(f"[ERROR] Cannot find file: {input_file}")
        sys.exit(1)

    results = []
    total_records = len(df)
    pii_count = 0

    # Iterate through the dataframe and process each row.
    for i, row in df.iterrows():
        # Simple progress indicator for the analyst.
        if (i + 1) % 50 == 0:
            print(f"[INFO] Processing record {i+1}/{total_records}...")

        record_id = row['record_id']
        
        try:
            # Load the json payload from the string.
            payload = json.loads(row['data_json'])
            
            # Run the scanner.
            redacted_data, has_pii = process_payload(payload)

            if has_pii:
                pii_count += 1

            results.append({
                'record_id': record_id,
                'redacted_data_json': json.dumps(redacted_data),
                'is_pii': has_pii
            })

        except (json.JSONDecodeError, TypeError):
            # If the JSON is broken, log it and add a placeholder row.
            # This ensures our output CSV has the same number of rows as the input.
            print(f"[WARN] Failed to parse JSON for record_id: {record_id}. Skipping.")
            results.append({
                'record_id': record_id,
                'redacted_data_json': row['data_json'], # Keep original broken data
                'is_pii': False
            })
            continue

    # Final step: write the results to a new CSV.
    print(f"[INFO] Scan complete. Found PII in {pii_count} out of {total_records} records.")
    
    output_df = pd.DataFrame(results)
    output_df.to_csv(output_file, index=False)

    print(f"[SUCCESS] Redacted output saved to {output_file}")