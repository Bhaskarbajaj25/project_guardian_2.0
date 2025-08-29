import csv
import json
import re
import sys

# -------------------------
# Regex Patterns for PII
# -------------------------
PII_PATTERNS = {
    "phone": re.compile(r"\b\d{10}\b"),
    "aadhar": re.compile(r"\b\d{12}\b"),
    "passport": re.compile(r"\b[A-Z][0-9]{7}\b"),
    "upi_id": re.compile(r"\b[\w.\-]+@[a-zA-Z]{2,}\b"),
    "email": re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"),
    "ip_address": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
}

# -------------------------
# Helper: Redact values
# -------------------------
def mask_value(key, value):
    if not value:
        return value
    if key == "phone":
        return value[:2] + "XXXXXX" + value[-2:]
    elif key == "aadhar":
        return value[:4] + "XXXXXXXX" + value[-4:]
    elif key == "passport":
        return value[0] + "XXXXXXX"
    elif key == "upi_id":
        return value[:2] + "XXXX@" + value.split("@")[-1]
    elif key == "email":
        parts = value.split("@")
        if len(parts[0]) > 2:
            return parts[0][:2] + "XXX@" + parts[1]
        else:
            return "X@" + parts[1]
    elif key == "ip_address":
        return "XXX.XXX.XXX.XXX"
    elif key == "name":
        parts = value.split(" ")
        return " ".join([p[0] + "XXX" for p in parts])
    return "[REDACTED_PII]"

# -------------------------
# Detect & Redact PII
# -------------------------
def detect_pii(data_json):
    is_pii = False
    try:
        data = json.loads(data_json)
    except json.JSONDecodeError:
        return data_json, False  # return unchanged if not valid JSON

    for key, value in data.items():
        if value is None:
            continue
        val_str = str(value)

        # Standalone PII (direct matches)
        if key in ["phone", "aadhar", "passport", "upi_id"]:
            if PII_PATTERNS[key].search(val_str):
                data[key] = mask_value(key, val_str)
                is_pii = True

        # Emails / IP addresses (pattern-based)
        elif key in ["email", "ip_address"]:
            if PII_PATTERNS[key].search(val_str):
                data[key] = mask_value(key, val_str)
                is_pii = True

        # Name redaction only if full name
        elif key == "name":
            if len(val_str.split(" ")) >= 2:
                data[key] = mask_value(key, val_str)
                is_pii = True

        # Address / combinatorial PII
        elif key in ["address"]:
            data[key] = "[REDACTED_PII]"
            is_pii = True

    return json.dumps(data), is_pii

# -------------------------
# Main
# -------------------------
def main():
    if len(sys.argv) < 2:
        print("Usage: python3 detector_full_Bhaskar_Bajaj.py <input_file.csv>")
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = "redacted_output_Bhaskar_Bajaj.csv"

    with open(input_file, newline="", encoding="utf-8") as infile, \
         open(output_file, "w", newline="", encoding="utf-8") as outfile:

        reader = csv.DictReader(infile)
        fieldnames = ["record_id", "redacted_data_json", "is_pii"]
        writer = csv.DictWriter(outfile, fieldnames=fieldnames)
        writer.writeheader()

        # Detect the right JSON column
        json_column = None
        for candidate in ["Data_json", "data_json"]:
            if candidate in reader.fieldnames:
                json_column = candidate
                break

        if not json_column:
            raise KeyError(f"❌ Could not find Data_json column. Found: {reader.fieldnames}")

        # Process each row
        for row in reader:
            redacted_json, is_pii = detect_pii(row[json_column])
            writer.writerow({
                "record_id": row["record_id"],
                "redacted_data_json": redacted_json,
                "is_pii": str(is_pii),
            })

    print(f"✅ Output written to {output_file}")

# -------------------------
if __name__ == "__main__":
    main()
