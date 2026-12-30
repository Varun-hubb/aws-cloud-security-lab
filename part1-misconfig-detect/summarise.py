"""Summarise a Prowler CSV: totals, plus the FAIL findings on this lab's resources.

Usage: python3 summarise.py <prowler.csv> <label>
Writes results-<label>.md (safe to commit: the account ID is masked).
"""
import csv
import re
import sys
from collections import Counter

csv_path, label = sys.argv[1], sys.argv[2]
LAB_MARKERS = ("lab-data-", "lab-web-sg", "lab-app-role", "lab-app-policy")

with open(csv_path, newline="", encoding="utf-8") as f:
    sample = f.read(4096)
    f.seek(0)
    delimiter = ";" if sample.count(";") > sample.count(",") else ","
    rows = list(csv.DictReader(f, delimiter=delimiter))

if not rows:
    sys.exit("The CSV has no rows.")

headers = rows[0].keys()


def find_col(*names):
    for name in names:
        for h in headers:
            if h.strip().upper() == name:
                return h
    return None


status_col = find_col("STATUS")
check_col = find_col("CHECK_ID")
severity_col = find_col("SEVERITY")
resource_cols = [h for h in headers if "RESOURCE" in h.upper()]

totals = Counter(r[status_col] for r in rows)


def is_lab(row):
    text = " ".join(str(row.get(c, "")) for c in resource_cols)
    return any(m in text for m in LAB_MARKERS)


lab_fails = [r for r in rows if r[status_col] == "FAIL" and is_lab(r)]


def mask(text):
    return re.sub(r"\b\d{12}\b", "<account-id>", text)


lines = [
    f"# Prowler results: {label}",
    "",
    "Services scanned: S3, IAM, EC2 (region ap-south-1)",
    "",
    "| Status | Count (whole account) |",
    "|---|---|",
]
for status in ("PASS", "FAIL", "MANUAL"):
    lines.append(f"| {status} | {totals.get(status, 0)} |")
lines += [
    "",
    f"**FAIL findings on this lab's resources: {len(lab_fails)}**",
    "",
    "| Check | Severity | Resource |",
    "|---|---|---|",
]
seen = set()
for r in sorted(lab_fails, key=lambda x: x.get(check_col, "")):
    resource = ""
    for c in resource_cols:
        value = str(r.get(c, ""))
        if any(m in value for m in LAB_MARKERS):
            resource = value
            break
    key = (r.get(check_col), resource)
    if key in seen:
        continue
    seen.add(key)
    sev = r.get(severity_col, "") if severity_col else ""
    lines.append(f"| {r.get(check_col, '')} | {sev} | {mask(resource)} |")

out = f"results-{label}.md"
with open(out, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

print("\n".join(lines))
print(f"\nSaved {out}")
