
import subprocess
import json
import platform
import re
from datetime import datetime
from pathlib import Path

PROJECT_NAME = "SentinelAuth"
VERSION = "1.3.0"

BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
REPORT_DIR.mkdir(exist_ok=True)

print("\n====================================")
print(" SENTINELAUTH SECURITY AUDIT")
print("====================================\n")

print("Running automated security tests...\n")

result = subprocess.run(
    [
        "python",
        "-m",
        "pytest",
        "backend/test_security.py",
        "-v",
        "--tb=short"
    ],
    cwd=BASE_DIR,
    capture_output=True,
    text=True
)

output = result.stdout + "\n" + result.stderr
print(output)

# Parse pytest summary reliably
summary = re.search(
    r"(\d+) passed"
    r"(?:,\s*(\d+) failed)?"
    r"(?:,\s*(\d+) error)?",
    output
)

passed = int(summary.group(1)) if summary else 0
failed = int(summary.group(2) or 0) if summary else 0
errors = int(summary.group(3) or 0) if summary else 0

status = "PASS" if result.returncode == 0 else "FAIL"

report = {
    "project": PROJECT_NAME,
    "version": VERSION,
    "audit_date": datetime.now().isoformat(),
    "system": platform.platform(),
    "python_version": platform.python_version(),
    "test_status": status,
    "passed_tests": passed,
    "failed_tests": failed,
    "errors": errors,
    "total_tests": passed + failed + errors,
    "security_features": [
        "Argon2 password hashing",
        "JWT authentication",
        "Token expiration validation",
        "TOTP multi-factor authentication",
        "MFA challenge token separation",
        "Persistent brute-force protection",
        "15-minute login lockout",
        "Security event logging",
        "Protected API endpoints"
    ]
}

json_file = REPORT_DIR / "security_audit.json"

with open(json_file, "w") as file:
    json.dump(report, file, indent=4)

md_file = REPORT_DIR / "security_audit.md"

with open(md_file, "w") as file:
    file.write("# SentinelAuth Security Audit Report\n\n")
    file.write(f"**Version:** {VERSION}\n\n")
    file.write(f"**Audit Date:** {report['audit_date']}\n\n")
    file.write(f"**Status:** {status}\n\n")
    file.write("## Automated Test Results\n\n")
    file.write(f"- Total Tests: {report['total_tests']}\n")
    file.write(f"- Passed: {passed}\n")
    file.write(f"- Failed: {failed}\n")
    file.write(f"- Errors: {errors}\n\n")
    file.write("## Security Features\n\n")

    for feature in report["security_features"]:
        file.write(f"- {feature}\n")

    file.write("\n## Environment\n\n")
    file.write(f"- Operating System: {platform.platform()}\n")
    file.write(f"- Python Version: {platform.python_version()}\n")

print("\n====================================")
print(" SECURITY AUDIT COMPLETED")
print("====================================")
print(f"Status: {status}")
print(f"Total Tests: {passed + failed + errors}")
print(f"Passed: {passed}")
print(f"Failed: {failed}")
print(f"Errors: {errors}")
print(f"JSON Report: {json_file}")
print(f"Markdown Report: {md_file}")
print("====================================\n")
