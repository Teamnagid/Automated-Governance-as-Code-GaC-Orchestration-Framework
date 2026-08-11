# debug_opa.py
import json
import subprocess

# Test event
test_event = {"risk_score": 0.720, "is_after_hours": False}

# Write a simple test policy
test_policy = """
package governance.insider_threat

default action = "MONITOR"

action = "ISOLATE_ACCOUNT" {
    input.risk_score > 0.60
}
"""

with open("test_policy.rego", "w") as f:
    f.write(test_policy)

# Test OPA
cmd = [
    "opa", "eval",
    "--format", "raw",
    "--data", "test_policy.rego",
    "--stdin-input",
    "data.governance.insider_threat"
]

process = subprocess.Popen(
    cmd,
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True
)
stdout, stderr = process.communicate(input=json.dumps(test_event))

print("STDOUT:", stdout)
print("STDERR:", stderr)