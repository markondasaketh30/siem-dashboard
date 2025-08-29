import json

with open("../results/sample_logs.json") as f:
    logs = json.load(f)


failed_logins = [e for e in logs if e["event_type"] == "failed_login"]
print(f"Failed logins: {len(failed_logins)}")
