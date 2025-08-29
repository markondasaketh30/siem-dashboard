# SIEM Dashboard with Splunk/ELK

## Overview
This project collects system logs from Windows and Linux endpoints, centralizes them in **Splunk/ELK**, and builds dashboards to monitor security events such as failed logins, privilege escalation, and process execution. Enables correlation of security events across systems to improve incident response.

## Folder Structure
- `configs/` : Splunk or ELK configuration files
- `dashboards/` : Exported dashboards and visualizations
- `scripts/` : Log parsing and automation scripts
- `results/` : Sample output or alert files (ignored)
- `docs/` : Project documentation

## How to Use
1. Deploy Splunk/ELK instance.
2. Import sample dashboards from `dashboards/`.
3. Place automation scripts in `scripts/`.
4. Use `configs/` for saved searches, alerts, and inputs.
5. Output alerts appear in `results/`.
