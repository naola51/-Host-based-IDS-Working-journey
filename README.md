# -Host-based-IDS-Working-journey
Host-based Intrusion Detection Systems (HIDS) work by deploying software agents on individual hosts (like servers or workstations) to monitor system activities, file changes, and log events for suspicious patterns.

It watches system logs, auth logs, and optionally device service logs (like MQTT, HTTP, or sensor daemons), to detect:

-unauthorized logins,
-repeated failed SSH or console attempts,
-unexpected network or process activity,
-sudden configuration changes.



#!/bin/bash
#
# iot_hids_log_monitor.sh
# Host-Based IDS log analyzer for IoT devices
#
# Exit immedately if any command returnes a non-zero status
set -o pipefail

# CONFIGURATION
DEVICE_NAME=$(hostname)
LOGS=("/var/log/syslog" "/var/log/messages" "/var/log/auth.log")
# (date +%Y%m%d_%H%M%S) defines custom format for the date and time
REPORT="/tmp/iot_hids_report_$(date +%Y%m%d_%H%M%S).log"
FAILED_THRESHOLD=5   # suspicious IP if >5 failed attempts
RECENT_LINES=500     # how many recent lines to scan
SUSPICIOUS_CMDS="wget|curl|nc|bash -i|base64 -d|chmod 777|telnet"
#To send attempts via email
ALERT_EMAIL=""

# creates repot file and writes headers metadata
echo "======== IoT Host-Based IDS Report ========" > "$REPORT"
echo "Device: $DEVICE_NAME" >> "$REPORT"
echo "Generated: $(date)" >> "$REPORT"
echo "===========================================" >> "$REPORT"
echo "" >> "$REPORT"

# check-failed-login
check_failed_logins() {
  echo "[1] Failed login attempts:" >> "$REPORT"
  grep -E "Failed password|authentication failure|invalid user" "${LOGS[@]}" 2>/dev/null \
    | tail -n "$RECENT_LINES" >> "$REPORT"  echo "None found" >> "$REPORT"

  echo "" >> "$REPORT"
  echo "Top offending IPs:" >> "$REPORT"
  #  this '([0-9]{1,3}\.){3}[0-9]{1,3}' pulls IPV4 addresses from the same logs
  grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' "${LOGS[@]}" 2>/dev/null \
    | sort | uniq -c | sort -nr | awk -v t="$FAILED_THRESHOLD" '$1>=t' >> "$REPORT"
  echo "" >> "$REPORT"
}

# check root activity
# look for sudo/su usage and direct root session
check_root_activity() {
  echo "[2] Root or privileged command usage:" >> "$REPORT"
  grep -Ei "sudo|su:|session opened for user root" "${LOGS[@]}" 2>/dev/null \
    | tail -n "$RECENT_LINES" >> "$REPORT"  echo "No root commands detected" >> "$REPORT"
  echo "" >> "$REPORT"
}

# check user creation and modification 
check_system_changes() {
  echo "[3] System or configuration changes:" >> "$REPORT"
  grep -Ei "useradd|passwd|usermod|groupadd|systemctl|service|reboot" "${LOGS[@]}" 2>/dev/null \
    | tail -n "$RECENT_LINES" >> "$REPORT"  echo "No config changes" >> "$REPORT"
  echo "" >> "$REPORT"
}

# check connection-related entries
check_network_events() {
  echo "[4] Network-related events:" >> "$REPORT"
  grep -Ei "connection from|Accepted|Disconnected|Deny|drop|iptables" "${LOGS[@]}" 2>/dev/null \
    | tail -n "$RECENT_LINES" >> "$REPORT"  echo "No network logs found" >> "$REPORT"
  echo "" >> "$REPORT"
}

# Detect common attacker behavior 
check_suspicious_cmds() {
  echo "[5] Suspicious commands (possible malware activity):" >> "$REPORT"
  grep -E "$SUSPICIOUS_CMDS" "${LOGS[@]}" 2>/dev/null \
    | tail -n "$RECENT_LINES" >> "$REPORT" || echo "No suspicious command patterns detected" >> "$REPORT"
  echo "" >> "$REPORT"
}

# run checks
check_failed_logins
check_root_activity
check_system_changes
check_network_events
check_suspicious_cmds

# final report
echo "Report generated: $REPORT"
cat "$REPORT"

# send via email 
if [ -n "$ALERT_EMAIL" ]; then
  mail -s "IoT HIDS Alert on $DEVICE_NAME" "$ALERT_EMAIL" < "$REPORT"
fi



The script scans recent system logs for suspicious signs (failed logins, sudo/su usage, config changes, suspicious commands), captures a short process snapshot and device health info, writes a human-readable report to /tmp, and can optionally email it


