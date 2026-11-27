
import json
from datetime import datetime

# Configuration
log_file_path = "data/auth.log"

# Counters and lists
failed_login_count = 0
successful_login_count = 0
all_ips = []
failed_login_ips = []
failed_login_events = []

# Read log file
with open(log_file_path, "r") as file:
    log_lines = file.readlines()

    # Process log events
    for line in log_lines:
        log_event = json.loads(line)
        event_type = log_event["event"]

        # Failed logins
        if event_type == "failed_login":
            print("Login event detected.")
            failed_login_count += 1
            failed_login_ips.append(log_event["ip"])
            failed_login_events.append(log_event)

            event_timestamp = datetime.fromisoformat(log_event["timestamp"])
            print(f"Timestamp: {event_timestamp}")

        # Successful logins
        elif event_type == "successful_login":
            print("Successful login event detected.")
            successful_login_count += 1

        # Collect all IP addresses
        all_ips.append(log_event["ip"])


# IP statistics
for source_ip in set(all_ips):
    login_count = all_ips.count(source_ip)
    print(f"IP: {source_ip} - occurrences: {login_count}")


# Failed login statistics and alerts
for source_ip in set(failed_login_ips):
    login_count = failed_login_ips.count(source_ip)
    print(f"IP: {source_ip} - failed logins: {login_count}")

    # Alert level
    if login_count >= 5:
        print("High alert")
    elif login_count >= 3:
        print("Medium alert")
    else:
        print("Normal")


# Time analysis (all failed login events)
first_failed_login = datetime.fromisoformat(
    failed_login_events[0]["timestamp"]
)
last_failed_login = datetime.fromisoformat(
    failed_login_events[-1]["timestamp"]
)

print(first_failed_login, last_failed_login)

time_difference = last_failed_login - first_failed_login
print(time_difference)


# Group failed logins by IP
failed_logins_by_ip = {}

for failed_event in failed_login_events:
    source_ip = failed_event["ip"]

    if source_ip in failed_logins_by_ip:
        failed_logins_by_ip[source_ip].append(failed_event["timestamp"])
    else:
        failed_logins_by_ip[source_ip] = [failed_event["timestamp"]]


# Display grouped timestamps
for source_ip in failed_logins_by_ip:
    print(source_ip, failed_logins_by_ip[source_ip])


# Summary
print(failed_login_ips)
print(f"Number of failed logins: {failed_login_count}")
print(f"Number of successful logins: {successful_login_count}")
