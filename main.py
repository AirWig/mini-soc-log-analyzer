
import json
from datetime import datetime, timedelta


def load_logs(file_path):
    with open(file_path, "r") as file:
        log_lines = file.readlines()

    return log_lines


def analyze_logs(log_lines):
    failed_login_count = 0
    successful_login_count = 0
    all_ips = []
    failed_login_ips = []
    failed_login_events = []

    for line in log_lines:
        log_event = json.loads(line)
        event_type = log_event["event"]

        # Failed logins
        if event_type == "failed_login":
            failed_login_count += 1
            failed_login_ips.append(log_event["ip"])
            failed_login_events.append(log_event)

            event_timestamp = datetime.fromisoformat(log_event["timestamp"])

        # Successful logins
        elif event_type == "successful_login":
            successful_login_count += 1

        # Collect all IP addresses
        all_ips.append(log_event["ip"])

    return failed_login_count, successful_login_count, all_ips, failed_login_ips, failed_login_events


def detect_brute_force(failed_login_events):
    failed_logins_by_ip = {}

    for failed_event in failed_login_events:
        source_ip = failed_event["ip"]

        if source_ip in failed_logins_by_ip:
            failed_logins_by_ip[source_ip].append(failed_event["timestamp"])
        else:
            failed_logins_by_ip[source_ip] = [failed_event["timestamp"]]

    alerts = []

    for source_ip in failed_logins_by_ip:
        timestamps = failed_logins_by_ip[source_ip]
        alert_detected = False

        timestamps_list = []
        for timestamps_check in timestamps:
            timestamps_list.append(datetime.fromisoformat(timestamps_check))

        for delta in timestamps_list:
            time_delta = timedelta(minutes=5)
            licznik = 0
            window_start = delta - time_delta

            for sprawdzanie_licznika in timestamps_list:
                if delta >= sprawdzanie_licznika >= window_start:
                    licznik += 1

            if licznik >= 5:
                alert_detected = True

            if alert_detected == True:
                alerts.append({
                    "ip": source_ip,
                    "alert": "HIGH"
                })
                break

    return alerts


# Configuration
log_file_path = "data/auth.log"

# Read and analyze log file
log_lines = load_logs(log_file_path)

failed_login_count, successful_login_count, all_ips, failed_login_ips, failed_login_events = analyze_logs(log_lines)


# IP statistics
for source_ip in set(all_ips):
    login_count = all_ips.count(source_ip)
    # print(f"IP: {source_ip} - occurrences: {login_count}")


# Failed login statistics and alerts
for source_ip in set(failed_login_ips):
    login_count = failed_login_ips.count(source_ip)
    # print(f"IP: {source_ip} - failed logins: {login_count}")

    # Alert level
    if login_count >= 5:
        # print("High alert")
        pass
    elif login_count >= 3:
        # print("Medium alert")
        pass
    else:
        # print("Normal")
        pass


# Brute force detection
alerts = detect_brute_force(failed_login_events)

for alert in alerts:
    print(f"HIGH ALERT ip: {alert['ip']}")


# Summary
# print(failed_login_ips)
# print(f"Number of failed logins: {failed_login_count}")
# print(f"Number of successful logins: {successful_login_count}")
def podsumowanie():
    log_lines = load_logs(log_file_path)
    failed_login_count, successful_login_count, all_ips, failed_login_ips, failed_login_events = analyze_logs(log_lines)
    alerts = detect_brute_force(failed_login_events)
    return failed_login_count, successful_login_count, alerts