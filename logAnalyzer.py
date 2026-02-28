import re
import argparse
import csv
from collections import defaultdict
from datetime import datetime, timedelta

LOG_PATTERN = re.compile(
    r"^(\w+\s+\d+\s+\d+:\d+:\d+).*Failed password.*from (\d+\.\d+\.\d+\.\d+)"
)


def parse_arguments():
    parser = argparse.ArgumentParser(description="SSH Brute Force Log Analyzer")
    parser.add_argument("-f", "--file", required=True, help="Path to log file")
    parser.add_argument("-t", "--threshold", type=int, default=5,
                        help="Number of failed attempts to trigger alert")
    parser.add_argument("-w", "--window", type=int, default=300,
                        help="Time window in seconds")
    parser.add_argument("-o", "--output", default="report.csv",
                        help="Output CSV report file")
    return parser.parse_args()


def parse_log(file_path):
    failed_attempts = defaultdict(list)

    with open(file_path, "r") as file:
        for line in file:
            match = LOG_PATTERN.search(line)
            if match:
                timestamp_str, ip = match.groups()
                timestamp = datetime.strptime(
                    f"{timestamp_str} {datetime.now().year}",
                    "%b %d %H:%M:%S %Y"
                )
                failed_attempts[ip].append(timestamp)

    return failed_attempts


def detect_bruteforce(failed_attempts, threshold, window_seconds):
    suspicious = []

    for ip, timestamps in failed_attempts.items():
        timestamps.sort()
        for i in range(len(timestamps)):
            count = 1
            start_time = timestamps[i]

            for j in range(i + 1, len(timestamps)):
                if timestamps[j] - start_time <= timedelta(seconds=window_seconds):
                    count += 1
                else:
                    break

            if count >= threshold:
                suspicious.append({
                    "ip": ip,
                    "attempts": count,
                    "first_attempt": start_time,
                    "last_attempt": timestamps[i + count - 1]
                })
                break

    return suspicious


def generate_console_report(suspicious):
    print("\n=== Security Report ===\n")

    if not suspicious:
        print("No brute-force activity detected.")
        return

    for entry in suspicious:
        print(f"IP: {entry['ip']}")
        print(f"Failed Attempts: {entry['attempts']}")
        print(f"First Attempt: {entry['first_attempt']}")
        print(f"Last Attempt: {entry['last_attempt']}")
        print("-" * 40)


def export_to_csv(suspicious, output_file):
    with open(output_file, "w", newline="") as csvfile:
        fieldnames = ["ip", "attempts", "first_attempt", "last_attempt"]
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)

        writer.writeheader()
        for entry in suspicious:
            writer.writerow(entry)


def main():
    args = parse_arguments()

    failed_attempts = parse_log(args.file)
    suspicious = detect_bruteforce(
        failed_attempts,
        args.threshold,
        args.window
    )

    generate_console_report(suspicious)
    export_to_csv(suspicious, args.output)


if __name__ == "__main__":
    main()