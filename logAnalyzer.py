import re
from collections import defaultdict

FILE = "simple_log.log"
THRESHOLD = 3


def log_analyzer(file_path):
    failed_attempts = defaultdict(int)
    suspicious_ips = []

    with open(file_path, "r") as file:
        for line in file:
            if "Failed password" in line:
                ip_match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
                if ip_match:
                    ip = ip_match.group(1)
                    failed_attempts[ip] += 1

    for ip, count in failed_attempts.items():
        if count >= THRESHOLD:
            suspicious_ips.append((ip, count))

    return suspicious_ips


def generate_report(sus_ips):

    if not sus_ips:
        print("No bruteforce activity detected.")
        return

    print("Potential bruteforce detected:\n")
    for ip, count in sus_ips:
        print(f"IP Address: {ip} | Failed Attempts: {count}")


if __name__ == "__main__":
    results = log_analyzer(FILE)
    generate_report(results)