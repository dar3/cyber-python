`Log Analyzer` is simple security Python **tool** designed **to detect potential brute force attacks**.

Script analyzes failed log attempts, groups them by IP address and identifies suspicious sources
exceeding a defined threshold (number of times trying to log in to system).

It simulates a basic incident detection mechanism similar to those used in SOC / CERT environments.

**How it works**

1. Reads an SSH authentication log file (auth.log format).

2. Extracts failed login attempts.

3. Counts failed attempts per IP address.

4. Flags IP addresses exceeding a configurable threshold.

5. Generates a simple security report.