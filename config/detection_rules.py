"""
Detection thresholds. Tune these to trade off sensitivity against false positives.
Used by detection/rules.py.
"""

# Rule 1: many failed logins from one IP within a time window
BRUTE_FORCE_IP_THRESHOLD = 5          # failures
BRUTE_FORCE_IP_WINDOW_MINUTES = 10
BRUTE_FORCE_CRITICAL_COUNT = 25       # failures in one episode that escalate High -> Critical

# Rule 2: many failed logins against one account
ACCOUNT_ATTACK_THRESHOLD = 5          # failures
ACCOUNT_ATTACK_WINDOW_MINUTES = 30
ACCOUNT_ATTACK_HIGH_DISTINCT_IPS = 3  # attackers from this many IPs escalate Medium -> High

# Rule 3: success after repeated failures
SUCCESS_AFTER_FAILURE_THRESHOLD = 3   # failures before the success
SUCCESS_AFTER_FAILURE_WINDOW_MINUTES = 15

# Rule 4: unusual activity
MULTI_ACCOUNT_IP_THRESHOLD = 4        # distinct usernames from one IP
MULTI_ACCOUNT_IP_WINDOW_MINUTES = 30
OFF_HOURS_START = 0                   # 00:00
OFF_HOURS_END = 5                     # up to 05:00
