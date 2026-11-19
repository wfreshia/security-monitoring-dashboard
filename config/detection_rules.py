"""
Detection thresholds. Tune these to trade off sensitivity against false positives.
Used by detection/rules.py.

Tuning is the everyday job of a detection engineer:
  - threshold too LOW  -> noisy alerts, analysts stop trusting them (false positives)
  - threshold too HIGH -> real attacks slip through (false negatives)
"""

# Rule 1: many failed logins from one IP within a time window
BRUTE_FORCE_IP_THRESHOLD = 5          # failures
BRUTE_FORCE_IP_WINDOW_MINUTES = 10

# Rule 2: many failed logins against one account (from any IPs)
ACCOUNT_ATTACK_THRESHOLD = 5          # failures
ACCOUNT_ATTACK_WINDOW_MINUTES = 30

# Rule 3: successful login shortly after repeated failures
SUCCESS_AFTER_FAILURE_THRESHOLD = 3   # failures before the success
SUCCESS_AFTER_FAILURE_WINDOW_MINUTES = 15

# Rule 4a: one IP touching many different accounts (password spraying)
# Tuned from 4 to 5: at 4, the brute-force attacker (who tried 4 account
# names) also tripped this rule and produced a duplicate alert.
MULTI_ACCOUNT_IP_THRESHOLD = 5        # distinct usernames from one IP
MULTI_ACCOUNT_IP_WINDOW_MINUTES = 30

# Rule 4b: successful logins at unusual hours
OFF_HOURS_START = 0                   # 00:00 (inclusive)
OFF_HOURS_END = 5                     # 05:00 (exclusive)

# Severity escalation
HIGH_SEVERITY_FAILURE_COUNT = 10      # failures in one burst -> High instead of Medium
HIGH_SEVERITY_ACCOUNT_COUNT = 10      # distinct accounts sprayed -> High instead of Medium
