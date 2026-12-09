#!/usr/bin/env python3
"""Email Header Analyzer - inspect headers for spoofing / auth signals (educational)."""
import argparse
import email
import re
import sys
from email import policy
from email.parser import BytesParser

SAMPLE = """From: "Shabd Vyas" <shabdvyas9@gmail.com>
To: admissions@example.edu
Subject: Application follow-up
Received: from mail.example.edu (mail.example.edu [203.0.113.10]) by mx.google.com
Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass
Date: Mon, 7 Dec 2026 10:00:00 +0530
MIME-Version: 1.0

Hello, this is a sample message body.
"""

def analyze(raw_bytes):
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    findings = []
    warnings = []
    from_header = str(msg.get("From", ""))
    reply_to = str(msg.get("Reply-To", ""))
    auth = str(msg.get("Authentication-Results", ""))
    received = msg.get_all("Received", [])
    findings.append("From: %s" % from_header)
    findings.append("Subject: %s" % msg.get("Subject", "(none)"))
    findings.append("Date: %s" % msg.get("Date", "(none)"))
    findings.append("Received hops: %d" % len(received))
    for hop in received:
        m = re.search(r"from\s+(\S+)", hop)
        if m:
            findings.append("  hop: %s" % m.group(1))
    if auth:
        findings.append("Authentication-Results: %s" % auth)
        for check in ("spf", "dkim", "dmarc"):
            m = re.search(check + r"=(\w+)", auth, re.I)
            if m:
                status = m.group(1).lower()
                if status != "pass":
                    warnings.append("%s check is '%s', not pass." % (check.upper(), status))
    else:
        warnings.append("No Authentication-Results header - SPF/DKIM/DMARC status unknown.")
    if reply_to and reply_to != from_header:
        from_addr = re.search(r"<([^>]+)>", from_header)
        reply_addr = re.search(r"<([^>]+)>", reply_to) or re.search(r"([\w.+-]+@[\w.-]+)", reply_to)
        if from_addr and reply_addr and from_addr.group(1) != reply_addr.group(1):
            warnings.append("Reply-To (%s) differs from From (%s) - possible spoofing."
                            % (reply_addr.group(1), from_addr.group(1)))
    if len(received) > 5:
        warnings.append("Many Received hops (%d) - unusual routing." % len(received))
    return findings, warnings

def main():
    p = argparse.ArgumentParser(description="Analyze email headers for spoofing signals.")
    p.add_argument("file", nargs="?", help="Path to a .eml file")
    p.add_argument("--example", action="store_true", help="Analyze a built-in sample message")
    a = p.parse_args()
    if a.example:
        raw = SAMPLE.encode()
    elif a.file:
        with open(a.file, "rb") as f:
            raw = f.read()
    else:
        print("Reading headers from stdin (Ctrl-D to finish)...", file=sys.stderr)
        raw = sys.stdin.buffer.read()
    if not raw.strip():
        print("No message provided.")
        return 1
    findings, warnings = analyze(raw)
    for line in findings:
        print(line)
    if warnings:
        print("Warnings:")
        for w in warnings:
            print("  [!] %s" % w)
    else:
        print("No warnings - headers look consistent.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
