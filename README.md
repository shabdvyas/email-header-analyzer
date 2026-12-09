# Email Header Analyzer

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-CLI-lightgrey)

Inspects email headers for SPF/DKIM/DMARC results, spoofed Reply-To and suspicious routing hops.

## Features

- Parses From, Subject, Date and every Received hop
- Reads SPF, DKIM and DMARC results from Authentication-Results
- Warns when Reply-To differs from From (spoofing signal)
- Works with .eml files, stdin or a built-in `--example`

## How to Run

```bash
python3 email_header_analyzer.py --help
```

```bash
python3 email_header_analyzer.py --example
python3 email_header_analyzer.py message.eml
```

## Example Output

```
From: "Shabd Vyas" <shabdvyas9@gmail.com>
Subject: Application follow-up
Received hops: 1
No warnings - headers look consistent.
```

## Author

**Shabd Vyas** — Junior AI Engineer
