#!/usr/bin/env python3
"""High-confidence secret scan for tracked text files. No files are modified."""
import re
import subprocess
import sys
from pathlib import Path

PATTERNS={
    "private_key":re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "github_token":re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    "aws_access_key":re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "slack_token":re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
    "generic_secret_assignment":re.compile(
        r"(?i)\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd)[ \t]*[:=][ \t]*['\"]([A-Za-z0-9_./+=-]{16,})['\"]"
    ),
}
PLACEHOLDERS=("sample","example","changeme","placeholder","your_","replace_me","not-a-real","dummy")

def scan_text(text):
    findings=[]
    for kind,pattern in PATTERNS.items():
        for match in pattern.finditer(text):
            value=match.group(1) if kind=="generic_secret_assignment" else match.group(0)
            if kind=="generic_secret_assignment" and any(x in value.lower() for x in PLACEHOLDERS):
                continue
            findings.append(kind)
    return sorted(set(findings))

def tracked_files():
    result=subprocess.run(["git","ls-files","-z"],capture_output=True,check=True)
    return [Path(item.decode("utf-8","surrogateescape")) for item in result.stdout.split(b"\0") if item]

def main():
    failures=[]
    for path in tracked_files():
        if path.suffix.lower() in {".png",".jpg",".jpeg",".gif",".webp",".pdf",".sqlite3",".db"}:
            continue
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size>2*1024*1024:
                continue
            text=path.read_text(encoding="utf-8")
        except (OSError,UnicodeDecodeError):
            continue
        for kind in scan_text(text):
            failures.append((str(path),kind))
    if failures:
        for path,kind in failures:
            print(f"Potential {kind} in tracked file: {path}")
        return 1
    print("No high-confidence secrets found in tracked text files.")
    return 0

if __name__=="__main__":
    raise SystemExit(main())
