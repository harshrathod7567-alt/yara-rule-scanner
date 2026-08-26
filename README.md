# YARA Rule Scanner

A beginner Python project that uses YARA — the malware research industry's standard 
pattern-matching tool — to scan files for suspicious indicators like encoded 
PowerShell commands, registry persistence techniques, and common malware strings.

## What it does
- Loads a custom YARA rule file defining suspicious string patterns
- Scans every file in a target folder against those rules
- Flags matches with the specific rule and pattern that triggered
- Saves results to a report file

## Files
- `yara_scanner.py` — the main script
- `rules.yar` — YARA rule definitions
- `samples/` — folder of test files (mix of clean and suspicious) used for scanning

## Setup
Install dependencies: `pip install yara-python`

## How to run it
1. Place files to scan inside the `samples/` folder
2. Run: `python yara_scanner.py`
3. Check the terminal output and `yara_report.txt` for results

## Example output
=== YARA Scan Report ===

⚠️ suspicious1.txt — MATCH FOUND
Rule: Suspicious_Strings
Matched patterns: $s2
clean1.txt — clean
⚠️ suspicious2.txt — MATCH FOUND
Rule: Suspicious_Strings
Matched patterns: $s1
clean2.txt — clean


## What I learned
- How to write and compile YARA rules (strings, conditions, metadata)
- How pattern-based malware detection works at a conceptual level
- Scanning entire directories and generating structured, readable reports

## Next steps
- Add byte-pattern (hex) matching, not just text strings, for binary malware samples
- Pull in publicly available YARA rule sets (e.g. from Yara-Rules/rules on GitHub)
- Add recursive folder scanning for nested directories
