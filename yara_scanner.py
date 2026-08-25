import yara

def load_rules(rule_file):
    return yara.compile(filepath=rule_file)

def scan_file(rules, filepath):
    matches = rules.match(filepath)
    return matches

rules = load_rules("rules.yar")

# create a test file with suspicious content to scan
with open("test_sample.txt", "w") as f:
    f.write("Here is a suspicious command: powershell -enc SGVsbG8gV29ybGQ=")

matches = scan_file(rules, "test_sample.txt")

if matches:
    print(f"⚠️ Matches found in test_sample.txt:")
    for match in matches:
        print(f"  Rule: {match.rule}")
        print(f"  Matched strings: {match.strings}")
else:
    print("No matches found.")
