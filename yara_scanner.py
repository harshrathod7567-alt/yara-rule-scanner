import yara
import os

def load_rules(rule_file):
    return yara.compile(filepath=rule_file)

def scan_file(rules, filepath):
    return rules.match(filepath)

def scan_folder(rules, folder):
    results = {}
    for filename in os.listdir(folder):
        filepath = os.path.join(folder, filename)
        if os.path.isfile(filepath):
            matches = scan_file(rules, filepath)
            results[filename] = matches
    return results

def write_report(results, output_file="yara_report.txt"):
    with open(output_file, 'w') as f:
        f.write("=== YARA Scan Report ===\n\n")
        for filename, matches in results.items():
            if matches:
                f.write(f"⚠️ {filename} — MATCH FOUND\n")
                for match in matches:
                    f.write(f"    Rule: {match.rule}\n")
                    matched_strings = [str(s.identifier) for s in match.strings]
                    f.write(f"    Matched patterns: {', '.join(matched_strings)}\n")
            else:
                f.write(f"{filename} — clean\n")
    print(f"Report saved to {output_file}")

rules = load_rules("rules.yar")
results = scan_folder(rules, "samples")

for filename, matches in results.items():
    status = "MATCH" if matches else "clean"
    print(f"{filename}: {status}")

write_report(results)
