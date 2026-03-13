alert_file = "alerts/alert_case.md"
analysis_file = "analysis/process_analysis.md"
report_file = "reports/incident_report.md"

def read_alert():
    try:
        with open(alert_file, "r") as file:
            return file.read()
    except FileNotFoundError:
        return None

def analyze_alert(content):
    findings = []

    if "powershell.exe" in content.lower():
        findings.append("Suspicious PowerShell execution identified.")

    if "curl" in content.lower() or "wget" in content.lower():
        findings.append("Possible remote download activity detected.")

    if "whoami" in content.lower():
        findings.append("Reconnaissance command execution detected.")

    if not findings:
        findings.append("No clear suspicious indicators found.")

    return findings

def write_analysis(findings):
    with open(analysis_file, "w") as file:
        file.write("# Process Analysis\n\n")
        for item in findings:
            file.write("- " + item + "\n")

def write_report(findings):
    with open(report_file, "w") as file:
        file.write("# Incident Report\n\n")
        file.write("## Summary\n")
        for item in findings:
            file.write("- " + item + "\n")
        file.write("\n## Conclusion\n")
        file.write("This alert requires further investigation.\n")

def main():
    content = read_alert()

    if content is None:
        print("Alert file not found.")
        return

    findings = analyze_alert(content)
    write_analysis(findings)
    write_report(findings)

    print("[OK] Incident analysis completed.")
    print("[OK] Files generated:")
    print("- " + analysis_file)
    print("- " + report_file)

if __name__ == "__main__":
    main()
