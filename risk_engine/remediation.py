SERVICE_GUIDANCE = {
    "ssh": [
        "Upgrade OpenSSH and the operating system to supported security-patched versions.",
        "Restrict SSH to trusted management networks or VPN.",
        "Disable obsolete algorithms and password authentication where policy permits.",
        "Review authentication logs and authorized keys."
    ],
    "http": [
        "Apply the vendor security update or upgrade to a supported release.",
        "Remove unnecessary modules and services.",
        "Place internet-facing applications behind appropriate network controls/WAF where applicable.",
        "Re-scan after remediation."
    ],
    "https": [
        "Apply the vendor security update or upgrade to a supported release.",
        "Review TLS configuration and certificate lifecycle.",
        "Restrict administrative interfaces from public exposure.",
        "Re-scan after remediation."
    ],
    "ftp": [
        "Prefer SFTP/FTPS over plaintext FTP.",
        "Disable anonymous access unless explicitly required.",
        "Restrict FTP to trusted networks.",
        "Apply vendor updates and re-scan."
    ],
    "telnet": [
        "Disable Telnet if it is not required.",
        "Replace it with SSH or another secure management protocol.",
        "Restrict management services to trusted networks.",
        "Re-scan after remediation."
    ],
    "ms-wbt-server": [
        "Apply Microsoft security updates.",
        "Restrict RDP to trusted management networks or VPN.",
        "Require strong authentication and account lockout controls.",
        "Disable RDP where it is not required."
    ],
    "microsoft-ds": [
        "Apply current security updates.",
        "Restrict SMB to required internal segments.",
        "Disable legacy SMB protocols where possible.",
        "Review firewall rules and shares."
    ]
}

def generate(service="", product="", version="", cve=None, kev=False, kev_record=None):
    key = (service or "").lower()
    steps = list(SERVICE_GUIDANCE.get(key, [
        "Identify the vendor-supported fixed version for the affected product.",
        "Apply the applicable security update or upgrade to a supported release.",
        "Restrict unnecessary network exposure until remediation is complete.",
        "Re-scan the affected asset and verify that the vulnerable version is no longer detected."
    ]))
    if cve:
        steps.insert(0, f"Review the vendor advisory and remediation guidance associated with {cve}.")
    if kev:
        action = (kev_record or {}).get("requiredAction")
        if action:
            steps.insert(0, f"CISA KEV required action: {action}")
        else:
            steps.insert(0, "Prioritize remediation because the CVE is listed in the CISA Known Exploited Vulnerabilities catalog.")
    return steps
