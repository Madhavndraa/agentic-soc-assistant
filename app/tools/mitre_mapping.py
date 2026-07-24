import json

# Static mapping for the unique MITRE TTPs found in our data
MITRE_TTP_MAPPING = {
    "T1078.001": {"name": "Valid Accounts: Default Accounts", "tactic": "Initial Access"},
    "T1110": {"name": "Brute Force", "tactic": "Credential Access"},
    "T1189": {"name": "Drive-by Compromise", "tactic": "Initial Access"},
    "T1190": {"name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    "T1195": {"name": "Supply Chain Compromise", "tactic": "Initial Access"},
    "T1505.003": {"name": "Server Software Component: Web Shell", "tactic": "Persistence"},
    "T1572": {"name": "Protocol Tunneling", "tactic": "Command and Control"},
    "T1595.003": {"name": "Active Scanning: Wordlist Scanning", "tactic": "Reconnaissance"}
}

def enrich_mitre_data(mitre_ttps: list) -> list:
    """Enrich a list of TTP IDs with names and tactics."""
    enriched = []
    for ttp in mitre_ttps:
        if ttp in MITRE_TTP_MAPPING:
            info = MITRE_TTP_MAPPING[ttp]
            enriched.append({"id": ttp, "name": info["name"], "tactic": info["tactic"]})
        else:
            enriched.append({"id": ttp, "name": "Unknown", "tactic": "Unknown"})
    return enriched
