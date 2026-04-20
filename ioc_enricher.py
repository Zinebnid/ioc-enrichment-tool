import requests
import argparse
import json
import re
from config import VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY

def is_ip(ioc):
    pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
    return re.match(pattern, ioc) is not None

def query_virustotal(ioc):
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    if is_ip(ioc):
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    else:
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    
    response = requests.get(url, headers=headers)
    if response.status_code == 200:
        data = response.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0)
        }
    else:
        return {"error": f"VT status code: {response.status_code}"}

def query_abuseipdb(ip):
    headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    url = "https://api.abuseipdb.com/api/v2/check"
    
    response = requests.get(url, headers=headers, params=params)
    if response.status_code == 200:
        data = response.json()["data"]
        return {
            "abuse_score": data.get("abuseConfidenceScore", 0),
            "total_reports": data.get("totalReports", 0),
            "country": data.get("countryCode", "N/A"),
            "isp": data.get("isp", "N/A"),
            "last_reported": data.get("lastReportedAt", "Never")
        }
    else:
        return {"error": f"AbuseIPDB status code: {response.status_code}"}

def print_report(ioc, vt_data, abuse_data=None):
    print("\n" + "="*50)
    print(f"  IOC THREAT REPORT")
    print("="*50)
    print(f"  Target : {ioc}")
    print(f"  Type   : {'IP Address' if is_ip(ioc) else 'Domain'}")
    print("-"*50)
    print("  [VirusTotal]")
    if "error" in vt_data:
        print(f"  Error: {vt_data['error']}")
    else:
        print(f"  Malicious  : {vt_data['malicious']}")
        print(f"  Suspicious : {vt_data['suspicious']}")
        print(f"  Harmless   : {vt_data['harmless']}")
        print(f"  Undetected : {vt_data['undetected']}")
    
    if abuse_data:
        print("-"*50)
        print("  [AbuseIPDB]")
        if "error" in abuse_data:
            print(f"  Error: {abuse_data['error']}")
        else:
            print(f"  Abuse Score   : {abuse_data['abuse_score']}%")
            print(f"  Total Reports : {abuse_data['total_reports']}")
            print(f"  Country       : {abuse_data['country']}")
            print(f"  ISP           : {abuse_data['isp']}")
            print(f"  Last Reported : {abuse_data['last_reported']}")
    
    print("="*50 + "\n")

def main():
    parser = argparse.ArgumentParser(description="IOC Enrichment Tool")
    parser.add_argument("--ioc", required=True, help="IP address or domain to investigate")
    args = parser.parse_args()
    
    ioc = args.ioc.strip()
    print(f"\n[*] Querying threat intel for: {ioc}")
    
    vt_data = query_virustotal(ioc)
    abuse_data = query_abuseipdb(ioc) if is_ip(ioc) else None
    
    print_report(ioc, vt_data, abuse_data)

if __name__ == "__main__":
    main()
