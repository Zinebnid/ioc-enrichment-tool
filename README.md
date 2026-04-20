# IOC Enrichment Tool

A Python CLI tool that automates threat intelligence lookup for IP addresses and domains.

## What it does
Takes an IP or domain as input, queries VirusTotal and AbuseIPDB APIs, and returns a formatted threat report. Designed to speed up SOC analyst triage workflows.

## Tools & APIs
- Python 3
- VirusTotal API v3
- AbuseIPDB API v2

## Usage
python3 ioc_enricher.py --ioc <IP or domain>

## Examples
python3 ioc_enricher.py --ioc 185.220.101.34
python3 ioc_enricher.py --ioc google.com

## Sample Output
See sample_output/report_example.txt

## Setup
1. Clone the repo
2. pip install requests
3. Create config.py with your API keys:
   VIRUSTOTAL_API_KEY = "your_key"
   ABUSEIPDB_API_KEY = "your_key"
