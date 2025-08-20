#!/usr/bin/env python3
"""
Bulk AbuseIPDB checker with command‑line interface.

This script reads a list of IP addresses from a text file, queries the
AbuseIPDB API for each public IP and writes the results to CSV and
plain‑text files. It can also generate a bar chart summarising the
distribution of abuse scores. The tool supports several command line
options to customise its behaviour:

  -f, --file   Path to a text file containing IP addresses. The file may
               contain either one IP per line or a single line of
               comma‑separated IPs. If omitted, the script looks for
               ``list_of_ips.txt`` in its own directory.

  -API         Provide the AbuseIPDB API key directly on the command line.

  -APIf        Specify a file containing the API key on the first line. When
               supplied, the script reads the key from the file. This is
               useful for keeping the key out of your shell history.

  -out         Path to the directory where output files should be written.
               Defaults to the current working directory.

  -H, --help   Display a brief usage summary and exit.

On the first run (i.e. when no saved configuration exists) the tool will
prompt whether you would like to remember the provided API key (or its
file path) for future runs. This information is stored in a small
configuration file alongside the script. Subsequent runs will use the
saved key automatically, unless a new key or key file is provided on
the command line.

Example usage:

    python3 ip_bulk_check.py -f ips.txt -API your_api_key_here -out ./results

The script requires the ``requests``, ``matplotlib`` and ``ipaddress``
modules, which are part of the Python standard library or can be
installed via pip.
"""

import argparse
import configparser
import csv
import ipaddress
import os
import sys
import requests
import matplotlib.pyplot as plt
from concurrent.futures import ThreadPoolExecutor, as_completed

# Default filename for IP list if none is provided
IP_LIST_FILENAME = "list_of_ips.txt"

# Name of the configuration file used to remember API details
CONFIG_FILENAME = ".ip_bulk_check_config"

# Section names and option keys for the config file
CONFIG_SECTION = "API"
CONFIG_KEY_KEY = "api_key"
CONFIG_FILE_KEY = "api_key_file"

def get_score_category(score):
    """Return human readable category and colour for an abuse score."""
    if score < 20:
        return "Low risk", "green"
    elif score < 40:
        return "Moderate risk", "yellow"
    elif score < 60:
        return "Elevated risk", "orange"
    elif score < 80:
        return "High risk", "red"
    else:
        return "Severe risk", "#8B0000"  # Dark red


def fetch_ip_details(ip, api_key):
    """Query AbuseIPDB for details about a single IP address.

    Returns the parsed JSON response on success, the string ``"API_LIMIT"``
    if the request quota is exhausted, or ``None`` if any other error
    occurs.
    """
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        'Key': api_key,
        'Accept': 'application/json'
    }
    params = {'ipAddress': ip}
    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        if response.status_code == 200:
            return response.json()
        elif response.status_code == 429:
            print(f"Error: API request limit reached for IP {ip}")
            return "API_LIMIT"
        else:
            print(f"Error: Received status code {response.status_code} for IP {ip}")
            return None
    except Exception as e:
        print(f"Exception while fetching details for IP {ip}: {e}")
        return None


def is_internal_ip(ip: str) -> bool:
    """Return True if the given IP address is private/internal."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        print(f"Error: Invalid IP address format: {ip}")
        return False


def remove_duplicates_preserve_order(ip_list):
    """Remove duplicate IPs while preserving original order.

    Returns a tuple (unique_list, duplicates_list).
    """
    seen = set()
    unique_ips = []
    duplicates = []
    for ip in ip_list:
        if ip not in seen:
            seen.add(ip)
            unique_ips.append(ip)
        else:
            duplicates.append(ip)
    return unique_ips, duplicates


def process_single_ip(ip, api_key):
    """Process a single IP address and return a result dictionary.

    If the IP is private/internal, default placeholder values are returned.
    For public IPs, the AbuseIPDB API is queried.
    """
    if is_internal_ip(ip):
        return {
            'IP': ip,
            'Score': 0,
            'ISP': 'N/A (Internal IP)',
            'Usage': 'N/A (Internal IP)',
            'Host': 'N/A (Internal IP)',
            'Domain': 'N/A (Internal IP)',
            'Country': 'N/A (Internal IP)'
        }
    details = fetch_ip_details(ip, api_key)
    if details == "API_LIMIT":
        return "API_LIMIT"
    elif details:
        try:
            data = details['data']
            return {
                'IP': ip,
                'Score': data.get('abuseConfidenceScore', 0),
                'ISP': data.get('isp', 'N/A'),
                'Usage': data.get('usageType', 'N/A'),
                'Host': data.get('hostnames', 'N/A'),
                'Domain': data.get('domain', 'N/A'),
                'Country': data.get('countryCode', 'N/A')
            }
        except Exception as e:
            print(f"Error processing data for IP {ip}: {e}")
            return {
                'IP': ip,
                'Score': 0,
                'ISP': 'N/A',
                'Usage': 'N/A',
                'Host': 'N/A',
                'Domain': 'N/A',
                'Country': 'N/A'
            }
    else:
        return {
            'IP': ip,
            'Score': 0,
            'ISP': 'N/A',
            'Usage': 'N/A',
            'Host': 'N/A',
            'Domain': 'N/A',
            'Country': 'N/A'
        }


def process_ips_concurrently(ip_addresses, api_key, max_workers=5):
    """Process a list of IP addresses using a thread pool.

    Returns a tuple (results_list, internal_count). If the API quota is
    exhausted mid‑processing, (None, None) is returned.
    """
    ip_results = []
    internal_count = 0
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_ip = {executor.submit(process_single_ip, ip, api_key): ip for ip in ip_addresses}
        for i, future in enumerate(as_completed(future_to_ip), start=1):
            ip = future_to_ip[future]
            result = future.result()
            if result == "API_LIMIT":
                print("\nAPI request limit reached. Exiting.")
                return None, None
            ip_results.append(result)
            if is_internal_ip(ip):
                internal_count += 1
            print(f"Processed {i}/{len(ip_addresses)}: {ip}")
    return ip_results, internal_count


def write_outputs(ip_results, output_dir, total_ips_before_dedup, duplicates_dropped):
    """Write results to CSV and plain‑text files in the output directory."""
    csv_file = os.path.join(output_dir, 'IP_check_results.csv')
    txt_file = os.path.join(output_dir, 'IP_check_results.txt')
    try:
        fieldnames = ['IP', 'Score', 'ISP', 'Usage', 'Host', 'Domain', 'Country']
        with open(csv_file, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(ip_results)
        print(f"CSV output written to {csv_file}")
    except Exception as e:
        print("Error writing CSV file:", e)
    try:
        # Compute column widths for pretty table formatting
        fields = ['IP', 'Score', 'ISP', 'Usage', 'Host', 'Domain', 'Country']
        col_widths = {field: len(field) for field in fields}
        for res in ip_results:
            for field in fields:
                col_widths[field] = max(col_widths[field], len(str(res[field])))
        separator = "+" + "+".join(["-" * (col_widths[f] + 2) for f in fields]) + "+"
        header = "|" + "|".join([f" {f.ljust(col_widths[f])} " for f in fields]) + "|"
        with open(txt_file, 'w', encoding='utf-8') as txtfile:
            txtfile.write(separator + "\n")
            txtfile.write(header + "\n")
            txtfile.write(separator + "\n")
            for res in ip_results:
                row = "|" + "|".join([f" {str(res[f]).ljust(col_widths[f])} " for f in fields]) + "|"
                txtfile.write(row + "\n")
            txtfile.write(separator + "\n\n")
            txtfile.write("Score Legend:\n")
            txtfile.write("  0–19:   Low risk (Green)\n")
            txtfile.write("  20–39:  Moderate risk (Yellow)\n")
            txtfile.write("  40–59:  Elevated risk (Orange)\n")
            txtfile.write("  60–79:  High risk (Red)\n")
            txtfile.write("  >=80:   Severe risk (Dark Red)\n")
        print(f"Text output written to {txt_file}")
    except Exception as e:
        print("Error writing text file:", e)


def generate_graph(ip_results, output_dir):
    """Generate a horizontal bar chart summarising score categories."""
    try:
        severity_details = {
            "Low risk": [],
            "Moderate risk": [],
            "Elevated risk": [],
            "High risk": [],
            "Severe risk": []
        }
        for r in ip_results:
            category, _ = get_score_category(r['Score'])
            severity_details[category].append((r['IP'], r['Score']))
        counts = {cat: len(severity_details[cat]) for cat in severity_details}
        category_order = ["Low risk", "Moderate risk", "Elevated risk", "High risk", "Severe risk"]
        ordered_counts = [counts[c] for c in category_order]
        category_colors = {
            "Low risk": "green",
            "Moderate risk": "yellow",
            "Elevated risk": "orange",
            "High risk": "red",
            "Severe risk": "#8B0000"
        }
        bar_colors = [category_colors[cat] for cat in category_order]
        plt.figure(figsize=(8, 4))
        plt.barh(category_order, ordered_counts, color=bar_colors)
        plt.xlabel("Count")
        plt.title("Abuse Confidence Score Categories")
        plt.tight_layout()
        graph_file = os.path.join(output_dir, "category_graph.png")
        plt.savefig(graph_file)
        plt.close()
        print(f"Graph saved as {graph_file}")
    except Exception as e:
        print("Error generating graph:", e)


def load_saved_api_details(script_dir):
    """Load saved API key or API key file path from the configuration file.

    Returns a tuple (value, type) where type is either 'key' or 'file'.
    If no configuration exists, (None, None) is returned.
    """
    config_path = os.path.join(script_dir, CONFIG_FILENAME)
    if not os.path.isfile(config_path):
        return None, None
    parser = configparser.ConfigParser()
    try:
        parser.read(config_path)
        if parser.has_section(CONFIG_SECTION):
            if parser.has_option(CONFIG_SECTION, CONFIG_KEY_KEY):
                return parser.get(CONFIG_SECTION, CONFIG_KEY_KEY), 'key'
            if parser.has_option(CONFIG_SECTION, CONFIG_FILE_KEY):
                return parser.get(CONFIG_SECTION, CONFIG_FILE_KEY), 'file'
    except Exception:
        pass
    return None, None


def save_api_details(script_dir, value, is_file):
    """Persist the API key or file path to the configuration file."""
    config_path = os.path.join(script_dir, CONFIG_FILENAME)
    parser = configparser.ConfigParser()
    parser[CONFIG_SECTION] = {}
    if is_file:
        parser[CONFIG_SECTION][CONFIG_FILE_KEY] = value
    else:
        parser[CONFIG_SECTION][CONFIG_KEY_KEY] = value
    with open(config_path, 'w') as config_file:
        parser.write(config_file)


def parse_ip_file(path):
    """Read IP addresses from a file, handling line or comma separation."""
    ips = []
    try:
        with open(path, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                if ',' in line:
                    parts = [p.strip() for p in line.split(',') if p.strip()]
                    ips.extend(parts)
                else:
                    ips.append(line)
    except Exception as e:
        print(f"Error reading IP list file {path}: {e}")
        sys.exit(1)
    return ips


def print_help():
    """Print a concise help message explaining available options."""
    help_text = """
IP Bulk Check Tool

Options:
  -f <file>      Path to text file containing IP addresses (line or comma separated)
  -API <key>     AbuseIPDB API key provided directly
  -APIf <file>   Path to file containing the API key on the first line
  -out <dir>     Output directory for CSV, TXT and graph files (default: current directory)
  -H, --help     Show this help message and exit

On the first run, the script will ask whether to remember the supplied API key or key file path for
future runs. The saved configuration is stored in a hidden file in the script's directory.
"""
    print(help_text)


def main():
    script_dir = os.path.abspath(os.path.dirname(__file__))
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('-f', '--file', dest='ip_file', help='Input file containing IP addresses')
    parser.add_argument('-API', dest='api_key', help='AbuseIPDB API key string')
    parser.add_argument('-APIf', dest='api_key_file', help='Path to file containing the API key')
    parser.add_argument('-out', dest='output_dir', help='Output directory path')
    parser.add_argument('-H', '--help', dest='help', action='store_true', help='Display help')
    args = parser.parse_args()
    # Show help if requested
    if args.help:
        print_help()
        sys.exit(0)
    # Determine input file path
    if args.ip_file:
        input_file = args.ip_file
    else:
        input_file = os.path.join(script_dir, IP_LIST_FILENAME)
    if not os.path.isfile(input_file):
        print(f"Error: IP list file not found: {input_file}")
        sys.exit(1)
    # Determine output directory
    if args.output_dir:
        output_dir = args.output_dir
    else:
        output_dir = os.getcwd()
    if not os.path.isdir(output_dir):
        print(f"Error: Output directory does not exist: {output_dir}")
        sys.exit(1)
    # Read IP addresses
    all_ips = parse_ip_file(input_file)
    if not all_ips:
        print("No IP addresses found in the input file.")
        sys.exit(1)
    total_ips_before_dedup = len(all_ips)
    ip_addresses, duplicates = remove_duplicates_preserve_order(all_ips)
    duplicates_dropped = len(duplicates)
    print(f"Found {total_ips_before_dedup} IP(s) in file; {duplicates_dropped} duplicate(s) will be skipped.")
    # Determine API key
    api_key_value = None
    saved_value, saved_type = load_saved_api_details(script_dir)
    # If user provided new key/keyfile, use it
    provided_key = args.api_key
    provided_file = args.api_key_file
    # Determine which source to use
    if provided_key:
        api_key_value = provided_key.strip()
        # On first run only, ask to remember
        if saved_value is None:
            try:
                resp = input("Would you like to remember this API key for future runs? (y/n): ").strip().lower()
            except EOFError:
                resp = 'n'
            if resp == 'y':
                save_api_details(script_dir, api_key_value, is_file=False)
    elif provided_file:
        # Read the API key from provided file
        try:
            with open(provided_file, 'r') as keyfile:
                line = keyfile.readline().strip()
                if not line:
                    print(f"Error: No API key found in file {provided_file}")
                    sys.exit(1)
                api_key_value = line
        except Exception as e:
            print(f"Error reading API key from file {provided_file}: {e}")
            sys.exit(1)
        if saved_value is None:
            try:
                resp = input("Would you like to remember this API key file path for future runs? (y/n): ").strip().lower()
            except EOFError:
                resp = 'n'
            if resp == 'y':
                # Save the file path rather than the key itself
                save_api_details(script_dir, os.path.abspath(provided_file), is_file=True)
    else:
        # No new key provided; attempt to use saved value
        if saved_value:
            if saved_type == 'key':
                api_key_value = saved_value
            elif saved_type == 'file':
                # Load key from saved file path
                try:
                    with open(saved_value, 'r') as keyfile:
                        line = keyfile.readline().strip()
                        if not line:
                            print(f"Error: Saved API key file {saved_value} is empty.")
                            sys.exit(1)
                        api_key_value = line
                except Exception as e:
                    print(f"Error reading saved API key file {saved_value}: {e}")
                    sys.exit(1)
        if api_key_value is None:
            print("Error: No API key provided. Use -API or -APIf to specify the key.")
            sys.exit(1)
    # Process IPs concurrently
    ip_results, internal_count = process_ips_concurrently(ip_addresses, api_key_value, max_workers=5)
    if ip_results is None:
        print("Processing halted due to an API limit or error.")
        sys.exit(1)
    # Write outputs
    write_outputs(ip_results, output_dir, total_ips_before_dedup, duplicates_dropped)
    # Print summary
    severity_counts = {}
    for r in ip_results:
        category, _ = get_score_category(r['Score'])
        severity_counts[category] = severity_counts.get(category, 0) + 1
    total_ips_tested = len(ip_results)
    summary = (
        f"\nSummary:\n"
        f"Total IPs read from file: {total_ips_before_dedup}\n"
        f"Duplicates dropped: {duplicates_dropped}\n"
        f"Internal IPs skipped: {internal_count}\n"
        f"Total IPs tested: {total_ips_tested}\n\n"
        f"Severity Counts:\n"
    )
    for cat in ["Low risk", "Moderate risk", "Elevated risk", "High risk", "Severe risk"]:
        summary += f"  {cat}: {severity_counts.get(cat, 0)}\n"
    print(summary)
    # Generate bar chart
    generate_graph(ip_results, output_dir)


if __name__ == '__main__':
    main()