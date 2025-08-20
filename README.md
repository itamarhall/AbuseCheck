# AbuseCheck

**AbuseCheck** is a command‑line tool for bulk checking IP addresses against the [AbuseIPDB](https://www.abuseipdb.com/) reputation service.  It reads a list of IP addresses from a file, queries the AbuseIPDB API for each *public* IP and then writes the results into easy‑to‑consume formats such as CSV and formatted text.  It also generates a simple bar chart showing the distribution of abuse confidence scores across your inputs.

## Features

* **Bulk lookups:** Accept a list of IPs either one per line or comma‑separated.  Duplicate IPs are automatically deduplicated while preserving order.
* **Private IP handling:** Private/internal addresses (e.g. RFC1918 ranges) are skipped and labelled accordingly in the output.
* **Concurrent requests:** Uses a thread pool to query multiple IPs in parallel without hitting AbuseIPDB rate limits too quickly.
* **Results in multiple formats:** Writes a CSV (`AbuseCheck_results.csv`) and a nicely formatted text table (`AbuseCheck_results.txt`) with a legend for risk scores.
* **Score visualisation:** Generates a PNG chart (`AbuseCheck_graph.png`) summarising the number of IPs in each risk category (Low, Moderate, Elevated, High, Severe).
* **Configurable API key:** Provide your AbuseIPDB API key on the command line or via a file.  On first run, the tool can optionally save your key (or key file path) in a small config file for reuse.
* **Output directory auto‑creation:** When using the `-out` option, the directory will be created if it doesn’t already exist.

## Installation

1. Clone this repository:

```bash
git clone https://github.com/youruser/AbuseCheck.git
cd AbuseCheck
```

2. (Optional) Create a Python virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate  # On Windows use `venv\Scripts\activate`
```

3. Install the required Python packages:

```bash
pip install -r requirements.txt
```

Alternatively, you can download the pre‑built Windows executable from the `Realeases` page.

## Usage

Run the script using Python:

```bash
python3 abusecheck.py -f path/to/ips.txt -API YOUR_API_KEY -out ./results
```

Or run the compiled executable on Windows:

```powershell
AbuseCheck.exe -f "C:\path\to\ips.txt" -API YOUR_API_KEY -out "C:\path\to\results"
```

### Command‑line options

| Option       | Description |
|--------------|-------------|
| `-f, --file` | Path to a text file containing IP addresses.  Accepts one IP per line or a single line of comma‑separated IPs.  Defaults to `list_of_ips.txt` in the script directory. |
| `-API`       | Provide your AbuseIPDB API key directly on the command line. |
| `-APIf`      | Provide the path to a file containing your API key on the first line.  Useful if you don’t want the key in your shell history. |
| `-out`       | Directory where output files should be written.  If the directory does not exist, it will be created automatically.  Defaults to the current working directory. |
| `-h, -H, --help` | Display usage information and exit. |

On the first run, if you supply an API key or key file and no config exists, AbuseCheck will ask if you want to remember that key for future runs.  It stores your selection in a hidden file next to the script (`.abusecheck_config`).  You can delete this file at any time to “forget” the saved key.

## Examples

Check a list of IPs stored in `ips.txt` and write results into the default output directory:

```bash
python3 abusecheck.py -f ips.txt -API abcdef1234567890
```

Check IPs specified in a comma‑separated file and write results to `./report` (creating the folder if necessary):

```bash
python3 abusecheck.py -f ips.csv -APIf ~/.abuseipdb_key -out ./report
```

## Requirements

* Python 3.7 or newer (for the script version).
* [requests](https://pypi.org/project/requests/) — HTTP client library.
* [matplotlib](https://matplotlib.org/) — used to generate the severity chart.
* [AbuseIPDB API key](https://www.abuseipdb.com/) — free registration for low‑volume usage.

## License

This project is licensed under the MIT License.  See the [LICENSE](LICENSE) file for details.

## Contributing

Contributions are welcome!  Feel free to open issues or submit pull requests.  Please make sure to follow the existing coding style and include tests where appropriate.
