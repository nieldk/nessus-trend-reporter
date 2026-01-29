# Nessus Trend Reporter

This tool automates the extraction of historical vulnerability data from Nessus, calculates remediation/improvement rates, and generates professional Excel reports for individual scans and a master summary overview.

## Features
- **Individual Reports**: Generates a dedicated `.xlsx` file for every scan with trend charts and specific improvement rates.
- **Master Summary**: Creates a global overview (`Scan_Master_Summary.xlsx`) with side-by-side comparison charts and an overall network improvement rate.
- **Dynamic Visuals**: Automatically creates bar and line graphs directly within the Excel files.
- **Flexible Parameters**: Support for specific Scan IDs or the `-s all` flag to audit the entire server.
- **Sanitization**: Automatically handles illegal characters in scan names to ensure valid filenames.

## Installation

### 1. Prerequisites
Ensure you have **Python 3.8+** installed on your system.

### 2. Install Required Libraries
Run the following command in your terminal or command prompt:
```bash
pip install requests pandas xlsxwriter urllib3
```
### 3. Configure API Keys
Open your script file (nessustrends.py) and update the CONFIG section with your specific Nessus environment details:\
CONFIG\
NESSUS_URL = "https:&#8203;//your-nessus-server:8834"\
ACCESS_KEY = "your_access_key"\
SECRET_KEY = "your_secret_key"\

### 4. Usage
The script is executed via the terminal using the -s (or --scans) parameter.

Process Specific Scans
To generate reports for specific Scan IDs, separate them with spaces:
```bash
python nessustrends.py -s 9 10 15
```
Process All Scans
To fetch every scan available on the server (excluding the trash):
```bash
python nessustrends.py -s all
```
#### Output Files

(Scan_Name).xlsx:\
  Sheet: TrendData containing date, total vulnerabilities, and remediation rate.\
  Header: Displays the Scan Name at the top of the sheet.\
  Chart: A line graph showing the vulnerability trend over time with the Scan Name in the title/legend.\
\
Scan_Master_Summary.xlsx:\
  Header: Displays the "TOTAL OVERALL IMPROVEMENT RATE" across all processed scans combined.\
  Table: A comparison list of all scans (Latest vulnerability count vs. Improvement %).\
\
Charts:\
  A bar chart comparing current vulnerability counts per scan.\
  A bar chart comparing the improvement rate % per scan.\
  \
Example:\
![Example scan with 10 historic scans comparison](sample.jpg)
