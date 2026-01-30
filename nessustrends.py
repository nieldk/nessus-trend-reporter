import requests
import time
import pandas as pd
import io
import urllib3
import os
import argparse
import re
from datetime import datetime

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --- CONFIG ---
NESSUS_URL = "https:​//your-nessus-server:8834"
ACCESS_KEY = "your_access_key"
SECRET_KEY = "your_secret_key"
# --------------

headers = {
    'X-ApiKeys': f'accessKey={ACCESS_KEY}; secretKey={SECRET_KEY}',
    'Content-Type': 'application/json'
}

def sanitize_filename(name):
    return re.sub(r'[\\/*?:"<>|]', "", name)

def get_all_scan_ids():
    try:
        response = requests.get(f"{NESSUS_URL}/scans", headers=headers, verify=False, timeout=10)
        response.raise_for_status()
        scans_data = response.json()
        return [scan['id'] for scan in scans_data.get('scans', []) if scan.get('container_id') is None]
    except Exception as e:
        print(f"FAILED to fetch scan list: {e}")
        return []

def run_extraction(scan_input):
    if len(scan_input) == 1 and str(scan_input[0]).lower() == 'all':
        print("Fetching all scans from server...")
        scan_ids = get_all_scan_ids()
    else:
        scan_ids = [int(i) for i in scan_input]

    print(f"--- Starting Extraction for {len(scan_ids)} Scans ---")
    master_summary = []
    total_start_vulns = 0
    total_current_vulns = 0

    for scan_id in scan_ids:
        try:
            response = requests.get(f"{NESSUS_URL}/scans/{scan_id}", headers=headers, verify=False, timeout=10)
            response.raise_for_status()
            scan_info = response.json()
            raw_name = scan_info.get('info', {}).get('name', f"Scan_{scan_id}")
            scan_name = sanitize_filename(raw_name)
        except Exception as e:
            print(f"\n>> Processing Scan ID: {scan_id} | FAILED: {e}")
            continue

        print(f"\n>> Processing Scan ID: {scan_id} | Name: {raw_name}")
        
        history = [run for run in scan_info.get('history', []) if run['status'] == 'completed']
        if not history:
            print(f"   Skipping: No completed history found.")
            continue

        scan_trend_data = []

        for run in history:
            h_id = run['history_id']
            date = time.strftime('%Y-%m-%d', time.localtime(run['creation_date']))
            print(f"   Fetching history {date}...", end=" ", flush=True)

            exp = requests.post(f"{NESSUS_URL}/scans/{scan_id}/export", 
                                headers=headers, 
                                json={"format": "csv", "history_id": h_id}, 
                                verify=False)
            
            if exp.status_code != 200: continue
            fid = exp.json().get('file')

            while True:
                status_check = requests.get(f"{NESSUS_URL}/scans/{scan_id}/export/{fid}/status", headers=headers, verify=False).json()
                if status_check['status'] == "ready": break
                time.sleep(1)

            report = requests.get(f"{NESSUS_URL}/scans/{scan_id}/export/{fid}/download", headers=headers, verify=False)
            df = pd.read_csv(io.StringIO(report.text))
            
            total_vulns = len(df[df['Risk'] != 'None'])
            scan_trend_data.append({'Date': date, 'Total_Vulns': total_vulns})
            print(f"({total_vulns} vulns)")

        if scan_trend_data:
            df_final = pd.DataFrame(scan_trend_data).sort_values(by='Date')
            df_final['Remediation_Rate_%'] = (df_final['Total_Vulns'].pct_change() * -100).fillna(0)

            total_start_vulns += df_final.iloc[0]['Total_Vulns']
            total_current_vulns += df_final.iloc[-1]['Total_Vulns']

        # Calculate improvement from the VERY FIRST scan to the LATEST scan
        first_vuln_count = df_final.iloc[0]['Total_Vulns']
        latest_vuln_count = df_final.iloc[-1]['Total_Vulns']

        # Avoid division by zero if the first scan had 0 vulns
        if first_vuln_count > 0:
            overall_scan_improvement = ((first_vuln_count - latest_vuln_count) / first_vuln_count) * 100
        else:
            overall_scan_improvement = 0

        latest_row = df_final.iloc[-1]
        master_summary.append({
            'Scan Name': raw_name,
            'Current Vulns': latest_vuln_count,
            'Improvement %': round(overall_scan_improvement, 2),
            'Latest Run': latest_row['Date']
        })

        # Save individual file
        file_name = f"{scan_name}.xlsx"
        writer = pd.ExcelWriter(file_name, engine='xlsxwriter')
           
        # Start data at row 2 to leave room for a Title header
        df_final.to_excel(writer, sheet_name='TrendData', index=False, startrow=2)
            
        workbook  = writer.book
        worksheet = writer.sheets['TrendData']
        header_fmt = workbook.add_format({'bold': True, 'size': 14, 'font_color': 'red'})
            
        # Add the Scan Name clearly at the top of the sheet
        worksheet.write('A1', f"Scan Name: {raw_name}", header_fmt)
          
        chart = workbook.add_chart({'type': 'line'})
        chart.add_series({
            'name': raw_name, # This adds the name to the chart legend
            'categories': ['TrendData', 3, 0, 3 + len(df_final) - 1, 0],
            'values':     ['TrendData', 3, 1, 3 + len(df_final) - 1, 1],
        })
        chart.set_title({'name': f"Vulnerability Trend: {raw_name}"})
            
        worksheet.insert_chart('E2', chart)
        writer.close()

    # --- MASTER SUMMARY GENERATION ---
    if master_summary:
        master_df = pd.DataFrame(master_summary)
        overall_imp = ((total_start_vulns - total_current_vulns) / total_start_vulns * 100) if total_start_vulns > 0 else 0
        master_filename = f"Scan_Master_Summary_{datetime.now().strftime('%Y%m%d')}.xlsx"
        writer = pd.ExcelWriter(master_filename, engine='xlsxwriter')
        master_df.to_excel(writer, sheet_name='Summary', index=False, startrow=2)
        
        workbook  = writer.book
        worksheet = writer.sheets['Summary']
        bold_fmt = workbook.add_format({'bold': True, 'size': 12, 'font_color': 'blue'})
        worksheet.write('A1', 'TOTAL OVERALL IMPROVEMENT RATE:', bold_fmt)
        worksheet.write('B1', f"{overall_imp:.2f}%", bold_fmt)

        chart_vulns = workbook.add_chart({'type': 'column'})
        chart_vulns.add_series({
            'name': 'Current Vulnerabilities',
            'categories': ['Summary', 3, 0, 3 + len(master_df) - 1, 0],
            'values':     ['Summary', 3, 1, 3 + len(master_df) - 1, 1],
        })
        worksheet.insert_chart('F2', chart_vulns)

        chart_imp = workbook.add_chart({'type': 'column'})
        chart_imp.add_series({
            'name': 'Improvement Rate %',
            'categories': ['Summary', 3, 0, 3 + len(master_df) - 1, 0],
            'values':     ['Summary', 3, 2, 3 + len(master_df) - 1, 2],
            'fill': {'color': '#70AD47'}
        })
        worksheet.insert_chart('F18', chart_imp)

        writer.close()
        print(f"\n--- ALL SCANS PROCESSED ---")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Extract Nessus scan history.")
    parser.add_argument("-s", "--scans", nargs='+', type=str, required=True, 
                        help="List of Scan IDs or 'all'.")
    args = parser.parse_args()
    run_extraction(args.scans)
