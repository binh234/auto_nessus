import argparse
import os
import shutil
from datetime import datetime, date

import nessus_file_reader as nfr
import pandas as pd

from utils import (
    get_folder,
    get_nessus_client,
    new_ip_range_split,
    sanitize_string,
    setup_logger,
)


nfr.utilities.ip_range_split = new_ip_range_split

logger = setup_logger()
nessus = get_nessus_client()


def main(args):
    os.makedirs(args.name, exist_ok=True)

    scan_dir = os.path.join(args.name, "temp_scans")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    output_file = os.path.join(args.name, f"vulnerability_report_{timestamp}.xlsx")

    logger.info("Downloading scans...")
    download_scans(scan_dir, args)

    logger.info("Processing downloaded scans...")
    process_nessus_directory(scan_dir, output_file)

    logger.info("Cleaning up scan files...")
    cleanup_scan_files(scan_dir)

    logger.info(f"Complete! Results saved to: {output_file}")


def download_scans(download_dir, args):
    """Download .nessus scan files using pytenable, filtered by date range.

    Args:
        download_dir (str): Directory to save downloaded .nessus files
        args: Parsed argparse namespace with scan_type, days_back, and name
    """
    os.makedirs(download_dir, exist_ok=True)

    # Optionally filter by folder
    list_kwargs = {}
    folder_id = get_folder(nessus, args.name, logger)
    list_kwargs["folder_id"] = folder_id

    scans_data = nessus.scans.list(**list_kwargs)
    scans = scans_data.get("scans") or []

    if not scans:
        logger.warning("No scans found")
        return

    for scan in scans:
        scan_id = scan["id"]
        details = nessus.scans.details(scan_id)
        if details["info"]["status"] != "completed":
            continue
        scan_date = date.fromtimestamp(scan["last_modification_date"])
        scan_name = sanitize_string(scan["name"])
        scan_date_str = scan_date.strftime("%Y%m%d")
        filename = f"{scan_date_str}_{scan_name}.nessus"
        filepath = os.path.join(download_dir, filename)

        logger.info(f"Exporting scan: {scan['name']}")
        with open(filepath, "wb") as f:
            nessus.scans.export_scan(scan_id, format="nessus", fobj=f)
        logger.info(f"Downloaded: {filename}")


def process_nessus_directory(scan_dir, output_file):
    """Parse all .nessus files in a directory and produce an Excel report.

    Args:
        scan_dir (str): Directory containing .nessus files
        output_file (str): Path for the output Excel report
    """
    scan_info_data = []
    vulnerability_summary = []
    vulnerability_details = []

    for filename in os.listdir(scan_dir):
        if not filename.endswith(".nessus"):
            pass
        nessus_file = os.path.join(scan_dir, filename)
        root = nfr.file.nessus_scan_file_root_element(nessus_file)

        scan_info = {
            "Scan Name": nfr.scan.report_name(root),
            "Target Hosts": nfr.scan.number_of_target_hosts(root),
            "Scanned Hosts": nfr.scan.number_of_scanned_hosts(root),
            "Credentialed Hosts": nfr.scan.number_of_scanned_hosts_with_credentialed_checks_yes(root),
            "Scan Start": nfr.scan.scan_time_start(root),
            "Scan End": nfr.scan.scan_time_end(root),
            "Scan Duration": nfr.scan.scan_time_elapsed(root),
        }

        scan_info_data.append(scan_info)

        for report_host in nfr.scan.report_hosts(root):
            hostname = nfr.host.report_host_name(report_host)
            detected_os = nfr.host.detected_os(report_host)
            if detected_os:
                detected_os = detected_os.split("\n")[0]

            summary = {
                "Hostname": hostname,
                "Operating System": detected_os,
                "Critical": nfr.host.number_of_plugins_per_risk_factor(report_host, "Critical"),
                "High": nfr.host.number_of_plugins_per_risk_factor(report_host, "High"),
                "Medium": nfr.host.number_of_plugins_per_risk_factor(report_host, "Medium"),
                "Low": nfr.host.number_of_plugins_per_risk_factor(report_host, "Low"),
            }

            vulnerability_summary.append(summary)

            report_items = nfr.host.report_items(report_host)
            for report_item in report_items:
                risk_factor = nfr.plugin.report_item_value(report_item, "risk_factor")
                if risk_factor in ["Low", "Medium", "High", "Critical"]:
                    plugin_id = nfr.plugin.report_item_value(report_item, "pluginID")
                    plugin_name = nfr.plugin.report_item_value(report_item, "pluginName")
                    vuln_detail = {
                        "Hostname": hostname,
                        "Plugin ID": f'=HYPERLINK("https://www.tenable.com/plugins/nessus/{plugin_id}","{plugin_id}")',
                        "Severity": risk_factor,
                        "Plugin Name": plugin_name,
                    }
                    vulnerability_details.append(vuln_detail)

    scan_info_df = pd.DataFrame(scan_info_data)
    vulnerability_summary_df = pd.DataFrame(vulnerability_summary)
    vulnerability_details_df = pd.DataFrame(vulnerability_details)

    if len(vulnerability_summary_df) == 0:
        logger.warning("No scans found!")
        return

    vulnerability_summary_df = vulnerability_summary_df.groupby("Hostname").agg({
        "Operating System": "first",
        "Critical": "max",
        "High": "max",
        "Medium": "max",
        "Low": "max",
    }).reset_index()

    totals = {
        "Hostname": "TOTAL",
        "Operating System": "",
        "Critical": vulnerability_summary_df["Critical"].sum(),
        "High": vulnerability_summary_df["High"].sum(),
        "Medium": vulnerability_summary_df["Medium"].sum(),
        "Low": vulnerability_summary_df["Low"].sum(),
    }

    empty_row = {col: "" for col in vulnerability_summary_df.columns}
    vulnerability_summary_df = pd.concat([
        vulnerability_summary_df,
        pd.DataFrame([empty_row]),
        pd.DataFrame([totals]),
    ], ignore_index=True)

    vulnerability_details_df = vulnerability_details_df.drop_duplicates(
        subset=["Hostname", "Plugin ID", "Plugin Name"],
        keep="first",
    )

    with pd.ExcelWriter(output_file, engine="xlsxwriter") as writer:
        scan_info_df.to_excel(writer, sheet_name="Scan Information", index=False)
        vulnerability_summary_df.to_excel(writer, sheet_name="Vulnerability Summary", index=False)
        vulnerability_details_df.to_excel(writer, sheet_name="Vulnerability Details", index=False)

        workbook = writer.book
        worksheet = writer.sheets["Vulnerability Details"]
        link_format = workbook.add_format({"color": "blue", "underline": True})
        worksheet.set_column("B:B", None, link_format)

        worksheet = writer.sheets["Vulnerability Summary"]
        bold_format = workbook.add_format({"bold": True})
        last_row = len(vulnerability_summary_df)
        worksheet.set_row(last_row - 1, None, bold_format)


def cleanup_scan_files(scan_dir):
    """Remove the temporary scan directory and its contents."""
    try:
        shutil.rmtree(scan_dir)
        logger.info(f"Cleaned up: {scan_dir}")
    except Exception as e:
        logger.error(f"Error cleaning up scan files: {str(e)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Download Nessus scans and aggregate into a vulnerability report."
    )
    parser.add_argument(
        "--name",
        "-n",
        type=str,
        help="Name of the Nessus folder to download scans from ",
    )

    args = parser.parse_args()
    main(args)
