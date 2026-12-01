import ipaddress
import logging
import os
import re

import coloredlogs
from dotenv import load_dotenv
from tenable.nessus import Nessus

load_dotenv(override=True)

# Monkey patch the ip_range_split function
def new_ip_range_split(ip_range):
    ip_network_hosts = ipaddress.ip_network(ip_range, strict=False).hosts()
    return [str(ip) for ip in ip_network_hosts]

def setup_logger():
    """Initialize and return a configured logger with colored output."""
    logger = logging.getLogger()
    coloredlogs.install(
        level="INFO",
        logger=logger,
        fmt="%(asctime)s: [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    return logger


def get_nessus_client():
    """Initialize and return a Nessus API client from environment variables."""
    access_key = os.getenv("ACCESS_KEY")
    secret_key = os.getenv("SECRET_KEY")
    nessus_url = os.getenv("NESSUS_URL", "https://127.0.0.1:8834")
    return Nessus(access_key=access_key, secret_key=secret_key, url=nessus_url)


def sanitize_string(text):
    """Remove special characters from text, keeping alphanumeric, dash, underscore, dot, space."""
    return re.sub(r"[^a-zA-Z0-9-_\. ]", "_", text)


def get_folder(nessus, folder_name, logger=None):
    """Find an existing Nessus folder by name and return its ID.

    Args:
        nessus: Nessus client instance
        folder_name (str): Name of the folder to find
        logger: Optional logger instance

    Returns:
        int: Folder ID

    Raises:
        ValueError: If the folder is not found
    """
    folders = nessus.folders.list()
    for folder in folders:
        if folder["name"] == folder_name:
            if logger:
                logger.info(f"Found existing folder {folder_name}")
            return folder["id"]

    raise ValueError(f"Can't find folder ID for {folder_name}")


def create_folder(nessus, folder_name, logger=None):
    """Find an existing Nessus folder or create a new one.

    Args:
        nessus: Nessus client instance
        folder_name (str): Name of the folder to find or create
        logger: Optional logger instance

    Returns:
        int: Folder ID
    """
    folders = nessus.folders.list()
    for folder in folders:
        if folder["name"] == folder_name:
            if logger:
                logger.info(f"Found existing folder {folder_name}")
            return folder["id"]

    if logger:
        logger.info(f"Creating new folder {folder_name}")
    new_folder_id = nessus.folders.create(folder_name)
    return new_folder_id


def download_report(nessus, output, scan_id, scan_name, logger=None):
    """Download Nessus scan report for a completed scan.

    Args:
        nessus: Nessus client instance
        output (str): Output directory
        scan_id (int): Scan ID
        scan_name (str): Scan name
        logger: Optional logger instance
    """
    # Retrieve template id
    templates = nessus.get("reports/custom/templates", box=True)
    template_id = None
    template_name = "Vulnerability Operations"
    for template in templates:
        if template.name == template_name:
            template_id = template.id
            break

    if template_id is None:
        if logger:
            logger.error(f"Can not find template id for {template_name}")
        return

    details = nessus.scans.details(scan_id)
    if details["info"]["status"] == "completed":
        # Download the report
        report_path = os.path.join(output, f"{sanitize_string(scan_name)}_report.html")
        with open(report_path, "wb") as f:
            nessus.scans.export_scan(
                scan_id, format="html", template_id=template_id, fobj=f
            )
        if logger:
            logger.info(f"Report downloaded: {report_path}")
    else:
        if logger:
            logger.error(f"Scan {scan_name} is not finished yet!")
