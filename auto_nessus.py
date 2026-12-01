import argparse
import os
import time

import pandas as pd
from unidecode import unidecode

from utils import (
    create_folder,
    download_report,
    get_nessus_client,
    setup_logger,
)

SCAN_UUID_DICT = {
    "basic": "731a8e52-3ea6-a291-ec0a-d2ff0619c19d7bd788d6be818b65",
    "malware": "d16c51fa-597f-67a8-9add-74d5ab066b49a918400c42a035f7",
    "web": "c3cbcd46-329f-a9ed-1077-554f8c2af33d0d44f09d736969bf",
    "advanced": "ad629e16-03b6-8c1d-cef6-ef8c9dd3c658d24bd260ef5f9e66",
}

logger = setup_logger()
nessus = get_nessus_client()


def main(args):
    if args.file.endswith(".csv"):
        data = pd.read_csv(args.file, delimiter=args.delimiter)
    elif args.file.endswith(".xlsx"):
        data = pd.read_excel(args.file)
    else:
        print("Unsupported file format. Please provide a CSV or Excel file.")
        return

    if not args.no_save:
        logger.info(f"Scan reports will be downloaded to directory {args.name}")
        os.makedirs(args.name, exist_ok=True)

    # Lower all column names
    data.columns = data.columns.str.lower()
    if "username/password" in data.columns:
        data[["username", "password"]] = data["username/password"].str.split(
            args.upd, expand=True
        )

    data["method"] = data["method"].fillna(
        "ssh"
    )  # Default authentication method to ssh
    data["name"] = data["name"].astype(str).map(unidecode)

    folder_id = create_folder(nessus, args.name, logger)
    scan_recs = []
    for _, row in data.iterrows():
        username = row["username"]
        password = row["password"]
        method = row["method"]
        ip_list = row["ip"].strip()
        scan_name = row["name"] + "-" + ip_list
        logger.info(f"Creating scan for IP(s): {ip_list}")

        scan_id = create_and_launch_scan(
            scan_name, ip_list, username, password, method, folder_id, args.type
        )
        if scan_id:
            scan_recs.append((scan_id, scan_name))

        if len(scan_recs) >= args.max:
            complete_idx = check_completed_scan_idx(scan_recs)
            complete_id, complete_name = scan_recs.pop(complete_idx)
            if not args.no_save:
                download_report(nessus, args.name, complete_id, complete_name, logger)

    # Wait for all scans finish
    while len(scan_recs) > 0:
        complete_idx = check_completed_scan_idx(scan_recs)
        complete_id, complete_name = scan_recs.pop(complete_idx)
        if not args.no_save:
            download_report(nessus, args.name, complete_id, complete_name, logger)


def create_and_launch_scan(
    scan_name, ip_list, username, password, method, folder_id, scan_type="basic"
):
    port = 22
    if ":" in ip_list:
        ip_list, port = ip_list.split(":")

    # Prepare the credentials based on the authentication method
    if not (username and password):
        credentials = None
    elif method.lower() == "ssh":
        credentials = {
            "add": {
                "Host": {
                    "SSH": [
                        {
                            "auth_method": "password",
                            "username": username,
                            "password": password,
                            "elevate_privileges_with": "Nothing",
                            "custom_password_prompt": "",
                            "target_priority_list": "",
                        }
                    ]
                }
            }
        }
    elif method.lower() in ["http", "https"]:
        if port == 22:
            credentials = {
                "add": {
                    "Plaintext Authentication": {
                        "HTTP": [
                            {
                                "auth_method": "Automatic authentication",
                                "username": username,
                                "password": password,
                            }
                        ]
                    }
                }
            }
        else:
            credentials = {
                "add": {
                    "Miscellaneous": {
                        "Palo Alto Networks PAN-OS": [
                            {
                                "username": username,
                                "password": password,
                                "https": "yes",
                                "verify_ssl": "no",
                                "port": port,
                            }
                        ]
                    }
                }
            }
    elif method.lower() == "telnet":
        credentials = {
            "add": {
                "Plaintext Authentication": {
                    "telnet/rsh/rexec": [
                        {
                            "username": username,
                            "password": password,
                        }
                    ]
                }
            }
        }
    elif method.lower() == "windows":
        domain = ""
        if "\\" in username:
            domain, username = username.split("\\", 1)
            logger.info(f"Detect domain for {ip_list}: {domain}")
        credentials = {
            "add": {
                "Host": {
                    "Windows": [
                        {
                            "auth_method": "Password",
                            "username": username,
                            "password": password,
                            "domain": domain,
                        }
                    ]
                }
            }
        }
    elif method.lower() == "ftp":
        credentials = {
            "add": {
                "Plaintext Authentication": {
                    "FTP": [
                        {
                            "username": username,
                            "password": password,
                        }
                    ]
                }
            }
        }
    else:
        logger.error(
            f"Unsupported authentication method: {method}. Skipping scan creation for {scan_name}."
        )
        return None

    # Create and launch scan
    uuid = SCAN_UUID_DICT[scan_type]
    scan = nessus.scans.create(
        uuid=uuid,  # Basic scan
        settings={
            "name": scan_name,
            "folder_id": folder_id,
            "text_targets": ip_list,
            "ssh_port": port,
        },
        credentials=credentials,
    )
    scan_id = scan["scan"]["id"]
    nessus.scans.launch(scan_id)
    return scan_id


def check_completed_scan_idx(scans):
    complete_idx = None
    while complete_idx is None:
        for idx, (scan_id, scan_name) in enumerate(scans):
            details = nessus.scans.details(scan_id)
            if details["info"]["status"] == "completed":
                logger.info(f"Scan {scan_name} finished")
                complete_idx = idx
                return complete_idx
            else:
                time.sleep(15)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Automate Nessus scans based on provided credentials."
    )
    parser.add_argument(
        "file", type=str, help="Path to the Excel or CSV file containing credentials."
    )
    parser.add_argument(
        "--name",
        "-n",
        type=str,
        required=True,
        help="Name of the Nessus folder to use or create.",
    )
    parser.add_argument(
        "--type",
        type=str,
        default="basic",
        help="Scan type",
    )
    parser.add_argument(
        "--max",
        "-m",
        type=int,
        default=5,
        help="Maximum scans to run concurrently",
    )
    parser.add_argument(
        "--delimiter",
        "-d",
        type=str,
        default=",",
        help="CSV delimiter, defaults to ','",
    )
    parser.add_argument(
        "--upd",
        type=str,
        default="/",
        help="Username/password delimiter, defaults to '/'. Only affect when 'Username/password' column exists",
    )
    parser.add_argument(
        "--no_save",
        default=False,
        action="store_true",
        help="Whether to save reports in local directory",
    )

    args = parser.parse_args()
    main(args)
