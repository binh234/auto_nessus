import argparse
import os

from utils import (
    download_report,
    get_folder,
    get_nessus_client,
    setup_logger,
)

logger = setup_logger()
nessus = get_nessus_client()


def main(args):
    logger.info(f"Scan reports will be downloaded to directory {args.name}")
    os.makedirs(args.name, exist_ok=True)

    folder_id = get_folder(nessus, args.name, logger)
    scan_recs = [
        (scan["id"], scan["name"])
        for scan in nessus.scans.list(folder_id=folder_id)["scans"]
    ]

    # Wait for all scans finish
    for scan_id, scan_name in scan_recs:
        download_report(nessus, args.name, scan_id, scan_name, logger)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Download all Nessus scans inside a folder."
    )
    parser.add_argument(
        "--name",
        "-n",
        type=str,
        required=True,
        help="Name of the Nessus folder to use or create.",
    )

    args = parser.parse_args()
    main(args)
