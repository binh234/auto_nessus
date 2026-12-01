# Auto Nessus

A Python CLI toolkit built on `pytenable` and `nessus-file-reader` to automate Nessus vulnerability scans, download HTML reports, and aggregate scan results into multi-sheet Excel reports.

## Features

- **Bulk Scan Automation (`auto_nessus.py`)**: Create and launch Nessus scans from a CSV or Excel (`.xlsx`) inventory with configurable concurrency and automatic HTML report downloading.
- **Vulnerability Report Aggregation (`aggregator.py`)**: Export completed `.nessus` scans from a Nessus folder and compile them into a timestamped Excel workbook (`.xlsx`) with scan metadata, per-host severity summaries, and deduplicated findings with Tenable plugin links.
- **Batch Report Downloader (`download.py`)**: Download HTML reports for all completed scans in an existing Nessus folder.
- **Disable Auto-Updates (`disable_update.py`)**: Disable Nessus software updates via the API.

## Prerequisites

- Python 3.8+
- Access to a Nessus instance with API keys (`ACCESS_KEY` and `SECRET_KEY`)
- A custom report template named **`Vulnerability Operations`** in Nessus (required when exporting HTML reports via `auto_nessus.py` or `download.py`)

## Installation

```bash
git clone https://github.com/binh234/auto_nessus
cd auto_nessus
pip install -r requirements.txt
```

## Configuration

Go to [API keys](https://localhost:8834/#/settings/my-account/api-keys) to create your Nessus API keys. Create a `.env` file with your Nessus API keys:

```env
ACCESS_KEY=your_nessus_access_key
SECRET_KEY=your_nessus_secret_key
NESSUS_URL=https://127.0.0.1:8834
```

`NESSUS_URL` is optional and defaults to `https://127.0.0.1:8834` if omitted.

## Usage

### 1. Run Automated Scans (`auto_nessus.py`)

Prepare a `.csv` or `.xlsx` file containing your targets and credentials. Column names are case-insensitive.

**Supported columns:**

- `Name`: Name of the asset
- `IP`: Target(s) in any Nessus-supported format, with an optional `:port` suffix (e.g., `192.168.1.1:2222` for SSH/HTTP):
  - Single IPv4 address (e.g., `192.168.1.1`)
  - IPv4 range (e.g., `192.168.1.1-192.168.1.10`)
  - CIDR notation (e.g., `192.168.1.0/24`)
  - Hostname or FQDN (e.g., `server.example.com`)
  - Comma-separated list of targets (e.g., `192.168.1.1,192.168.1.10-20,10.0.0.0/24`) — *quote the field in CSV files if it contains commas*
- `Method`: Authentication method (`ssh`, `http`, `https`, `telnet`, `windows`, `ftp`). Defaults to `ssh` if empty.
  - `windows` supports `DOMAIN\username` format.
  - `http`/`https` uses HTTP plaintext authentication by default.
- `Username` and `Password`, **or** a combined `Username/password` column (split using `--upd`, default `/`).

**Example `targets.csv`:**

```csv
Name,IP,Username,Password,Method
web-server,192.168.1.10,admin,password123,ssh
dc01,192.168.1.20,CORP\administrator,P@ssw0rd,windows
firewall,192.168.1.1:5443,admin,admin123,https
```

**Run scans:**

```bash
python auto_nessus.py targets.csv --name "Project_Scans"
```

**Options:**

| Flag | Description | Default |
| :--- | :--- | :--- |
| `file` | Path to the `.csv` or `.xlsx` file | *(required)* |
| `--name`, `-n` | Nessus folder name (created if missing) and local output directory | *(required)* |
| `--type` | Scan template: `basic`, `malware`, `web`, `advanced` | `basic` |
| `--max`, `-m` | Maximum number of concurrent scans | `5` |
| `--delimiter`, `-d` | CSV delimiter | `,` |
| `--upd` | Delimiter for `Username/password` column | `/` |
| `--no_save` | Skip downloading HTML reports locally | `False` |

---

### 2. Aggregate Scans to Excel (`aggregator.py`)

Downloads and parses all completed scans from the specified Nessus folder and aggregate the results to `<name>/vulnerability_report_<YYYYMMDD_HHMMSS>.xlsx`.

```bash
python aggregator.py --name "Project_Scans"
```

The generated Excel workbook contains three sheets:

1. **Scan Information**: Scan name, target/scanned/credentialed host counts, start/end times, and duration.
2. **Vulnerability Summary**: Per-host OS and Critical/High/Medium/Low counts, plus a `TOTAL` summary row.
3. **Vulnerability Details**: Deduplicated list of Low, Medium, High, and Critical findings per host with clickable Tenable plugin hyperlinks.

---

### 3. Download HTML Reports (`download.py`)

Downloads HTML reports (using the `Vulnerability Operations` template) for all completed scans in a Nessus folder into `./<name>/`:

```bash
python download.py --name "Project_Scans"
```

## Project Structure

```text
auto_nessus/
├── auto_nessus.py      # Bulk scan creation, execution, and report download
├── aggregator.py       # .nessus export parser and Excel report generator
├── download.py         # Batch HTML report downloader for a Nessus folder
├── disable_update.py   # Disables Nessus automatic software updates
├── utils.py            # Shared Nessus client, folder, report, and logging helpers
└── requirements.txt    # Python dependencies
```
