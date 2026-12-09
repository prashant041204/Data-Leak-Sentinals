# DataLeak Sentinel

**A defensive Linux security scanner for process, network-socket, sensitive-file-permission and persistence inventory.**

DataLeak Sentinel performs a point-in-time scan of a Linux machine and creates JSON/CSV evidence reports. It uses read-only inspection and behaviour-based heuristics to help an analyst investigate suspicious activity.

> **Safety:** Use only on systems you own or are authorized to assess. An alert is an investigative lead, not proof of malware or data theft. The tool does not kill processes, block connections, alter files, or read file contents.

## Features

- Process inventory: PID, parent PID, executable path, user, status and command line.
- Remote socket inventory with owning PID where Linux exposes it.
- Heuristic flags for executables running from temporary directories and network-capable tools with remote sockets.
- Metadata/permission checks for selected sensitive paths such as SSH, GPG and AWS configuration.
- Inventory of common cron and systemd persistence directories.
- JSON full report and CSV process-alert export.
- Automated unit tests and GitHub Actions CI.

## Requirements

- Kali Linux (recommended), Debian or Ubuntu
- Git
- Python 3.10+
- Internet connection for initial package installation
- sudo access to install OS dependencies

## Quick install — Kali Linux

```bash
git clone https://github.com/YOUR_USERNAME/DataLeak-Sentinel.git
cd DataLeak-Sentinel
chmod +x install.sh run.sh
./install.sh
```

The installer:
1. Checks that the host is Linux and Debian-derived.
2. Installs `python3`, `python3-venv`, `python3-pip`, `python3-psutil`, `python3-rich` and Git using apt.
3. Creates an isolated `.venv` directory.
4. Installs the pinned project dependency ranges from `requirements.txt`.
5. Checks imports and prepares the reports directory.

It does not add third-party repositories or install unrelated security tools.

## Run a scan

Normal user scan:

```bash
./run.sh
```

Broader process and socket visibility:

```bash
sudo ./run.sh
```

Specify additional paths to inspect (repeat `--path` as needed):

```bash
./run.sh --path ~/.ssh --path ~/.aws --path ~/Documents
```

Choose output locations:

```bash
./run.sh --output reports/host-scan.json --csv reports/process-alerts.csv
```

Skip CSV export:

```bash
./run.sh --no-csv
```

## Run tests

```bash
./.venv/bin/python -m unittest discover -s tests -v
```

GitHub Actions runs the same unit test suite for pushes and pull requests.

## Output

```text
reports/
├── scan-report.json
└── process-alerts.csv
```

Reports may include usernames, executable paths, command-line arguments, IP addresses and host information. Treat them as sensitive and do not commit them to a public repository.

## Detection logic

The first version uses explainable heuristics, including:
- Executable path under `/tmp`, `/var/tmp` or `/dev/shm`.
- A network-capable command-line utility with an active remote socket.
- A root process executable outside common system/application directories.
- Transfer/encoding-related command-line terms combined with a remote socket.
- World-readable SSH/GPG/AWS sensitive files and group-writable SSH/GPG paths.

The score is a triage priority only. Legitimate developer tools and system services may match these indicators.

## Limitations

- This is a **one-shot scan**, not continuous monitoring.
- Linux permissions may hide some process metadata and socket ownership.
- `psutil.net_connections()` does not provide per-process byte counts.
- The sensitive-path inspection checks metadata and permissions; it does not audit file reads.
- Persistence directories are inventoried, not automatically declared malicious.
- No external IP reputation or malware-signature service is queried.
- VPNs, proxies, NAT and shared services can make network attribution incomplete.

## Project structure

```text
DataLeak-Sentinel/
├── sentinel.py
├── install.sh
├── run.sh
├── requirements.txt
├── README.md
├── LICENSE
├── .gitignore
├── .github/workflows/tests.yml
├── tests/
│   └── test_sentinel.py
└── reports/
    └── .gitkeep
```

## Uninstall

From the project directory:

```bash
rm -rf .venv reports
```

This removes the project's virtual environment and generated reports. It does not uninstall shared Kali system packages.

## Contributing

Issues and pull requests are welcome. Include reproduction steps and remove private host data from logs before sharing.

## License

MIT. See [LICENSE](LICENSE).
