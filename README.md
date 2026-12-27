# Web Recon Tools (`web_tools.py`)

A lightweight, local web-based reconnaissance dashboard that wraps **Nmap**, **Subfinder**, **Whois**, and **WhatWeb** into a clean browser interface. Run full recon scans directly on your own machine with zero third-party Python dependencies—no cloud subscriptions, scan credits, or external data sharing.

## Why Use This Over Cloud Recon Platforms?
* **All-in-One Local Pipeline:** Combines subdomain discovery, WHOIS lookup, web tech fingerprinting, and port scanning in one interface.
* **100% Free & Unlimited:** No daily scan limits, credit paywalls, or locked Nmap flags.
* **Scan Internal Networks:** Works directly on local LANs (`192.168.x.x`, `10.x.x.x`), home labs, and VPN targets out of the box.
* **Complete Privacy:** Your targets and scan results never leave your machine.

## Included Tools
* **Subfinder** – Fast passive subdomain enumeration
* **Whois** – Domain registration and ownership intelligence
* **WhatWeb** – Web server, CMS, and technology stack fingerprinting
* **Nmap** – Network discovery, port scanning, and service/OS detection

## Supported Platforms
* **Linux:** Kali, Ubuntu, Debian, Arch, Fedora
* **macOS:** Supported via Homebrew
* **Windows:** Supported via **WSL2** (Ubuntu or Kali)

## Quick Installation

1. Clone the repository:

    git clone https://github.com
    cd YOUR_REPO_NAME

2. Run the automated installer:

    chmod +x install.sh
    ./install.sh

## Usage

1. Activate the virtual environment and start the server:

    source venv/bin/activate
    python3 web_tools.py

*(Note: Privileged Nmap scans like SYN scans `-sS` or OS detection `-O` require `sudo venv/bin/python3 web_tools.py`.)*

2. Open the web interface:
Visit the local address printed in your terminal (e.g., `http://127.0.0.1:8000` or `http://127.0.0.1:5000`).

## Legal Disclaimer
This tool is intended for **authorized security testing, educational purposes, and network administration only**. Scanning targets without explicit permission is illegal. The author assumes no liability for misuse.
                                                         
