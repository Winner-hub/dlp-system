# DLP gateway prototype

Inspects outbound messages and files, then allows, logs, warns or blocks. Sensitive content that
is released gets encrypted to the recipient's public key.

## Setup (Python 3.11+, Linux or macOS; on Windows use WSL)

    python -m venv .venv && . .venv/bin/activate
    pip install -r requirements.txt
    python -m pytest -q

Edit `dlp/policy.json`: replace `acme.example` and `auditor.example` with your own domains.

## Enrol a recipient

1. Admin: `python -m dlp gateway-key` and send the output to the recipient over a trusted channel.
2. Recipient: open `dlp/decrypt.html` in a browser, "First time: create your key".
   (Or `python -m dlp keygen EMAIL --gateway KEY`.)
3. Recipient sends the `.dlppub` file to the admin and keeps the `.dlpkey` file private.
4. Admin: `python -m dlp register FILE.dlppub`, comparing the fingerprint by phone or in person.

## Use

    python -m dlp web                 # send portal and audit log: http://127.0.0.1:8080
    python -m dlp smtp                # mail relay on 127.0.0.1:8025, writes to dlp-data/outbox
    python -m dlp smtp --upstream mail.yourcompany.com:587    # forward with STARTTLS (no SMTP login)
    python -m dlp check report.xlsx --to someone@example.com
    python -m dlp verify-log

A warned email is resent with the header `X-DLP-Justification: <reason>`.

## Decrypt

Open `decrypt.html`, choose the `.dlpx` file and your key file, enter your passphrase.
Command line: `python -m dlp decrypt FILE.dlpx --key YOURS.dlpkey`.

## Protect the data folder

`dlp-data/` (or `$DLP_HOME`) holds the gateway signing key, audit key, recipient directory and logs.
Run the gateway under its own account and back the folder up.

## Not production ready

No user authentication, no HTTPS/endpoint/USB/print coverage, no OCR. See the design document.
