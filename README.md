# Automated PKI System

A robust, Python-based Public Key Infrastructure (PKI) automation system. This tool allows you to easily bootstrap a Certificate Authority (CA) hierarchy, issue SSL/TLS certificates for your infrastructure, and manage certificate revocation.

It is built using the industry-standard `cryptography` Python library ensuring secure and standards-compliant certificate generation (X.509).

## Features

- **Root CA Generation**: Create self-signed Root CAs.
- **Intermediate CA Generation**: Create intermediate CAs signed by your Root.
- **Certificate Issuance**: Issue end-entity (leaf) certificates for servers or clients.
- **Automated Registry**: Tracks all issued certificates in a JSON registry.
- **Revocation Management**: Revoke certificates and generate Certificate Revocation Lists (CRLs).
- **Secure Defaults**: Uses RSA 4096-bit keys for CAs and RSA 2048-bit for leaves, with SHA-256 signatures.

## Prerequisites

- Python 3.8 or higher
- `pip` package manager

## Installation

1.  Clone this repository or download the source code.
2.  Install the required dependencies:

    ```bash
    pip install -r requirements.txt
    ```

## Usage

The system is controlled via a single Command Line Interface (CLI) script: `main.py`.

### 1. Initialize a Root CA

The Root CA is the anchor of trust. You only need to do this once.

```bash
python main.py init-root --name "My Organization Root CA"
```

*   **Optionally**, protect the key with a password:
    ```bash
    python main.py init-root --name "My Organization Root CA" --password "StrongPassword123"
    ```

### 2. Initialize an Intermediate CA

Intermediate CAs are used to sign day-to-day certificates, keeping the Root CA offline/secure.

```bash
python main.py init-intermediate --name "My Organization Inter CA" --parent "My Organization Root CA"
```

*   If your Root CA has a password, provide it with `--parent-pass`.
*   You can also password-protect the Intermediate key with `--password`.

### 3. Issue a Leaf Certificate

Issue certificates for your web servers, databases, or internal services.

```bash
python main.py issue-cert --name "www.example.com" --issuer "My Organization Inter CA" --days 365
```

*   **Result**: The certificate `.crt` and private key `.key` will be saved in `pki_store/leafs/`.

### 4. Revocation

If a certificate is compromised, you should revoke it.

1.  Find the Serial Number of the certificate. You can find this in `pki_store/cert_registry.json` or by inspecting the certificate file.
2.  Run the revoke command:

    ```bash
    python main.py revoke --serial <SERIAL_NUMBER>
    ```

### 5. Publish CRL (Certificate Revocation List)

After revoking certificates, you must generate a CRL so clients know which certificates are invalid.

```bash
python main.py generate-crl --issuer "My Organization Inter CA"
```

*   **Result**: A `.crl` file will be generated in `pki_store/intermediate/`.

## Directory Structure

Data is stored in the `pki_store/` directory:

```text
pki_store/
├── root/               # Root CA keys and certificates
├── intermediate/       # Intermediate CA keys, certificates, and CRLs
├── leafs/              # End-entity keys and certificates
└── cert_registry.json  # Database of all issued certificates and their status
```

## Security Best Practices

1.  **Protect the Root Key**: The private key in `pki_store/root/` is critical. In a real production environment, this key should be generated on an offline machine or a Hardware Security Module (HSM).
2.  **Use Passwords**: Always use strong passwords for CA keys (`--password` flag).
3.  **Backup**: Regularly backup the `pki_store` directory.

## Troubleshooting

-   **Issuer Not Found**: Ensure you are using the exact "Common Name" of the CA when referring to the parent/issuer. You can check the filenames in `pki_store` to see the approximate name (spaces are replaced with underscores).
-   **Permission Errors**: Ensure you have write permissions to the `pki_store` directory.


## Automation Scripts

### Security Audit
Run a security audit to check for registry integrity, weak keys, and upcoming expirations.

```bash
python main.py audit
```

**Checks Performed:**
*   **Integrity**: Ensures all files in `pki_store` match the `cert_registry.json`.
*   **Weak Keys**: Warns if keys are < 2048 bits or if CA keys are unencrypted.
*   **Expiration**: Warns about any certificate expiring within 30 days.

### Key Rotation Monitor
Check for leaf certificates expiring soon (default 30 days) and optionally auto-renew them.

**Check status:**
```bash
python main.py monitor-rotation --issuer "My Organization Inter CA"
```

**Auto-Renew:**
```bash
python main.py monitor-rotation --issuer "My Organization Inter CA" --auto-renew
```
*Note: You must provide the correct issuer name that should sign the *new* certificates.*

## License

Internal Tool - Proprietary
