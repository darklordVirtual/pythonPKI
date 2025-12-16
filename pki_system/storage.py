import os
import datetime
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509

STORAGE_ROOT = "pki_store"

def ensure_storage_dirs(env_name):
    """Ensures directories exist for a specific environment (e.g. 'root', 'intermediate')."""
    base = os.path.join(STORAGE_ROOT, env_name)
    os.makedirs(base, exist_ok=True)
    return base

def save_private_key(name, key, env_name, password=None):
    """Saves a private key to disk."""
    base = ensure_storage_dirs(env_name)
    path = os.path.join(base, f"{name}.key")
    
    encryption = serialization.NoEncryption()
    if password:
        encryption = serialization.BestAvailableEncryption(password.encode())

    with open(path, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=encryption
        ))
    return path

def load_private_key(name, env_name, password=None):
    """Loads a private key from disk."""
    path = os.path.join(STORAGE_ROOT, env_name, f"{name}.key")
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(
            f.read(),
            password=password.encode() if password else None
        )

def save_certificate(name, cert, env_name):
    """Saves a certificate to disk."""
    base = ensure_storage_dirs(env_name)
    path = os.path.join(base, f"{name}.crt")
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return path

def load_certificate(name, env_name):
    """Loads a certificate from disk."""
    path = os.path.join(STORAGE_ROOT, env_name, f"{name}.crt")
    with open(path, "rb") as f:
        return x509.load_pem_x509_certificate(f.read())

import json

REGISTRY_FILE = os.path.join(STORAGE_ROOT, "cert_registry.json")

def load_registry():
    if not os.path.exists(REGISTRY_FILE):
        return {}
    with open(REGISTRY_FILE, "r") as f:
        return json.load(f)

def save_registry(registry):
    with open(REGISTRY_FILE, "w") as f:
        json.dump(registry, f, indent=4)

def register_certificate(serial_number, common_name, env_name, expiry):
    registry = load_registry()
    registry[str(serial_number)] = {
        "common_name": common_name,
        "status": "valid",
        "env": env_name,
        "revocation_date": None,
        "expiry": expiry.isoformat()
    }
    save_registry(registry)

def revoke_certificate_in_registry(serial_number, reason="unspecified"):
    registry = load_registry()
    s_serial = str(serial_number)
    if s_serial in registry:
        registry[s_serial]["status"] = "revoked"
        registry[s_serial]["revocation_date"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        registry[s_serial]["revocation_reason"] = reason
        save_registry(registry)
        return True
    return False

def get_revoked_certificates(env_name=None):
    """Returns a list of dicts for revoked certs."""
    registry = load_registry()
    revoked = []
    for serial, data in registry.items():
        if data["status"] == "revoked":
            # Filter by env if needed (e.g. only revoke certs signed by specific CA)
            # For simplicity, we might just assume the CA acts on all or we need to store issuer.
            # Let's check environment match if provided
             if env_name and data.get("env") != env_name:
                 continue # This cert belongs to a different hierarchy part if we treated them differently
             revoked.append({
                 "serial": int(serial),
                 "date": datetime.datetime.fromisoformat(data["revocation_date"]),
                 "reason": data.get("revocation_reason")
             })
    return revoked
