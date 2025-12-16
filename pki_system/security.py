import os
import datetime
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from . import storage

def check_registry_integrity():
    """
    Checks if all files on disk are registered in the DB and vice-versa.
    Returns a list of anomalies.
    """
    anomalies = []
    registry = storage.load_registry()
    
    # 1. Check if all registry entries exist on disk
    for serial, data in registry.items():
        name = data['common_name']
        env = data['env']
        # Reconstruct filename logic (naive)
        safe_name = name.replace(" ", "_").replace("*", "wildcard").lower()
        cert_path = os.path.join(storage.STORAGE_ROOT, env, f"{safe_name}.crt")
        
        if not os.path.exists(cert_path):
            anomalies.append(f"[MISSING FILE] Registry has '{name}' ({serial}) but file '{cert_path}' is missing.")

    # 2. Check for files on disk not in registry (Shadow IT metrics)
    # This is harder because we key registry by serial, not filename.
    # We'll just scan the directories.
    stored_serials = set(registry.keys())
    
    for env in ['root', 'intermediate', 'leafs']:
        base = os.path.join(storage.STORAGE_ROOT, env)
        if not os.path.exists(base): continue
        
        for fname in os.listdir(base):
            if fname.endswith(".crt"):
                # Load it to get serial
                path = os.path.join(base, fname)
                try:
                    with open(path, "rb") as f:
                        cert = x509.load_pem_x509_certificate(f.read())
                    if str(cert.serial_number) not in stored_serials:
                        anomalies.append(f"[UNREGISTERED] File '{path}' exists but is not in registry. Serial: {cert.serial_number}")
                except Exception as e:
                    anomalies.append(f"[CORRUPT] File '{path}' could not be loaded: {e}")

    return anomalies

def check_weak_keys():
    """
    Checks for keys smaller than 2048 bits.
    """
    weak_keys = []
    for env in ['root', 'intermediate', 'leafs']:
        base = os.path.join(storage.STORAGE_ROOT, env)
        if not os.path.exists(base): continue
        
        for fname in os.listdir(base):
            if fname.endswith(".key"):
                path = os.path.join(base, fname)
                try:
                    # We try to load without password first, strictly to check size if possible?
                    # No, we need to load the key object. 
                    # If it's encrypted, we can't check size without password.
                    # But we can check if it IS encrypted.
                    
                    with open(path, "rb") as f:
                        data = f.read()
                        
                    # Check if encrypted (naive check of PEM headers)
                    is_encrypted = b"ENCRYPTED" in data
                    
                    # If not encrypted, we can load it easily
                    if not is_encrypted:
                        try:
                            key = serialization.load_pem_private_key(data, password=None)
                            if key.key_size < 2048:
                                weak_keys.append(f"[WEAK KEY] '{path}' is {key.key_size} bits.")
                        except:
                            pass # Might be encrypted with different header
                    
                    if not is_encrypted and env in ['root', 'intermediate']:
                         weak_keys.append(f"[UNENCRYPTED CA] '{path}' is a CA key but is not encrypted!")

                except Exception as e:
                    pass
    return weak_keys

def check_expiring_soon(days=30):
    """
    Checks for certificates expiring within N days.
    """
    registry = storage.load_registry()
    expiring = []
    now = datetime.datetime.now(datetime.timezone.utc)
    threshold = now + datetime.timedelta(days=days)

    for serial, data in registry.items():
        if data['status'] == 'revoked': continue
        
        expiry_str = data.get('expiry')
        if not expiry_str: continue
        
        # Handle saved isoformat
        expiry = datetime.datetime.fromisoformat(expiry_str)
        if expiry.tzinfo is None:
             expiry = expiry.replace(tzinfo=datetime.timezone.utc)
        
        if expiry < now:
             expiring.append(f"[EXPIRED] '{data['common_name']}' expired on {expiry_str}")
        elif expiry < threshold:
             expiring.append(f"[EXPIRING] '{data['common_name']}' expires soon: {expiry_str}")
             
    return expiring
