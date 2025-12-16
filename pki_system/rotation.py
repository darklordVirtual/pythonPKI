from . import issuance, storage, revocation
import datetime

def get_rotatable_candidates(days_threshold=30):
    """
    Identifies leaf certificates that need rotation (expiring soon).
    Returns list of dicts.
    """
    registry = storage.load_registry()
    candidates = []
    now = datetime.datetime.now(datetime.timezone.utc)
    threshold = now + datetime.timedelta(days=days_threshold)

    for serial, data in registry.items():
        if data['status'] != 'valid': continue
        if data['env'] != 'leafs': continue # Auto-rotation only for leafs for now

        expiry_str = data.get('expiry')
        if not expiry_str: continue
        
        expiry = datetime.datetime.fromisoformat(expiry_str)
        if expiry < threshold:
             candidates.append({
                 "serial": serial,
                 "common_name": data['common_name'],
                 "expiry": expiry_str
             })
    return candidates

def rotate_leaf(serial, issuer_name, issuer_pass=None):
    """
    Rotates a leaf certificate:
    1. Issues a new certificate with the same Common Name.
    2. (Optional) Revokes the old one? Usually we let them overlap.
       For security strictness, we might flag old one.
       Let's just issue new one.
    """
    registry = storage.load_registry()
    if serial not in registry:
        return None, "Serial not found"
    
    data = registry[serial]
    common_name = data['common_name']
    
    # We need to know the issuer environment to load the issuer key.
    # We assume 'intermediate' for standard flow, or check if issuer_name exists.
    # The user manual issue-cert command asks for issuer name. 
    # For automation, we need to know WHICH issuer signed it, or just use a default specific one.
    # Our registry doesn't currently store "issuer_name". This is a design gap in 'storage.py'.
    # We will assume the user provides the correct issuer name for the rotation command.
    
    # Check issuer location
    import os
    safe_issuer = issuer_name.replace(" ", "_").lower()
    if os.path.exists(os.path.join(storage.STORAGE_ROOT, "root", f"{safe_issuer}.key")):
        issuer_env = "root"
    elif os.path.exists(os.path.join(storage.STORAGE_ROOT, "intermediate", f"{safe_issuer}.key")):
        issuer_env = "intermediate"
    else:
        return None, f"Issuer {issuer_name} not found."

    # Issue new
    try:
        new_name = issuance.issue_certificate(common_name, safe_issuer, issuer_env, issuer_pass)
        return new_name, None
    except Exception as e:
        return None, str(e)
