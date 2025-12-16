import datetime
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from . import storage
from cryptography.hazmat.primitives import serialization

def revoke_certificate(serial_number, reason="unspecified"):
    """Revokes a certificate by serial number."""
    # In a full system we'd validate the reason code, etc.
    return storage.revoke_certificate_in_registry(serial_number, reason)

def generate_crl(issuer_name, issuer_env, issuer_pass=None):
    """Generates a CRL for a specific Issuer (CA)."""
    # 1. Load Issuer
    issuer_key = storage.load_private_key(issuer_name, issuer_env, issuer_pass)
    issuer_cert = storage.load_certificate(issuer_name, issuer_env)

    # 2. Get Revoked list
    # Ideally we filter by things this issuer *actually* signed. 
    # But our registry is simple. We will add all revoked certs to the CRL 
    # or we need to track WHO signed WHAT in the registry.
    # PRO TIP: Standard PKI: a CA only revokes its OWN children.
    # Our simple registry saves 'env'. 
    # If issuer is 'intermediate', it likely signed 'leafs' and other 'intermediates'.
    # If issuer is 'root', it likely signed 'intermediates'.
    # For now, we will just include ALL revoked items because checking issuer-signature matches 
    # without storing issuer-serial in registry is hard. 
    # WAIT - we can't easily check signature without loading every cert.
    # IMPROVEMENT: Let's just generate a CRL containing ALL revoked certs for now or 
    # assume the user knows what they are doing.
    # Better: We'll grab all revoked.
    
    revoked_items = storage.get_revoked_certificates()

    builder = x509.CertificateRevocationListBuilder()
    builder = builder.issuer_name(issuer_cert.subject)
    builder = builder.last_update(datetime.datetime.now(datetime.timezone.utc))
    builder = builder.next_update(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1))

    for item in revoked_items:
        # We should ideally check if this CA signed it.
        # For this demo, we add it if it's in the list.
        # Real world: query DB for (status=revoked AND issuer=my_ca_id)
        
        revoked_cert = x509.RevokedCertificateBuilder().serial_number(
            item['serial']
        ).revocation_date(
            item['date']
        ).build()
        builder = builder.add_revoked_certificate(revoked_cert)

    crl = builder.sign(
        private_key=issuer_key, algorithm=hashes.SHA256(),
    )

    # Save CRL
    base = storage.ensure_storage_dirs(issuer_env)
    path = f"{base}/{issuer_name}.crl"
    with open(path, "wb") as f:
        f.write(crl.public_bytes(serialization.Encoding.PEM))
    
    return path
