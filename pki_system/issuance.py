import datetime
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID
from . import storage, ca

def issue_certificate(common_name, issuer_name, issuer_env="intermediate", issuer_pass=None, key_pass=None, validity_days=365):
    """Issues a leaf certificate signed by an issuer (Intermediate CA)."""
    
    # 1. Load Issuer
    issuer_key = storage.load_private_key(issuer_name, issuer_env, issuer_pass)
    issuer_cert = storage.load_certificate(issuer_name, issuer_env)

    # 2. Generate Leaf Key
    leaf_key = ca.generate_key_pair(2048)
    leaf_public_key = leaf_key.public_key()

    # 3. Build Cert
    builder = x509.CertificateBuilder()
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    
    builder = builder.subject_name(subject)
    builder = builder.issuer_name(issuer_cert.subject)
    builder = builder.public_key(leaf_public_key)
    builder = builder.serial_number(x509.random_serial_number())
    builder = builder.not_valid_before(datetime.datetime.now(datetime.timezone.utc))
    builder = builder.not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=validity_days)
    )

    # Extensions for End Entity
    builder = builder.add_extension(
        x509.BasicConstraints(ca=False, path_length=None), critical=True,
    )
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=True, # Typically for TLS
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False, # Leafs don't sign CRLs
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    # Extended Key Usage (Server Auth, Client Auth)
    builder = builder.add_extension(
        x509.ExtendedKeyUsage([
            x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
            x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
        ]),
        critical=False
    )
    
    builder = builder.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(leaf_public_key),
        critical=False
    )
    builder = builder.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
        critical=False
    )

    # Sign with Issuer
    certificate = builder.sign(
        private_key=issuer_key, algorithm=hashes.SHA256(),
    )

    # Save
    safe_name = common_name.replace(" ", "_").replace("*", "wildcard").lower()
    storage.save_private_key(safe_name, leaf_key, "leafs", key_pass)
    storage.save_certificate(safe_name, certificate, "leafs")

    storage.register_certificate(certificate.serial_number, common_name, "leafs", certificate.not_valid_after_utc)

    return safe_name
