import datetime
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from . import storage

def generate_key_pair(key_size=4096):
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )

def create_root_ca(common_name, key_pass=None):
    """Generates a self-signed Root CA."""
    private_key = generate_key_pair()
    public_key = private_key.public_key()

    builder = x509.CertificateBuilder()
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    
    builder = builder.subject_name(subject)
    builder = builder.issuer_name(issuer)
    builder = builder.public_key(public_key)
    builder = builder.serial_number(x509.random_serial_number())
    builder = builder.not_valid_before(datetime.datetime.now(datetime.timezone.utc))
    builder = builder.not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3650)
    ) # 10 years

    # CA Extensions
    builder = builder.add_extension(
        x509.BasicConstraints(ca=True, path_length=None), critical=True,
    )
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    builder = builder.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(public_key),
        critical=False
    )

    certificate = builder.sign(
        private_key=private_key, algorithm=hashes.SHA256(),
    )

    # Save
    safe_name = common_name.replace(" ", "_").lower()
    storage.save_private_key(safe_name, private_key, "root", key_pass)
    storage.save_certificate(safe_name, certificate, "root")
    
    storage.register_certificate(certificate.serial_number, common_name, "root", certificate.not_valid_after_utc)

    return safe_name

def create_intermediate_ca(common_name, parent_name, parent_env, parent_pass=None, key_pass=None):
    """Generates an Intermediate CA signed by the parent."""
    # 1. Load Parent
    parent_key = storage.load_private_key(parent_name, parent_env, parent_pass)
    parent_cert = storage.load_certificate(parent_name, parent_env)

    # 2. Generate My Key
    my_key = generate_key_pair()
    my_public_key = my_key.public_key()

    # 3. Build Cert
    builder = x509.CertificateBuilder()
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])
    
    builder = builder.subject_name(subject)
    builder = builder.issuer_name(parent_cert.subject)
    builder = builder.public_key(my_public_key)
    builder = builder.serial_number(x509.random_serial_number())
    builder = builder.not_valid_before(datetime.datetime.now(datetime.timezone.utc))
    builder = builder.not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1825)
    ) # 5 years

    # Extensions
    builder = builder.add_extension(
        x509.BasicConstraints(ca=True, path_length=0), critical=True,
    )
    builder = builder.add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    builder = builder.add_extension(
        x509.SubjectKeyIdentifier.from_public_key(my_public_key),
        critical=False
    )
    builder = builder.add_extension(
        x509.AuthorityKeyIdentifier.from_issuer_public_key(parent_key.public_key()),
        critical=False
    )

    # Sign with Parent!
    certificate = builder.sign(
        private_key=parent_key, algorithm=hashes.SHA256(),
    )

    # Save
    safe_name = common_name.replace(" ", "_").lower()
    storage.save_private_key(safe_name, my_key, "intermediate", key_pass)
    storage.save_certificate(safe_name, certificate, "intermediate")

    storage.register_certificate(certificate.serial_number, common_name, "intermediate", certificate.not_valid_after_utc)

    return safe_name
