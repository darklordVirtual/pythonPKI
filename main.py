import click
from pki_system import ca, issuance, revocation, security, rotation

@click.group()
def cli():
    """Automated PKI System CLI"""
    pass

@cli.command()
@click.option('--name', prompt='Root CA Common Name', help='Common Name for the Root CA')
@click.option('--password', help='Password for the private key', default=None)
def init_root(name, password):
    """Initialize a new Root CA."""
    saved_name = ca.create_root_ca(name, password)
    click.echo(f"Root CA '{name}' created. Files saved in pki_store/root/")

@cli.command()
@click.option('--name', prompt='Intermediate CA Common Name', help='Common Name for the Intermediate CA')
@click.option('--parent', prompt='Parent CA Name', default='Root CA', help='Name of the signing Parent CA')
@click.option('--parent-pass', help='Password for the Parent CA key', default=None)
@click.option('--password', help='Password for the new Intermediate key', default=None)
def init_intermediate(name, parent, parent_pass, password):
    """Initialize a new Intermediate CA."""
    # We assume Parent is in 'root' if it's the Root CA, or 'intermediate' otherwise.
    # Simple logic: try finding in root first.
    # For this simple automated system, we'll mandate root->intermediate structure.
    # So parent is likely a Root CA.
    
    # Check if parent exists in root
    import os
    parent_safe = parent.replace(" ", "_").lower()
    if os.path.exists(f"pki_store/root/{parent_safe}.key"):
        parent_env = "root"
    elif os.path.exists(f"pki_store/intermediate/{parent_safe}.key"):
        parent_env = "intermediate"
    else:
        click.echo(f"Error: Parent CA '{parent}' not found in root or intermediate stores.")
        return

    saved_name = ca.create_intermediate_ca(name, parent_safe, parent_env, parent_pass, password)
    click.echo(f"Intermediate CA '{name}' created. Files saved in pki_store/intermediate/")

@cli.command()
@click.option('--name', prompt='Leaf Certificate Common Name', help='Common Name for the Leaf Certificate')
@click.option('--issuer', prompt='Issuer CA Name', default='Intermediate CA', help='Name of the signing Issuer CA')
@click.option('--issuer-pass', help='Password for the Issuer CA key', default=None)
@click.option('--days', default=365, help='Validity in days')
def issue_cert(name, issuer, issuer_pass, days):
    """Issue a Leaf Certificate."""
    issuer_safe = issuer.replace(" ", "_").lower()
    
    # Issuer should be in intermediate generally, but could be root (rare)
    import os
    if os.path.exists(f"pki_store/intermediate/{issuer_safe}.key"):
        issuer_env = "intermediate"
    elif os.path.exists(f"pki_store/root/{issuer_safe}.key"):
        issuer_env = "root"
    else:
         click.echo(f"Error: Issuer CA '{issuer}' not found.")
         return

    saved_name = issuance.issue_certificate(name, issuer_safe, issuer_env, issuer_pass, None, days)
    click.echo(f"Certificate '{name}' issued. Files saved in pki_store/leafs/")

@cli.command()
@click.option('--serial', prompt='Certificate Serial Number', help='Serial Number of certificate to revoke')
def revoke(serial):
    """Revoke a certificate."""
    try:
        if revocation.revoke_certificate(int(serial)):
             click.echo(f"Certificate {serial} marked as revoked.")
        else:
             click.echo(f"Certificate {serial} not found in registry.")
    except Exception as e:
         click.echo(f"Error revoking certificate: {e}")

@cli.command()
@click.option('--issuer', prompt='Issuer Name', help='Common Name of the CA generating the CRL')
@click.option('--password', help='Password for CA Key', default=None)
def generate_crl(issuer, password):
    """Generate a CRL for a CA."""
    safe_name = issuer.replace(" ", "_").lower()
    
    # Try finding issuer
    import os
    if os.path.exists(f"pki_store/root/{safe_name}.key"):
        env = "root"
    elif os.path.exists(f"pki_store/intermediate/{safe_name}.key"):
        env = "intermediate"
    else:
        click.echo(f"Error: Issuer CA '{issuer}' not found.")
        return

    try:
        path = revocation.generate_crl(safe_name, env, password)
        click.echo(f"CRL generated at: {path}")
    except Exception as e:
        click.echo(f"Failed to generate CRL: {e}")

@cli.command()
def audit():
    """Run a security and integrity audit."""
    click.echo("Running Security Audit...")
    
    # 1. Integrity
    anomalies = security.check_registry_integrity()
    if anomalies:
        click.echo("\n[!] Integrity Issues Found:")
        for a in anomalies:
            click.echo(f"    {a}")
    else:
        click.echo("\n[+] Registry integrity check passed.")

    # 2. Weak Keys / Protection
    weak = security.check_weak_keys()
    if weak:
        click.echo("\n[!] Key Security Issues Found:")
        for w in weak:
            click.echo(f"    {w}")
    else:
        click.echo("\n[+] Key security warnings check passed.")

    # 3. Expiry
    expiring = security.check_expiring_soon(days=30)
    if expiring:
        click.echo("\n[!] Expiration Warnings:")
        for e in expiring:
            click.echo(f"    {e}")
    else:
        click.echo("\n[+] No immediate expirations detected.")

@cli.command()
@click.option('--issuer', prompt='Issuer Name for Renewal', help='Common Name of the CA to sign new certs')
@click.option('--password', help='Password for CA Key', default=None)
@click.option('--auto-renew', is_flag=True, help='Automatically renew all expiring certs')
def monitor_rotation(issuer, password, auto_renew):
    """Check for expiring leaf certificates and optionally renew them."""
    candidates = rotation.get_rotatable_candidates(days_threshold=30)
    
    if not candidates:
        click.echo("No leaf certificates need rotation (Threshold: 30 days).")
        return

    click.echo(f"Found {len(candidates)} candidates for rotation:")
    for c in candidates:
        click.echo(f" - {c['common_name']} (Serial: {c['serial']}) Expires: {c['expiry']}")

    if auto_renew:
        click.echo(f"\nAttempting to renew using issuer '{issuer}'...")
        for c in candidates:
            click.echo(f"Renewing {c['common_name']}...")
            res, err = rotation.rotate_leaf(c['serial'], issuer, password)
            if res:
                click.echo(f"  > Success! New cert saved.")
            else:
                click.echo(f"  > Failed: {err}")
    else:
        click.echo("\nRun with --auto-renew to perform rotation.")

if __name__ == '__main__':
    cli()
