"""ssl-cert 1.1.2 make-ssl-cert'in kurulumda urettigi snakeoil sertifikasi: RSA 2048, SHA-256,
3650 gun, CN = sunucu adi, subjectAltName DNS:sunucu adi (ssl-cert make-ssl-cert + ssleay.cnf).
Kurulum ani: yem-ekle.py KURULUM - 20 sn (2023-09-14 10:11:40 UTC). Bir kez calistirildi."""
import datetime as dt, sys
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
HFS, AD = sys.argv[1], "db-prod-01"
an = dt.datetime(2023, 9, 14, 10, 11, 40, tzinfo=dt.timezone.utc)
k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ad = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, AD)])
c = (x509.CertificateBuilder().subject_name(ad).issuer_name(ad).public_key(k.public_key())
     .serial_number(x509.random_serial_number()).not_valid_before(an)
     .not_valid_after(an + dt.timedelta(days=3650))
     .add_extension(x509.SubjectAlternativeName([x509.DNSName(AD)]), critical=False)
     .sign(k, hashes.SHA256()))
open(f"{HFS}/etc/ssl/certs/ssl-cert-snakeoil.pem", "wb").write(c.public_bytes(ser.Encoding.PEM))
open(f"{HFS}/etc/ssl/private/ssl-cert-snakeoil.key", "wb").write(
    k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
