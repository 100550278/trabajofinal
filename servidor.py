from crypto_utils import CryptoUtils
from cryptography.hazmat.primitives import serialization
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
import datetime
import secrets
import os 
from exceptions import RegisterError

class Servidor:
    def __init__(self, election_id: str):
        self.crypto = CryptoUtils()
        self.election_id = election_id
        # PAR DE FIRMA. Par de claves usadas para emitir y validar certificados. 
        self.sign_private_key, self.sign_public_key = self.crypto.generate_long_term_asymmetric_key_pair() 

        # PAR DE CIFRADO. La clave pública del servidor se va a reutilizar para cifrar todos los votos de una convocatoria electoral. La clave privada del servidor se va a reutilizar para descifrar todos los votos.
        self.encryption_private_key, self.encryption_public_key = self.crypto.generate_rsa_key_pair()

        # CERTIFICADO DE RAÍZ AUTOFIRMADO. Este es el certificado que da confianza a todas las claves públicas 
        self.root_certificate = self.issue_root_certificate()
        self.store_root_certificate(self.root_certificate)

        # CERTIFICADO DE CLAVE PÚBLICA DE CIFRADO. Este certificado es firmado por el servidor mediante su clave privada de firma. El certificado es autenticado por la junta electoral
        self.encryption_certificate = self.issue_encryption_certificate()

    @staticmethod
    def _build_name(common_name: str) -> x509.Name:
        return x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Junta Electoral"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ])
    
    def decrypt_symmetric_key(self, private_key, encrypted_symmetric_key):
        # Descifrar la clave simétrica utilizando la clave privada del servidor
        return self.crypto.decrypt_symmetric_key(self.encryption_private_key, encrypted_symmetric_key)

    def decrypt_vote(self, symmetric_key, nonce, ciphertext, associated_data):
        # Descifrar el voto utilizando la clave simétrica
        vote = self.crypto.decrypt_vote(symmetric_key, nonce, ciphertext, associated_data)
        return vote

    def send_public_key(self):
        # Enviar la clave pública del servidor al cliente
        return self.encryption_public_key

    # Emitir certificados es responsabilidad única del servidor. Por ello, el cliente no puede ejecutar la función y no se incluye en el módulo de criptografía
    def issue_root_certificate(self, validity_days: int = 365) -> x509.Certificate:
        """ Este es el certificado autofirmado por la junta electoral. Se considera a la junta electoral como la entidad de certificación de confianza. 
        Este certificado se emite sobre la clave pública de firma, la cual servirá para firmar todas las demás claves públicas """
        name = self._build_name("Junta Electoral - Raíz")
        now = datetime.datetime.now(datetime.timezone.utc)
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)  # subject == issuer: autofirmado
            .public_key(self.sign_public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=validity_days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, key_cert_sign=True, crl_sign=False,
                    content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .sign(self.sign_private_key, hashes.SHA256())
        )

    def issue_encryption_certificate(self, validity_days: int = 30) -> x509.Certificate:
        """Emite un certificado que vincula la clave pública RSA de cifrado
        con la junta, firmado con la clave de firma"""
        now = datetime.datetime.now(datetime.timezone.utc)

        return (
            x509.CertificateBuilder()
            .subject_name(self._build_name(f"Junta Electoral - Cifrado - {self.election_id}"))
            .issuer_name(self.root_certificate.subject) # El certificado es emitido por la junta electoral y validado por el certificado de raíz autofirmado.
            .public_key(self.encryption_public_key)  # La clave que se certifica
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=validity_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False, key_cert_sign=False, crl_sign=False,
                    content_commitment=False, key_encipherment=True,  # RSA: cifrar claves
                    data_encipherment=False, key_agreement=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .sign(self.sign_private_key, hashes.SHA256())
        )

    def issue_voter_certificate(self, csr_pem: bytes, validity_days: int = 30) -> bytes:
        """El votante debe solicitar un certificado sobre su clave pública de firma.
        La junta electoral debe comprobar que está bien formado y que cumple con una serie de requisitos"""
        # Cargar el certificado
        try:
            csr = x509.load_pem_x509_csr(csr_pem)
        except ValueError:
            raise RegisterError("CSR mal formada")

        # Verificar la firma del certificado (prueba de posesión de la clave privada)
        if not csr.is_signature_valid:
            raise RegisterError("Firma de la CSR inválida")

        # Comprobamos que se se esta emitiendo el certificado sobre una clave pública válida
        public_key = csr.public_key()
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise RegisterError("Se exige una clave RSA")
        if public_key.key_size < 2048:
            raise RegisterError(f"Clave RSA demasiado corta (mínimo {2048} bits)")
        if public_key.public_numbers().e != 65537:
            raise RegisterError("Exponente público no permitido (se exige 65537)")

        # Emitir el certificado firmado por la clave de firma de la junta.
        pseudonimo = secrets.token_hex(16) # IMPORTANTE: no se incluye el nombre del votante por razones de privacidad. Se incluye un número aleatorio que actuará como pseudonimo 
        now = datetime.datetime.now(datetime.timezone.utc)

        cert = (
            x509.CertificateBuilder()
            .subject_name(self._build_name(f"Votante {pseudonimo}"))
            .issuer_name(self.root_certificate.subject) # El certificado es emitido por la JUNTA ELECTORAL
            .public_key(public_key) # El certificado es emitido sobre la clave pública de firma del votante
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=validity_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, key_cert_sign=False, crl_sign=False,
                    content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .sign(self.sign_private_key, hashes.SHA256()) # Se firma con la clave privada de firma de la junta electoral. Esto le brinda autenticidad al certificado emitido
        )
        return cert.public_bytes(serialization.Encoding.PEM) # IMPORTANTE: Este certificado debe de ser comprobado por el votante: comprobar que ha sido emitido por la junta electoral

    def store_root_certificate(self, root_certificate: x509.Certificate):
        """Todos los clientes reciben el certificado de confianza como un fichero """
        with open("root_certificate.pem", "wb") as f:
            f.write(root_certificate.public_bytes(serialization.Encoding.PEM))
    
    def send_encryption_certificate(self) -> bytes:
        """El votante recibe el certificado que autentica la clave pública RSA de cifrado."""
        # IMPORTANTE: No se si hay que cifrar 
        return self.encryption_certificate.public_bytes(serialization.Encoding.PEM)


    def check_legitimate_voter(self):
        pass

    def validate_user_signature(self, user_public_key, signature, message):
        pass
 
    
