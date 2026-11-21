from crypto_utils import CryptoUtils
from cryptography.hazmat.primitives import serialization
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
import datetime
import secrets
import os 
from exceptions import RegisterError

class JuntaElectoral:
    def __init__(self):
        self.crypto = CryptoUtils()
        # PAR DE FIRMA. Par de claves usadas para emitir el certificado raíz autofirmado.
        self.sign_private_key, self.sign_public_key = self.crypto.generate_long_term_asymmetric_key_pair() 
        
        # CERTIFICADO AUTOFIRMADO DE CONFIANZA. Este certificado se preinstala en todos los clientes.
        self.root_certificate = self.issue_root_certificate()
        self.store_root_certificate(self.root_certificate)
        
    
    @staticmethod
    def _build_name(common_name: str) -> x509.Name:
        return x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Junta Electoral"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ])
 
    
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
        
    def store_root_certificate(self, root_certificate: x509.Certificate):
        """Almacenar el certificado raíz autofirmado en un archivo. Este certificado se va a preinstalar en todos los clientes para que puedan verificar la autenticidad de los certificados emitidos por la junta electoral"""
        with open("root_certificate.pem", "wb") as f:
            f.write(root_certificate.public_bytes(serialization.Encoding.PEM))
            
            
    def check_issue_certificate(self, csr_pem: bytes, validity_days: int) -> bytes:
        """El votante debe solicitar un certificado sobre su clave pública de firma.
        La junta electoral debe comprobar que está bien formado y que cumple con una serie de requisitos"""
        # Cargar el certificado
        try:
            csr = x509.load_pem_x509_csr(csr_pem)
        except ValueError:
            raise RegisterError("CSR mal formada")
        
        try:
            key_usage_extension = csr.extensions.get_extension_for_oid(
                ExtensionOID.KEY_USAGE
            )
        except x509.ExtensionNotFound:
            raise RegisterError("La CSR no especifica el uso del certificado (KeyUsage)")

        if not isinstance(key_usage_extension.value, x509.KeyUsage):
            raise RegisterError("La extensión KeyUsage no es válida")
        
        key_usage = key_usage_extension.value
        
        if key_usage.digital_signature and key_usage.key_encipherment:
            raise RegisterError("No se puede emitir un certificado que sea para firmar y cifrar a la vez")
        # PUEDE SER que haga falta añadir más comprobaciones de seguridad respecto al uso del certificado.
        elif not key_usage.digital_signature and not key_usage.key_encipherment:
            raise RegisterError("Se debe especificar al menos un uso de clave: firmar o cifrar")
        
        if key_usage.key_cert_sign or key_usage.crl_sign:
            raise RegisterError("No está permitido emitir certificados de votante con privilegios de CA")
        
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
        

        # Construir el nombre del certificado emitido. NO SE SI ESTA INCOMPLETO
        cn_attrs = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not cn_attrs:
            raise RegisterError("No se encontró el atributo COMMON_NAME en la CSR")
        solicitante = cn_attrs[0].value if cn_attrs else None
        if solicitante is None:
            raise RegisterError("No se pudo obtener el nombre del solicitante de la CSR")
        elif solicitante == "Servidor":
            pseudonimo = secrets.token_hex(16) # IMPORTANTE: no se incluye el nombre del servidor por razones de privacidad. Se incluye un número aleatorio que actuará como pseudonimo
            name = self._build_name(f"Servidor {pseudonimo}")
        else:
            pseudonimo = secrets.token_hex(16) # IMPORTANTE: no se incluye el nombre del votante por razones de privacidad. Se incluye un número aleatorio que actuará como pseudonimo 
            name = self._build_name(f"Votante {pseudonimo}")
        
        now = datetime.datetime.now(datetime.timezone.utc)
        
        cert = (
            x509.CertificateBuilder()
            .subject_name(name) # El certificado es emitido sobre el nombre del solicitante
            .issuer_name(self.root_certificate.subject) # El certificado es emitido por la JUNTA ELECTORAL
            .public_key(public_key) # El certificado es emitido sobre la clave pública del solicitante
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=validity_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(key_usage, critical=True)
            .sign(self.sign_private_key, hashes.SHA256()) # Se firma con la clave privada de firma de la junta electoral. Esto le brinda autenticidad al certificado emitido
        )
        return cert.public_bytes(serialization.Encoding.PEM) # IMPORTANTE: Este certificado debe de ser comprobado por el votante: comprobar que ha sido emitido por la junta electoral