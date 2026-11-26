from crypto_utils import CryptoUtils
from cryptography.hazmat.primitives import serialization
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
import datetime
import secrets
import os 
import logging
from autenticacion import Votante, RegistroCenso
from exceptions import AuthError, RegisterError
from almacenam_claves import save_private_key, load_private_key

logger = logging.getLogger("evoto.crypto")

class JuntaElectoral:
    def __init__(self, election_id: str, censo: RegistroCenso, key_path: str | None = None, password: str | None = None):
        self.crypto = CryptoUtils()
        # PAR DE FIRMA. Par de claves usadas para emitir el certificado raíz autofirmado.
        if key_path is not None:
            if not password:
                raise ValueError("Se requiere una contraseña para proteger la clave privada de la Junta Electoral.")
            if os.path.exists(key_path):
                self.sign_private_key = load_private_key(key_path, password)
                self.sign_public_key = self.sign_private_key.public_key()
            else:
                os.makedirs(os.path.dirname(os.path.abspath(key_path)), exist_ok=True)
                self.sign_private_key, self.sign_public_key = self.crypto.generate_long_term_asymmetric_key_pair()
                logger.info("Junta Electoral: clave privada de firma creada (RSA-4096)")
                save_private_key(self.sign_private_key, key_path, password)
        else:
            self.sign_private_key, self.sign_public_key = self.crypto.generate_long_term_asymmetric_key_pair()
            logger.info("Junta Electoral: clave privada de firma creada (RSA-4096)")
        
        # CERTIFICADO AUTOFIRMADO DE CONFIANZA. Este certificado se preinstala en todos los clientes.
        self.root_certificate = self.issue_root_certificate()
        self.store_root_certificate(self.root_certificate)
        
        # CENSO ELECTORAL. Diccionario que almacena los votantes registrados. La clave es el nombre del votante y el valor es un objeto Votante que contiene la información del votante.
        self.censo_electoral = censo
        
    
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
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)  # subject == issuer: autofirmado
            .public_key(self.sign_public_key) # type: ignore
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
            .sign(self.sign_private_key, hashes.SHA256()) #type: ignore
        )
        logger.info("Junta Electoral: certificado raíz autofirmado emitido (CN='Junta Electoral - Raíz')")
        return cert
        
    def store_root_certificate(self, root_certificate: x509.Certificate):
        """Almacenar el certificado raíz autofirmado en un archivo. Este certificado se va a preinstalar en todos los clientes para que puedan verificar la autenticidad de los certificados emitidos por la junta electoral"""
        with open("root_certificate.pem", "wb") as f:
            f.write(root_certificate.public_bytes(serialization.Encoding.PEM))
            
    def issue_voter_certificate(self, token: str, csr_pem: bytes, validity_days: int = 365) -> bytes:
        """El votante debe solicitar un certificado sobre su clave pública de firma.
        La junta electoral debe comprobar que está bien formado y que cumple con una serie de requisitos"""
        key_usage, public_key = self.check_CSR_validity(csr_pem) # Comprobar que la CSR está bien formada.
        if not key_usage.digital_signature: # Comprobar que el certificado es de firma.
            raise RegisterError("El certificado solicitado no es de firma")
        if key_usage.key_encipherment or key_usage.key_cert_sign or key_usage.crl_sign or key_usage.key_agreement or key_usage.data_encipherment or key_usage.content_commitment or key_usage.key_encipherment:
            raise RegisterError("El certificado solicitado no es de firma")
        pseudonimo = secrets.token_hex(16) # IMPORTANTE: no se incluye el nombre del votante por razones de privacidad. Se incluye un número aleatorio que actuará como pseudonimo
        name = self._build_name(f"Votante {pseudonimo}")
        
        # Tras todas las comprobaciones de la solicitud de certificado, se debe comprobar que el votante tiene derecho a recibir un certificado de firma. El votante envía su token de sesión para la validación
        user_id = self.censo_electoral.claim_certificate_right(token, public_key) # Esta función comprueba que el votante tiene derecho a recibir un certificado de firma y marca que ya ha recibido uno. Si no tiene derecho, lanza una excepción.
        try:
            now = datetime.datetime.now(datetime.timezone.utc)
            cert = (
                x509.CertificateBuilder()
                .subject_name(name) # El certificado es emitido sobre el pseudonimo del solicitante
                .issuer_name(self.root_certificate.subject) # El certificado es emitido por la JUNTA ELECTORAL
                .public_key(public_key) # El certificado es emitido sobre la clave pública del solicitante
                .serial_number(x509.random_serial_number())
                .not_valid_before(now)
                .not_valid_after(now + datetime.timedelta(days=validity_days))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(key_usage, critical=True)
            ).sign(self.sign_private_key, hashes.SHA256()) # type: ignore
            logger.info(
                "Junta Electoral: certificado de firma emitido para votante (CN='Votante %s')",
                pseudonimo,
            )
            return cert.public_bytes(serialization.Encoding.PEM)
            # Se firma con la clave privada de firma de la junta electoral. Esto le brinda autenticidad al certificado emitido
            return cert.public_bytes(serialization.Encoding.PEM) # IMPORTANTE: Este certificado debe de ser comprobado por el votante: comprobar que ha sido emitido por la junta electoral
        except Exception as e:
            self.censo_electoral.release_certificate_right(user_id) # Si ocurre un error al emitir el certificado, se revoca el intento del votante a recibir un certificado de firma para que pueda intentarlo de nuevo. 
            raise RegisterError(f"Error al emitir el certificado: {e}")
            
    def issue_server_certificate(self, csr_pem: bytes, validity_days: int) -> bytes:
        """El servidor debe solicitar un certificado sobre su clave pública de firma y de cifrado.
        La junta electoral debe comprobar que está bien formado y que cumple con una serie de requisitos"""
        key_usage, public_key = self.check_CSR_validity(csr_pem) # Comprobar que la CSR está bien formada.
        if not (key_usage.digital_signature or key_usage.key_encipherment): # Comprobar que el certificado es de firma o de cifrado.
            raise RegisterError("El certificado solicitado no es de firma ni de cifrado")
        if key_usage.key_cert_sign or key_usage.crl_sign or key_usage.key_agreement or key_usage.data_encipherment or key_usage.content_commitment:
            raise RegisterError("El certificado solicitado no es de firma ni de cifrado")
        
        # IMPORTANTE: no existe autenticación entre el servidor y la junta electoral. Se asume que el servidor es de confianza y que no va a intentar suplantar a otro servidor.
        pseudonimo = secrets.token_hex(16) 
        name = self._build_name(f"Servidor {pseudonimo}")
        
        # IMPORTANTE: La junta electoral no hace ninguna comprobación sobre la clave pública del servidor. El servidor puede pedir el certificado sobre cualquier clave pública.
        try:
            now = datetime.datetime.now(datetime.timezone.utc)
            cert = (
                x509.CertificateBuilder()
                .subject_name(name) # El certificado es emitido sobre el pseudonimo del solicitante
                .issuer_name(self.root_certificate.subject) # El certificado es emitido por la JUNTA ELECTORAL
                .public_key(public_key) # El certificado es emitido sobre la clave pública del solicitante
                .serial_number(x509.random_serial_number())
                .not_valid_before(now)
                .not_valid_after(now + datetime.timedelta(days=validity_days))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(key_usage, critical=True)
            ).sign(self.sign_private_key, hashes.SHA256()) # type: ignore
            tipo = "firma" if key_usage.digital_signature else "cifrado"
            logger.info(
                "Junta Electoral: certificado de %s emitido para servidor (CN='Servidor %s')",
                tipo,
                pseudonimo,
            )
            return cert.public_bytes(serialization.Encoding.PEM)
            # Se firma con la clave privada de firma de la junta electoral. Esto le brinda autenticidad al certificado emitido
            return cert.public_bytes(serialization.Encoding.PEM) # IMPORTANTE: Este certificado debe de ser comprobado por el servidor: comprobar que ha sido emitido por la junta electoral
        except Exception as e:
            raise RegisterError(f"Error al emitir el certificado: {e}")
        
    def check_CSR_validity(self, csr_pem: bytes):
        """Comprueba que la CSR es válida y cumple con los requisitos de seguridad"""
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
        elif not key_usage.digital_signature and not key_usage.key_encipherment:
            raise RegisterError("Se debe especificar al menos un uso de clave: firmar o cifrar")
        
        if key_usage.key_cert_sign or key_usage.crl_sign:
            raise RegisterError("No está permitido emitir certificados de votante con privilegios de CA")
        
        for ext in csr.extensions:
            if isinstance(ext.value, x509.BasicConstraints):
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
        
        return key_usage, public_key