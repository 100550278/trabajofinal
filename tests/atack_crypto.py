import cryptography
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID
import datetime
import os
import base64
from exceptions import RegisterError
from crypto_utils import CryptoUtils

class Attacker():
    def __init__(self):
        self.crypto = CryptoUtils()
        
    
    def modify_certificate_issuer(self, private_key: rsa.RSAPrivateKey, original_certificate: bytes) -> bytes:
        """Modifica el certificado original para que sea inválido. El certificado modificado será emitido por una entidad no válida"""
        # Cargar el certificado original
        cert = x509.load_pem_x509_certificate(original_certificate)
        
        # Crear un nuevo certificado con un emisor diferente (una entidad no válida)
        new_issuer = x509.Name([
            x509.NameAttribute(x509.NameOID.COMMON_NAME, u"Entidad No Válida"),
        ])
        modified_certificate = x509.CertificateBuilder().subject_name(
            cert.subject
        ).issuer_name(
            new_issuer
        ).public_key(
            cert.public_key()
        ).serial_number(
            cert.serial_number
        ).not_valid_before(
            cert.not_valid_before_utc
        ).not_valid_after(
            cert.not_valid_after_utc
        ).sign(private_key=private_key, algorithm=hashes.SHA256())
        
        return modified_certificate.public_bytes(serialization.Encoding.PEM)
    
    def modify_certificate_signature(self,original_certificate: bytes) -> bytes:
        """Modifica la firma del certificado original para que sea inválida. Se vuelve a firmar el certificado con una clave privada diferente"""
        # Cargar el certificado original
        cert = x509.load_pem_x509_certificate(original_certificate)
        

        # Crear un nuevo certificado con la misma información pero firmado con una clave privada diferente
        modified_certificate = x509.CertificateBuilder().subject_name(
            cert.subject
        ).issuer_name(
            cert.issuer
        ).public_key(
            cert.public_key()
        ).serial_number(
            cert.serial_number
        ).not_valid_before(
            cert.not_valid_before_utc
        ).not_valid_after(
            cert.not_valid_after_utc
        ).add_extension(cert.extensions.get_extension_for_class(x509.BasicConstraints).value, critical=True
        ).add_extension(cert.extensions.get_extension_for_class(x509.KeyUsage).value, critical=True
        ).sign(private_key=self.crypto.generate_rsa_key_pair()[0], algorithm=hashes.SHA256())
        
        return modified_certificate.public_bytes(serialization.Encoding.PEM)
    
    def modify_certificate_expiration(self, private_key: rsa.RSAPrivateKey, original_certificate: bytes) -> bytes:
        """Modifica la fecha de expiración del certificado original para que sea inválida."""
        # Cargar el certificado original
        cert = x509.load_pem_x509_certificate(original_certificate)
        
        now = datetime.datetime.now(datetime.timezone.utc)
        
        # Crear un nuevo certificado con la misma información pero con una fecha de expiración en el pasado
        modified_certificate = x509.CertificateBuilder().subject_name(
            cert.subject
        ).issuer_name(
            cert.issuer
        ).public_key(
            cert.public_key()
        ).serial_number(
            cert.serial_number
        ).not_valid_before(now - datetime.timedelta(days=20)
        ).not_valid_after(now - datetime.timedelta(days=10)
        ).add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True
        ).add_extension(cert.extensions.get_extension_for_class(x509.KeyUsage).value,
            critical=True
        ).sign(private_key=private_key, algorithm=hashes.SHA256())
        
        return modified_certificate.public_bytes(serialization.Encoding.PEM)
    
    def modify_certificate_content(self, original_certificate: bytes) -> bytes:
        """Simula un atacante que intercepta el certificado y modifica solo el número de serie,
        sin tener la clave de la CA. La firma original se conserva, por lo que ya no es válida."""
        cert = x509.load_pem_x509_certificate(original_certificate)
        der = bytearray(cert.public_bytes(serialization.Encoding.DER))

        # Codificación DER del serial: INTEGER con signo, en big-endian
        longitud = (cert.serial_number.bit_length() + 8) // 8
        serial_bytes = cert.serial_number.to_bytes(longitud, "big")

        # El serial aparece una sola vez, dentro del tbsCertificate (que va antes de la firma)
        posicion = bytes(der).find(serial_bytes)
        if posicion == -1:
            raise ValueError("No se encontró el número de serie en el DER")

        # Cambiamos el último byte del serial. La longitud no varía, así que la estructura DER sigue siendo válida.
        der[posicion + longitud - 1] ^= 0x01

        modified = x509.load_der_x509_certificate(bytes(der))
        return modified.public_bytes(serialization.Encoding.PEM)
    
    def modify_certificate_signature_bits(self, original_certificate: bytes) -> bytes:
        """Simula un atacante que intercepta el certificado y altera un bit de la firma.
        El contenido (tbsCertificate) no cambia, solo la firma."""
        cert = x509.load_pem_x509_certificate(original_certificate)
        der = bytearray(cert.public_bytes(serialization.Encoding.DER))

        # La firma está al final del DER. La localizamos buscando su valor exacto.
        firma = cert.signature
        posicion = bytes(der).rfind(firma)
        if posicion == -1:
            raise ValueError("No se encontró la firma en el DER")

        # Cambiamos un bit en mitad del valor de la firma (la estructura DER no se toca)
        der[posicion + len(firma) // 2] ^= 0x01

        modified = x509.load_der_x509_certificate(bytes(der))
        return modified.public_bytes(serialization.Encoding.PEM)
    
    
    # IMPORTANTE:No se si tiene sentido cambiar el subject, ya que se usan pseudonimos para los votantes y servidores.

    def modify_CSR_key_usage(self, private_key, original_csr: bytes) -> bytes:
        """Modifica la solicitud de certificado original para que sea inválida. Cambiamos el uso del certificado a uno no válido"""
        # Obtener los atributos de la solicitud de certificado original
        csr = x509.load_pem_x509_csr(original_csr)
        
        # Crear un nuevo uso de clave (KeyUsage) modificado para que sea inválido
        invalid_key_usage = x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,  
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=True,  # Cambiamos a True para que sea inválido
            encipher_only=False,
            decipher_only=False,
        )
        
        # Construir una nueva solicitud de certificado con el uso de clave modificado y los demás atributos de la solicitud original
        modified_csr = x509.CertificateSigningRequestBuilder().subject_name(
            csr.subject
        ).add_extension(
            invalid_key_usage, critical=True
        ).sign(private_key=private_key, algorithm=hashes.SHA256())
        
        return modified_csr.public_bytes(serialization.Encoding.PEM)
    
    def modify_CSR_public_key(self, original_csr: bytes) -> bytes:
        """Modifica la clave pública de la solicitud de certificado original para que sea inválida. Cambiamos la clave pública a una diferente"""
        # Este método solo funciona para votantes. Un servidor puede pedir un certificado sobre cualquier clave pública.
        
        # Obtener los atributos de la solicitud de certificado original
        csr = x509.load_pem_x509_csr(original_csr)
        
        # Generar una nueva clave pública (por ejemplo, generando un nuevo par de claves)
        new_private_key, _ = self.crypto.generate_rsa_key_pair()
        
        # Construir una nueva solicitud de certificado con la nueva clave pública y los demás atributos de la solicitud original
        modified_csr = x509.CertificateSigningRequestBuilder().subject_name(
            csr.subject
        ).add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ), critical=True
        ).sign(private_key=new_private_key, algorithm=hashes.SHA256())
        
        return modified_csr.public_bytes(serialization.Encoding.PEM)
    
    def modify_CSR_public_key_formation(self, original_csr: bytes) -> bytes:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=1024) # Generar una clave privada con un tamaño inválido
        
        # Obtener los atributos de la solicitud de certificado original
        csr = x509.load_pem_x509_csr(original_csr)
        
        # Construir una nueva solicitud de certificado con la nueva clave pública y los demás atributos de la solicitud original
        modified_csr = x509.CertificateSigningRequestBuilder().subject_name(
            csr.subject
        ).add_extension(
            csr.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value, critical=True
        ).sign(private_key=private_key, algorithm=hashes.SHA256())
        
        return modified_csr.public_bytes(serialization.Encoding.PEM)
    
    def corrupt_CSR(self, original_csr: bytes) -> bytes:
        """Corrompe la solicitud de certificado original para que sea inválida. Por ejemplo, cambiando un byte del CSR."""
        csr = x509.load_pem_x509_csr(original_csr)
        der_bytes = csr.public_bytes(serialization.Encoding.DER)
        
        modified_der_bytes = der_bytes[: len(der_bytes)//2]
        
        corrupt_b64 = base64.encodebytes(modified_der_bytes)
        
        return b"-----BEGIN CERTIFICATE REQUEST-----\n" + corrupt_b64 + b"-----END CERTIFICATE REQUEST-----\n"
    
    def modify_CSR_signature(self, original_csr: bytes) -> bytes:
        """Modifica la firma de la solicitud de certificado original para que sea inválida."""
        csr = x509.load_pem_x509_csr(original_csr)
        
        der_bytes = bytearray(csr.public_bytes(serialization.Encoding.DER))
        der_bytes[-1] ^= 0xFF
        
        modified_csr = x509.load_der_x509_csr(bytes(der_bytes))
        
        return modified_csr.public_bytes(serialization.Encoding.PEM)
    
    def modify_server_message_public_key(self):
        """Modifica la clave pública del servidor en el mensaje de comunicación para que sea inválida. Cambiamos la clave pública a una diferente"""
        # Generar una nueva clave pública (por ejemplo, generando un nuevo par de claves)
        new_private_key, new_public_key = self.crypto.generate_rsa_key_pair()
        
        return new_public_key

    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
    
        
    def modify_token(self, original_token: str) -> str:
        """Modifica el token original para que sea inválido. Por ejemplo, cambiando un byte del token."""
        # Convertir el token original a bytes
        token_bytes = bytearray(original_token.encode('utf-8'))

        # Modificar un byte del token (por ejemplo, el primer byte)
        token_bytes[0] ^= 0xFF  # Cambiar el primer byte usando XOR con 0xFF

        # Convertir la lista de bytes modificada de nuevo a una cadena
        modified_token = token_bytes.decode('utf-8', errors='ignore')

        return modified_token
    
    def modify_signature(self, original_signature: bytes) -> bytes:
        """Modifica la firma original para que sea inválida. Por ejemplo, cambiando un byte de la firma."""
        # Convertir la firma original a una lista de bytes
        signature_bytes = bytearray(original_signature)

        # Modificar un byte de la firma (por ejemplo, el primer byte)
        signature_bytes[0] ^= 0xFF  # Cambiar el primer byte usando XOR con 0xFF

        # Convertir la lista de bytes modificada de nuevo a bytes
        modified_signature = bytes(signature_bytes)

        return modified_signature
    
    def modify_encrypted_message(self, original_message: bytes) -> bytes:
        """Modifica el voto cifrado original para que sea inválido. Por ejemplo, cambiando un byte del voto cifrado."""
        # Convertir el voto cifrado original a una lista de bytes
        encrypted_message_bytes = bytearray(original_message)

        # Modificar un byte del voto cifrado (por ejemplo, el primer byte)
        encrypted_message_bytes[0] ^= 0xFF  # Cambiar el primer byte usando XOR con 0xFF

        # Convertir la lista de bytes modificada de nuevo a bytes
        modified_encrypted_message = bytes(encrypted_message_bytes)

        return modified_encrypted_message