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

from exceptions import RegisterError
from trabajofinal.crypto_utils import CryptoUtils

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
            cert.not_valid_before
        ).not_valid_after(
            cert.not_valid_after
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
            cert.not_valid_before
        ).not_valid_after(
            cert.not_valid_after
        ).sign(private_key=self.crypto.generate_rsa_key_pair()[0], algorithm=hashes.SHA256())
        
        return modified_certificate.public_bytes(serialization.Encoding.PEM)
    
    def modify_certificate_expiration(self, private_key: rsa.RSAPrivateKey, original_certificate: bytes) -> bytes:
        """Modifica la fecha de expiración del certificado original para que sea inválida."""
        # Cargar el certificado original
        cert = x509.load_pem_x509_certificate(original_certificate)
        
        # Crear un nuevo certificado con la misma información pero con una fecha de expiración en el pasado
        modified_certificate = x509.CertificateBuilder().subject_name(
            cert.subject
        ).issuer_name(
            cert.issuer
        ).public_key(
            cert.public_key()
        ).serial_number(
            cert.serial_number
        ).not_valid_before(
            cert.not_valid_before
        ).not_valid_after(
            datetime.datetime.now() - datetime.timedelta(days=1)
        ).sign(private_key=private_key, algorithm=hashes.SHA256())
        
        return modified_certificate.public_bytes(serialization.Encoding.PEM)
    
    def modify_certificate_key_usage(self, private_key: rsa.RSAPrivateKey, original_certificate: bytes) -> bytes:
        """Modifica el uso de clave del certificado original para que sea inválido. Cambiamos el uso de clave a uno no válido"""
        # Cargar el certificado original
        cert = x509.load_pem_x509_certificate(original_certificate)
        
        # Crear un nuevo uso de clave (KeyUsage) modificado para que sea inválido
        invalid_key_usage = x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,  # Cambiamos a False para que sea inválido
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )

        # Construir un nuevo certificado con el uso de clave modificado y los demás atributos del certificado original
        modified_certificate = x509.CertificateBuilder().subject_name(
            cert.subject
        ).issuer_name(
            cert.issuer
        ).public_key(
            cert.public_key()
        ).serial_number(
            cert.serial_number
        ).not_valid_before(
            cert.not_valid_before
        ).not_valid_after(
            cert.not_valid_after
        ).add_extension(
            invalid_key_usage, critical=True
        ).sign(private_key=private_key, algorithm=hashes.SHA256())
        
        return modified_certificate.public_bytes(serialization.Encoding.PEM)
    
    # IMPORTANTE:No se si tiene sentido cambiar el subject, ya que se usan pseudonimos para los votantes y servidores.

    def modify_CSR_key_usage(self, private_key, original_csr: bytes) -> bytes:
        """Modifica la solicitud de certificado original para que sea inválida. Cambiamos el uso del certificado a uno no válido"""
        # Obtener los atributos de la solicitud de certificado original
        csr = x509.load_pem_x509_csr(original_csr)
        
        # Crear un nuevo uso de clave (KeyUsage) modificado para que sea inválido
        invalid_key_usage = x509.KeyUsage(
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,  # Cambiamos a False para que sea inválido
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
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
        new_private_key, new_public_key = self.crypto.generate_rsa_key_pair()
        
        # Construir una nueva solicitud de certificado con la nueva clave pública y los demás atributos de la solicitud original
        modified_csr = x509.CertificateSigningRequestBuilder().subject_name(
            csr.subject
        ).add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ), critical=True
        ).sign(private_key=new_private_key, algorithm=hashes.SHA256())
        
        return modified_csr.public_bytes(serialization.Encoding.PEM)
    
    def modify_signature(self, original_signature: bytes) -> bytes:
        """Modifica la firma original para que sea inválida. Por ejemplo, cambiando un byte de la firma."""
        # Convertir la firma original a una lista de bytes
        signature_bytes = bytearray(original_signature)

        # Modificar un byte de la firma (por ejemplo, el primer byte)
        signature_bytes[0] ^= 0xFF  # Cambiar el primer byte usando XOR con 0xFF

        # Convertir la lista de bytes modificada de nuevo a bytes
        modified_signature = bytes(signature_bytes)

        return modified_signature
