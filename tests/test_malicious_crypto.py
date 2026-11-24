import unittest
from unittest import TestCase
import sys
from pathlib import Path

# Añade la carpeta raíz (Trabajo_Cripto) al path de Python
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from crypto_utils import CryptoUtils
from cliente import Cliente
from servidor import Servidor
from cryptography.hazmat.primitives import serialization
from cryptography import x509
from junta_electoral import JuntaElectoral
from autenticacion import Votante, RegistroCenso
from exceptions import AuthError, RegisterError
from atack_crypto import Attacker
import cryptography
from cryptography.exceptions import InvalidSignature

NOMBRE_TEST = "test"

class TestMaliciousCrypto(TestCase):
    
    def setUp(self):
        self.censo = RegistroCenso(NOMBRE_TEST)
        self.junta = JuntaElectoral(NOMBRE_TEST, self.censo)
        self.root_pem = self.junta.root_certificate.public_bytes(serialization.Encoding.PEM)  # Cargar el certificado raíz preinstalado en todos los clientes
        self.root_cert = x509.load_pem_x509_certificate(self.root_pem)  # Cargar el certificado raíz como objeto x509
        self.servidor = Servidor(NOMBRE_TEST,"contraseñaTEST123!")
        self.cliente = Cliente(NOMBRE_TEST)
        
        # Registrar un votante para las pruebas
        self.censo.register("nombre_test","contaseñaMAYÚSCULAS123@", self.cliente.signature_public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        reto = self.censo.begin_login("nombre_test", "contaseñaMAYÚSCULAS123@")
        signature = self.cliente.sign_login_challenge("test", "nombre_test", reto)
        self.token = self.censo.complete_login("nombre_test", signature)

        self.attacker = Attacker()
    
    def test_CSR_modification(self):
        """Prueba que un atacante no puede modificar un CSR (Certificate Signing Request) para obtener un certificado válido de la junta electoral."""
        csr = self.cliente.create_certificate_request()

        
        with self.subTest("Modificación del uso de clave en el CSR"):
            modified_key_usage_csr = self.attacker.modify_CSR_key_usage(self.cliente.signature_private_key, csr)
            with self.assertRaises(RegisterError):
                self.junta.check_CSR_validity(modified_key_usage_csr)
        
        with self.subTest("Modificación de la clave pública en el CSR"):
            modified_public_key_csr = self.attacker.modify_CSR_public_key(csr)
            # Una modificación de la clave pública solo debe de ser detectada en el caso de los votantes(cuando la clave de registro no coincide con la clave pública del CSR).
            with self.assertRaises(RegisterError):
                self.junta.issue_voter_certificate(self.token, modified_public_key_csr)
                
        with self.subTest("Modificación de la firma del CSR"):
            modified_signature_csr = self.attacker.modify_CSR_signature(csr)
            with self.assertRaises(RegisterError):
                self.junta.check_CSR_validity(modified_signature_csr)
                
        with self.subTest("Modificación del contenido de la CSR"):
            modified_csr = self.attacker.corrupt_CSR(csr)
            with self.assertRaises(RegisterError):
                self.junta.check_CSR_validity(modified_csr)
        
        with self.subTest("Uso de una clave no válida para firmar la CSR"):
            invalid_key_csr = self.attacker.modify_CSR_public_key_formation(csr)
            with self.assertRaises(RegisterError):
                self.junta.check_CSR_validity(invalid_key_csr)
    
    def test_certificate_modification(self):
        """Prueba que un atacante no puede modificar un certificado emitido por la junta electoral para obtener acceso no autorizado."""
        csr = self.cliente.create_certificate_request()
        cert_pem = self.junta.issue_voter_certificate(self.token, csr)
        
        with self.subTest("Modificación del emisor del certificado emitido por la junta electoral"):
            modified_cert = self.attacker.modify_certificate_issuer(self.junta.sign_private_key, cert_pem) # type: ignore
            with self.assertRaises(ValueError):
                self.cliente.validate_recieved_certificate(modified_cert)
                
        with self.subTest("Modificación de la clave usada para la firma del certificado emitido por la junta electoral"):
            modified_cert = self.attacker.modify_certificate_signature(cert_pem) # type: ignore
            with self.assertRaises(InvalidSignature):
                self.cliente.validate_recieved_certificate(modified_cert)
                
        with self.subTest("Modificación de la fecha de expiración del certificado emitido por la junta electoral"):
            modified_cert = self.attacker.modify_certificate_expiration(self.junta.sign_private_key, cert_pem) # type: ignore
            with self.assertRaises(ValueError):
                self.cliente.validate_recieved_certificate(modified_cert)
        
        with self.subTest("Modificación del contenido del certificado emitido por la junta electoral"):
            modified_cert = self.attacker.modify_certificate_content(cert_pem) # type: ignore
            with self.assertRaises(InvalidSignature):
                self.cliente.validate_recieved_certificate(modified_cert)
                
        with self.subTest("Modificación de los bits de la firma del certificado emitido por la junta electoral"):
            modified_cert = self.attacker.modify_certificate_signature_bits(cert_pem) # type: ignore
            with self.assertRaises(InvalidSignature):
                self.cliente.validate_recieved_certificate(modified_cert)
                
    
    def test_server_client_message_modification(self):
        request = self.servidor.create_certificate_request(self.servidor.encryption_public_key, "encryption")
        certificate = self.junta.issue_server_certificate(request, 365)
        
        with self.subTest("Modificación de la clave pública del servidor en el mensaje de comunicación"):
            modified_key = self.attacker.modify_server_message_public_key()
            with self.assertRaises(ValueError):
                self.cliente.validate_key_certificate_pair(certificate, modified_key)
        
        


    def test_token_modification(self):
        """Prueba que un atacante no puede modificar un token de autenticación para obtener acceso no autorizado."""
        modified_token = self.attacker.modify_token(self.token)
        csr = self.cliente.create_certificate_request()
        
        with self.subTest("Modificación del token de autenticación"):
            with self.assertRaises(AuthError):
                self.junta.issue_voter_certificate(modified_token, csr)

if __name__ == "__main__":
    unittest.main()