import unittest
from unittest import TestCase

import sys
from pathlib import Path

# Añade la carpeta raíz (Trabajo_Cripto) al path de Python
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from crypto_utils import CryptoUtils
from cliente import Cliente
from servidor import Servidor
from cryptography.hazmat.primitives import serialization
from cryptography import x509
from junta_electoral import JuntaElectoral


class TestCrypto(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.junta = JuntaElectoral()
        cls.root_pem = cls.junta.root_certificate.public_bytes(serialization.Encoding.PEM)  # Cargar el certificado raíz preinstalado en todos los clientes
        cls.root_cert = x509.load_pem_x509_certificate(cls.root_pem)  # Cargar el certificado raíz como objeto x509
        cls.servidor = Servidor("test")
        cls.crypto = CryptoUtils()
        
    def setUp(self):
        self.cliente = Cliente("test")
    
    def test_encryption_decryption(self):
        """Test de cifrado y descifrado de un mensaje utilizando la clave simétrica y la clave pública del servidor"""
        message = "Test"
        server_public_key = self.servidor.send_public_key()
        nonce, voto_cifrado = self.cliente.encrypt_vote(message, server_public_key)
        
        server_encrypted_symmetric_key = self.cliente.send_encrypted_session_symmetric_key()[1]  
        server_decrypted_symmetric_key = self.servidor.decrypt_symmetric_key(server_encrypted_symmetric_key) 
        
        decrypted_message = self.servidor.decrypt_vote(server_decrypted_symmetric_key, nonce, voto_cifrado, None)
        self.assertEqual(decrypted_message, message)
        
    def test_root_certficate_verification(self):
        """Test de verificación del certificado raíz autofirmado por la junta electoral"""
        root_cert = self.junta.root_certificate
        root_cert_pem = root_cert.public_bytes(serialization.Encoding.PEM)
        
        self.assertTrue(self.crypto.verify_certificate(root_cert_pem, root_cert_pem))
    
    def test_certificate_request_and_validation(self):
        """Test de creación y validación de las solicitudes de certificado de firma y cifrado por parte del servidor por la junta electoral"""
        signature_request = self.servidor.signature_request
        encryption_request = self.servidor.encryption_request
        
        signature_certificate = self.junta.check_issue_certificate(signature_request, 365)
        encryption_certificate = self.junta.check_issue_certificate(encryption_request, 365)
        
        self.assertTrue(signature_certificate)
        self.assertTrue(encryption_certificate)
    
    def test_issued_by_root(self):
        """Test de verificación de que los certificados emitidos por la junta electoral al servidor han sido firmados por el certificado raíz autofirmado"""
        signature_request = self.servidor.signature_request
        encryption_request = self.servidor.encryption_request
        
        signature_certificate = self.junta.check_issue_certificate(signature_request, 365)
        encryption_certificate = self.junta.check_issue_certificate(encryption_request, 365)
        
        self.assertTrue(self.crypto.verify_certificate(signature_certificate, self.root_pem))
        self.assertTrue(self.crypto.verify_certificate(encryption_certificate, self.root_pem))
    
    def test_server_certificate_verification(self):
        """Test de verificación de los certificados emitidos por la junta electoral al servidor"""
        signature_request = self.servidor.signature_request
        encryption_request = self.servidor.encryption_request
        
        signature_certificate = self.junta.check_issue_certificate(signature_request, 365)
        encryption_certificate = self.junta.check_issue_certificate(encryption_request, 365)
        
        self.assertTrue(self.servidor.validate_recieved_certificate(signature_certificate))
        self.assertTrue(self.servidor.validate_recieved_certificate(encryption_certificate))
    
        
        
        
        
        
if __name__ == "__main__":
    unittest.main()
    