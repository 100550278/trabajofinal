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
from autenticacion import Votante, RegistroCenso

class TestCrypto(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.crypto = CryptoUtils()
        
    def setUp(self):
        self.censo = RegistroCenso("test")
        self.junta = JuntaElectoral("test", self.censo)
        self.root_pem = self.junta.root_certificate.public_bytes(serialization.Encoding.PEM)  # Cargar el certificado raíz preinstalado en todos los clientes
        self.root_cert = x509.load_pem_x509_certificate(self.root_pem)  # Cargar el certificado raíz como objeto x509
        self.servidor = Servidor("test")
        self.cliente = Cliente("nombre_test")
        self.censo.register("nombre_test","contaseñaMAYÚSCULAS123@", self.cliente.signature_public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        reto = self.censo.begin_login("nombre_test", "contaseñaMAYÚSCULAS123@")
        signature = self.cliente.sign_login_challenge("test", "nombre_test", reto)
        self.token = self.censo.complete_login("nombre_test", signature)
    
    
    ## TESTS POSITIVOS: NO HAY MANIPULACIÓN DE DATOS NI ERRORES. SE ESPERA QUE TODO FUNCIONE CORRECTAMENTE ##
    ## ----------------------------------------------------------------------------------------------------##
    def test_encryption_decryption(self):
        """Test de cifrado y descifrado de un mensaje utilizando la clave simétrica y la clave pública del servidor"""
        message = "Test"
        server_public_key = self.servidor.send_public_key()
        nonce, voto_cifrado = self.cliente.encrypt_vote_key(message, server_public_key)
        
        server_encrypted_symmetric_key = self.cliente.send_encrypted_session_symmetric_key()[1]  
        server_decrypted_symmetric_key = self.servidor.decrypt_symmetric_key(server_encrypted_symmetric_key) 
        
        decrypted_message = self.servidor.decrypt_vote(server_decrypted_symmetric_key, nonce, voto_cifrado, None)
        self.assertEqual(decrypted_message, message)
        
    def test_root_certficate_verification(self):
        """Test de verificación del certificado raíz autofirmado por la junta electoral"""
        root_cert = self.junta.root_certificate
        root_cert_pem = root_cert.public_bytes(serialization.Encoding.PEM)
        
        self.crypto.verify_certificate(root_cert_pem, root_cert_pem)  # Verificación del certificado raíz autofirmado por sí mismo
    
    def test_server_certificate_request_and_validation(self):
        """Test de creación y validación de las solicitudes de certificado de firma y cifrado por parte del servidor por la junta electoral"""
        signature_request = self.servidor.signature_request
        encryption_request = self.servidor.encryption_request
        
        signature_certificate = self.junta.issue_server_certificate(signature_request, 365)
        encryption_certificate = self.junta.issue_server_certificate(encryption_request, 365)
        
        self.assertTrue(signature_certificate)
        self.assertTrue(encryption_certificate)
    
    def test_issued_by_root(self):
        """Test de verificación de que los certificados emitidos por la junta electoral al servidor han sido firmados por el certificado raíz autofirmado"""
        signature_request = self.servidor.signature_request
        encryption_request = self.servidor.encryption_request
        
        signature_certificate = self.junta.issue_server_certificate(signature_request, 365)
        encryption_certificate = self.junta.issue_server_certificate(encryption_request, 365)
        
        self.assertTrue(self.crypto.verify_certificate(signature_certificate, self.root_pem))
        self.assertTrue(self.crypto.verify_certificate(encryption_certificate, self.root_pem))
    
    def test_server_certificate_verification(self):
        """Test de verificación de los certificados emitidos por la junta electoral al servidor"""
        signature_request = self.servidor.signature_request
        encryption_request = self.servidor.encryption_request
        
        signature_certificate = self.junta.issue_server_certificate(signature_request, 365)
        encryption_certificate = self.junta.issue_server_certificate(encryption_request, 365)
        
        self.assertTrue(self.servidor.validate_recieved_certificate(signature_certificate))
        self.assertTrue(self.servidor.validate_recieved_certificate(encryption_certificate))
    
    def test_voter_certificate_request_and_validation(self):
        """Test de creación y validación de la solicitud de certificado de firma por parte del votante por la junta electoral"""
        ### IMPORTANTE: Falta implementar la verificación de la identidad del votante dentro de la junta electoral. Por ahora, se asume que el votante es legítimo y se emite el certificado.
        voter_request = self.cliente.create_certificate_request()
        
        voter_certificate = self.junta.issue_voter_certificate(self.token, voter_request, 365)
        
        self.assertTrue(voter_certificate)
        
    def test_voter_certificate_verification(self):
        """Test de verificación del certificado emitido por la junta electoral al votante"""
        voter_request = self.cliente.create_certificate_request()
        
        voter_certificate = self.junta.issue_voter_certificate(self.token, voter_request, 365)
        
        self.assertTrue(self.cliente.validate_recieved_certificate(voter_certificate))
    
    def test_client_encyption_certificate_verification(self):
        """Test de la verificación del cliente sobre el par de clave pública RSA de cifrado y su correspondiente certificado emitido por la junta electoral"""
        encryption_request = self.servidor.create_certificate_request(self.servidor.encryption_public_key, "encryption")
        encryption_certificate = self.junta.issue_server_certificate(encryption_request, 365)
        
        self.assertTrue(self.servidor.validate_recieved_certificate(encryption_certificate))
        self.assertTrue(self.cliente.validate_key_certificate_pair(encryption_certificate, self.servidor.encryption_public_key))
        
    def test_client_message_verification(self):
        """Test de verificación del mensaje enviado por el cliente al servidor, que contiene el payload, la firma y el certificado del cliente"""
        voter_request = self.cliente.create_certificate_request()
        voter_certificate = self.junta.issue_voter_certificate(self.token, voter_request, 365)
        self.cliente.validate_recieved_certificate(voter_certificate)
        
        message = "Test"
        server_public_key = self.servidor.send_public_key()
        nonce, voto_cifrado = self.cliente.encrypt_vote_key(message, server_public_key)
        
        message = self.cliente.build_vote_message(nonce, voto_cifrado, "test")
        
        self.assertTrue(self.servidor.recieve_validate_client_message(message))
    
    def test_entire_flow(self):
        """Test del flujo completo de la aplicación, desde la creación de la junta electoral, la emisión de certificados al servidor y al votante, el cifrado del voto y la verificación del mensaje por parte del servidor"""
        # SERVIDOR: Solicita certificados de firma y cifrado a la junta electoral
        server_encryption_request = self.servidor.create_certificate_request(self.servidor.encryption_public_key, "encryption")
        server_signature_request = self.servidor.create_certificate_request(self.servidor.sign_public_key, "signature")
        
        # JUNTA ELECTORAL: Comprueba la solicitud y emite los certificados al servidor
        server_encryption_certificate = self.junta.issue_server_certificate(server_encryption_request, 365)
        server_signature_certificate = self.junta.issue_server_certificate(server_signature_request, 365)
        
        # SERVIDOR: Valida los certificados emitidos por la junta electoral y los almacena
        self.servidor.validate_recieved_certificate(server_encryption_certificate)
        self.servidor.validate_recieved_certificate(server_signature_certificate)
        
        # VOTANTE: Solicita un certificado de firma a la junta electoral
        client_signature_request = self.cliente.create_certificate_request()
        
        # JUNTA ELECTORAL: Comprueba la solicitud y emite el certificado al votante. Comprueba la identidad del votante mediante el token.
        client_signature_certificate = self.junta.issue_voter_certificate(self.token, client_signature_request, 365)
        
        # VOTANTE: Valida el certificado emitido por la junta electoral y lo almacena
        self.cliente.validate_recieved_certificate(client_signature_certificate)
        
        # SERVIDOR: Envía al votante la clave pública de cifrado y su correspondiente certificado emitido por la junta electoral
        encryption_public_key, encryption_certificate = self.servidor.send_encryption_public_key()
        
        # CLIENTE: Valida el par de clave pública de cifrado y su correspondiente certificado emitido por la junta electoral
        self.cliente.validate_key_certificate_pair(encryption_certificate, encryption_public_key)
        
        # CLIENTE: Cifra clave simética utilizada en el cifrado del voto utilizando la clave pública de cifrado del servidor y construye el mensaje que se va a enviar al servidor
        nonce, voto_cifrado = self.cliente.encrypt_vote_key("Test", encryption_public_key)
        message = self.cliente.build_vote_message(nonce, voto_cifrado, "test")
        
        # SERVIDOR: Recibe el mensaje del cliente, valida la firma y el certificado del cliente
        # Comprueba si el votante ha votado mediante el hash de su clave pública y, si no ha votado, almacena el voto cifrado en la urna
        self.servidor.recieve_vote(message)
    ## ----------------------------------------------------------------------------------------------------##

        
        
        
if __name__ == "__main__":
    unittest.main()
     