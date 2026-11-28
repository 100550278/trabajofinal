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
from exceptions import AuthError, CertificateAlreadyIssuedError, RegisterError
from attack_crypto import Attacker
import cryptography
from cryptography.exceptions import InvalidSignature

NOMBRE_TEST = "test"

class TestMaliciousCrypto(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.crypto = CryptoUtils()
    
    def setUp(self):
        self.censo = RegistroCenso(NOMBRE_TEST)
        self.junta = JuntaElectoral(NOMBRE_TEST, self.censo)
        self.root_pem = self.junta.root_certificate.public_bytes(serialization.Encoding.PEM)  # Cargar el certificado raíz preinstalado en todos los clientes
        self.root_cert = x509.load_pem_x509_certificate(self.root_pem)  # Cargar el certificado raíz como objeto x509
        self.servidor = Servidor(NOMBRE_TEST,"contraseñaTEST123!")
        self.cliente = Cliente(NOMBRE_TEST)
        
        # Registrar un votante para las pruebas
        self.censo.register("nombre_test","contaseñaMAYÚSCULAS123@", self.cliente.login_public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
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
                
        with self.subTest("CSR sobre la clave de login (rompería el anonimato)"):
            csr_login = self.attacker.csr_over_login_key(self.cliente.login_private_key)
            with self.assertRaises(RegisterError):
                self.junta.issue_voter_certificate(self.token, csr_login)
                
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
        """ Prueba que un atacante no puede modificar un mensaje de comunicación entre servidor-cliente sin que se detecte la manipulación."""
        request = self.servidor.create_certificate_request(self.servidor.encryption_public_key, "encryption")
        certificate = self.junta.issue_server_certificate(request, 365)
        
        with self.subTest("Modificación de la clave pública del servidor en el mensaje de comunicación"):
            modified_key = self.attacker.modify_server_message_public_key()
            with self.assertRaises(ValueError):
                self.cliente.validate_key_certificate_pair(certificate, modified_key)
                
    
    def test_client_server_message_modification(self):
        """ Prueba que un atacante no puede modificar el mensaje de comunicación entre cliente-servidor sin que se detecte la manipulación."""
        csr = self.cliente.create_certificate_request()
        cert_pem = self.junta.issue_voter_certificate(self.token, csr)
        self.cliente.validate_recieved_certificate(cert_pem)

        server_public_key = self.servidor.send_public_key()
        nonce, voto_cifrado = self.cliente.encrypt_vote_key("Test", server_public_key, NOMBRE_TEST)
        message = self.cliente.build_vote_message(nonce, voto_cifrado, NOMBRE_TEST)

        with self.subTest("Modificación de la firma del mensaje de comunicación entre cliente y servidor"):
            modified_message = self.attacker.modify_client_message_signature(message)
            with self.assertRaises(InvalidSignature):
                self.servidor.recieve_validate_client_message(modified_message)
        
        casos = [
            ("Corrupción genérica de los bytes del payload", None),
            ("Modificación del voto cifrado", "ciphertext"),
            ("Modificación de la clave simétrica cifrada", "encrypted_key"),
            ("Modificación del nonce", "nonce"),
            ("Modificación del election_id", "associated_data"),
        ]
        for descripcion, field in casos:
            with self.subTest(descripcion):
                modified_message = self.attacker.modify_client_message_payload(message, field)
                with self.assertRaises(InvalidSignature):
                    self.servidor.recieve_validate_client_message(modified_message)
        
        message = self.cliente.build_vote_message(nonce, voto_cifrado, "id_incorrecto")
        with self.subTest("Validación de la comparación entre el election_id del mensaje y el election_id esperado por el servidor"):
            with self.assertRaises(ValueError):
                self.servidor.recieve_vote(message)
    
    
    def test_client_server_certificate_modification(self):
        """Prueba que un atacante no puede modificar el certificado por otro válido."""
        csr = self.cliente.create_certificate_request()
        cert_pem = self.junta.issue_voter_certificate(self.token, csr)
        self.cliente.validate_recieved_certificate(cert_pem)
        
        server_public_key = self.servidor.send_public_key()
        nonce, voto_cifrado = self.cliente.encrypt_vote_key("Test", server_public_key, NOMBRE_TEST)
        message = self.cliente.build_vote_message(nonce, voto_cifrado, NOMBRE_TEST)
        
        # Segundo votante (el atacante): registrado y con certificado legítimo
        otro = Cliente("otro_votante")
        otro_pass = "OtraContraseña123!"
        self.censo.register(
            "otro_votante", otro_pass,
            otro.login_public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            ),
        )
        
        reto = self.censo.begin_login("otro_votante", otro_pass)
        firma = otro.sign_login_challenge(NOMBRE_TEST, "otro_votante", reto)
        otro_token = self.censo.complete_login("otro_votante", firma)
        otro_cert_pem = self.junta.issue_voter_certificate(
        otro_token, otro.create_certificate_request()
        )
        
        modified = self.attacker.replace_client_message_certificate(message, otro_cert_pem)
        with self.subTest("Sustitución del certificado por otro válido (recepción del voto)"):
            with self.assertRaises(InvalidSignature):
                self.servidor.recieve_vote(modified)
        
    def test_duplicate_vote(self):
        """Prueba que un votante no puede enviar un voto duplicado al servidor."""
        csr = self.cliente.create_certificate_request()
        cert_pem = self.junta.issue_voter_certificate(self.token, csr)
        self.cliente.validate_recieved_certificate(cert_pem)

        server_public_key = self.servidor.send_public_key()
        nonce, voto_cifrado = self.cliente.encrypt_vote_key("Test", server_public_key, NOMBRE_TEST)
        message = self.cliente.build_vote_message(nonce, voto_cifrado, NOMBRE_TEST)

        # Enviar el primer voto
        self.servidor.recieve_vote(message)

        # Intentar enviar un segundo voto con el mismo nonce y ciphertext
        with self.subTest("Intento de envío de voto duplicado"):
            with self.assertRaises(ValueError):
                self.servidor.recieve_vote(message)
            

    def test_token_modification(self):
        """Prueba que un atacante no puede modificar un token de autenticación para obtener acceso no autorizado."""
        modified_token = self.attacker.modify_token(self.token)
        csr = self.cliente.create_certificate_request()
        
        with self.subTest("Modificación del token de autenticación"):
            with self.assertRaises(AuthError):
                self.junta.issue_voter_certificate(modified_token, csr)
    
    def test_login_key_vote_key_distinct(self):
        self.assertNotEqual(
            self.crypto.public_key_to_pem(self.cliente.login_public_key),
            self.crypto.public_key_to_pem(self.cliente.signature_public_key),
        )
        
    def test_anonamity(self):
        """ Prueba que la junta electoral no puede correlacionar la identidad del votante con su voto, incluso si conoce la clave de login del votante."""
        cert_pem = self.junta.issue_voter_certificate(self.token, self.cliente.create_certificate_request())
        huella_voto = self.crypto.public_key_fingerprint(self.cliente.signature_public_key)

        # Lo que conoce el censo: solo la clave de login y un booleano
        for votante in self.censo._votantes.values():
            self.assertNotEqual(self.crypto.public_key_fingerprint(votante.public_key), huella_voto)
            self.assertTrue(votante.issued_certificate)
            self.assertFalse(hasattr(votante, "signature_public_key"))

        # El certificado lleva un pseudónimo aleatorio, no el user_id
        cert = x509.load_pem_x509_certificate(cert_pem)
        self.assertNotIn("nombre_test", cert.subject.rfc4514_string())
        self.assertEqual(
            self.crypto.public_key_fingerprint(cert.public_key()), huella_voto
        )
        self.assertNotEqual(
            self.crypto.public_key_fingerprint(cert.public_key()),
            self.crypto.public_key_fingerprint(self.cliente.login_public_key),
        )
    
    def test_second_certificate_same_voter(self):
        """Prueba que un votante no puede obtener un segundo certificado, ni siquiera con otra clave."""
        self.junta.issue_voter_certificate(self.token, self.cliente.create_certificate_request())

        nueva_priv, _ = self.crypto.generate_rsa_key_pair()
        csr_nuevo = self.attacker.csr_over_login_key(nueva_priv)  # CSR válido sobre una clave nueva

        with self.assertRaises(CertificateAlreadyIssuedError):
            self.junta.issue_voter_certificate(self.token, csr_nuevo)

if __name__ == "__main__":
    unittest.main()