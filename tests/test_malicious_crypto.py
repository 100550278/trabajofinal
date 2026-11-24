import unittest
from unittest import TestCase
import sys
from pathlib import Path

from tests.atack_crypto import Attacker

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

class TestMaliciousCrypto(TestCase):
    
    def setUp(self):
        self.censo = RegistroCenso("test")
        self.junta = JuntaElectoral("test", self.censo)
        self.root_pem = self.junta.root_certificate.public_bytes(serialization.Encoding.PEM)  # Cargar el certificado raíz preinstalado en todos los clientes
        self.root_cert = x509.load_pem_x509_certificate(self.root_pem)  # Cargar el certificado raíz como objeto x509
        self.servidor = Servidor("test")
        self.cliente = Cliente("nombre_test")
        self.attacker = Attacker()
        
    
