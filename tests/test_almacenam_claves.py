import base64
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives import serialization

from almacenam_claves import load_private_key, save_private_key
from crypto_utils import CryptoUtils
from exceptions import KeyStorageError

PASSWORD = "Contraseña-Segura-2026!"
FAST = {"time_cost": 1, "memory_cost": 8 * 1024, "parallelism": 1}


def der(key):
    return key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


class TestAlmacenClaves(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv, cls.pub = CryptoUtils().generate_rsa_key_pair()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "clave.json")
        save_private_key(self.priv, self.path, PASSWORD)

    def tearDown(self):
        self.tmp.cleanup()

    def _modificar(self, campo, funcion):
        with open(self.path) as f:
            c = json.load(f)
        c[campo] = funcion(c[campo])
        with open(self.path, "w") as f:
            json.dump(c, f)

    #TEST POSITIVOS
    def test_ida_y_vuelta(self):
        self.assertEqual(der(load_private_key(self.path, PASSWORD)), der(self.priv))

    def test_la_clave_cargada_firma_y_verifica(self):
        crypto = CryptoUtils()
        cargada = load_private_key(self.path, PASSWORD)
        firma, datos = crypto.sign_data(cargada, b"voto")
        self.assertTrue(crypto.verify_signature(self.pub, firma, datos))

    def test_permisos_restrictivos(self):
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_no_hay_clave_en_claro_en_el_fichero(self):
        with open(self.path, "rb") as f:
            raw = f.read()
        self.assertNotIn(der(self.priv)[:64], raw)
        self.assertNotIn(base64.b64encode(der(self.priv))[:64], raw)

    def test_salt_y_nonce_distintos_en_cada_guardado(self):
        otro = os.path.join(self.tmp.name, "otra.json")
        save_private_key(self.priv, otro, PASSWORD)
        with open(self.path) as f1, open(otro) as f2:
            a, b = json.load(f1), json.load(f2)
        self.assertNotEqual(a["salt"], b["salt"])
        self.assertNotEqual(a["nonce"], b["nonce"])
        self.assertNotEqual(a["ciphertext"], b["ciphertext"])

    def test_no_quedan_temporales(self):
        self.assertEqual(os.listdir(self.tmp.name), ["clave.json"])

    #TESTS NEGATIVOS
    def test_contrasena_incorrecta(self):
        with self.assertRaises(KeyStorageError):
            load_private_key(self.path, "Contraseña-Equivocada-1!")

    def test_ciphertext_modificado(self):
        def flip(b64):
            raw = bytearray(base64.b64decode(b64))
            raw[10] ^= 1
            return base64.b64encode(bytes(raw)).decode()
        self._modificar("ciphertext", flip)
        with self.assertRaises(KeyStorageError):
            load_private_key(self.path, PASSWORD)

    def test_nonce_modificado(self):
        def flip(b64):
            raw = bytearray(base64.b64decode(b64))
            raw[0] ^= 1
            return base64.b64encode(bytes(raw)).decode()
        self._modificar("nonce", flip)
        with self.assertRaises(KeyStorageError):
            load_private_key(self.path, PASSWORD)

    def test_cabecera_modificada_falla_por_aad(self):
        self._modificar("time_cost", lambda v: v + 1)
        with self.assertRaises(KeyStorageError):
            load_private_key(self.path, PASSWORD)

    def test_salt_modificado(self):
        self._modificar("salt", lambda s: base64.b64encode(os.urandom(16)).decode())
        with self.assertRaises(KeyStorageError):
            load_private_key(self.path, PASSWORD)

    def test_parametros_kdf_maliciosos_se_rechazan_antes_de_derivar(self):
        self._modificar("memory_cost", lambda v: 64 * 1024 * 1024)  
        with self.assertRaises(KeyStorageError) as e:
            load_private_key(self.path, PASSWORD)
        self.assertIn("Formato", str(e.exception))

    def test_ficheros_inexistentes_o_basura(self):
        with self.assertRaises(KeyStorageError):
            load_private_key(os.path.join(self.tmp.name, "no_existe.json"), PASSWORD)
        with open(self.path, "w") as f:
            f.write("{esto no es json")
        with self.assertRaises(KeyStorageError):
            load_private_key(self.path, PASSWORD)
        with open(self.path, "w") as f:
            f.write("{}")
        with self.assertRaises(KeyStorageError):
            load_private_key(self.path, PASSWORD)

    def test_password_vacia_o_parametros_fuera_de_rango(self):
        with self.assertRaises(KeyStorageError):
            save_private_key(self.priv, self.path, "")
        with self.assertRaises(KeyStorageError):
            save_private_key(self.priv, self.path, PASSWORD, {"time_cost": 0, "memory_cost": 1, "parallelism": 1})

    def test_parametros_rapidos_funcionan(self):
        save_private_key(self.priv, self.path, PASSWORD, FAST)
        self.assertEqual(der(load_private_key(self.path, PASSWORD)), der(self.priv))


if __name__ == "__main__":
    unittest.main()
