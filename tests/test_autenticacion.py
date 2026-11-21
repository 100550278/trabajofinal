
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives import serialization

from autenticacion import (
    SEGUNDOS_BLOQUEO,
    DURACION_RETO,
    MAX_INTENTOS_FALLIDOS,
    PasswordManager,
    RegistroCenso,
    sign_login_challenge,
    validar_contrasena
)
from crypto_utils import CryptoUtils
from exceptions import AlreadyVotedError, AuthError, RegisterError


CONTRASENA = "Contraseña-Segura-2026!"


# reloj que podemos adelantar manualmente para probar las caducidades
class RelojFalso:
    def __init__(self):
        self.tiempo = 1000.0

    def __call__(self):
        return self.tiempo

    def avanzar(self, segundos):
        self.tiempo += segundos


def clave_a_pem(clave_publica):
    return clave_publica.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo
    )


class TestPasswords(unittest.TestCase):

    def test_hash_es_argon2id_con_salt_distinto(self):
        gestor = PasswordManager()

        hash1 = gestor.hash(CONTRASENA)
        hash2 = gestor.hash(CONTRASENA)

        self.assertTrue(hash1.startswith("$argon2id$"))
        self.assertNotEqual(hash1, hash2)  #Cada hash utiliza un salt aleatorio distinto
        self.assertTrue(gestor.verify(hash1, CONTRASENA))

    def test_contrasena_incorrecta_o_hash_corrupto(self):
        gestor = PasswordManager()
        hash_guardado = gestor.hash(CONTRASENA)

        self.assertFalse(gestor.verify(hash_guardado, "otra-contraseña-Cualquiera1!"))
        self.assertFalse(gestor.verify("esto no es un hash", CONTRASENA))

    def test_politica_rechaza_contrasenas_debiles(self):
        contrasenas_debiles = [
            "corta1A!",
            "todominusculasaaaaaaaa",
            "1234567890123456",
            "ana_garcia_Ana_garcia1"
        ]

        for contrasena in contrasenas_debiles:
            with self.assertRaises(RegisterError):
                validar_contrasena(contrasena, "ana_garcia")

        validar_contrasena(CONTRASENA, "ana") #debe ser válida


class TestLogin(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.crypto = CryptoUtils()
        cls.clave_privada, cls.clave_publica = cls.crypto.generate_rsa_key_pair()
        cls.otra_clave_privada, _ = cls.crypto.generate_rsa_key_pair()

    def setUp(self):
        self.reloj = RelojFalso()
        self.censo = RegistroCenso("eleccion-test", time_fn=self.reloj)

        self.censo.register(
            "ana",
            CONTRASENA,
            clave_a_pem(self.clave_publica)
        )

    def _iniciar_sesion(self, clave=None, contrasena=CONTRASENA):
        reto = self.censo.begin_login("ana", contrasena)

        firma = sign_login_challenge(
            clave or self.clave_privada,
            "eleccion-test",
            "ana",
            reto
        )

        return reto, firma

    #TESTS POSITIVOS

    def test_login_completo_y_voto(self):
        _, firma = self._iniciar_sesion()

        token = self.censo.complete_login("ana", firma)

        self.assertEqual(self.censo.session_user(token), "ana")
        self.assertFalse(self.censo.has_voted("ana"))

        self.censo.claim_vote_right(token)

        self.assertTrue(self.censo.has_voted("ana"))

    #TEST NEGATIVOS --- REGISTRO

    def test_registro_duplicado_y_datos_invalidos(self):
        with self.assertRaises(RegisterError):
            self.censo.register("ana", CONTRASENA, clave_a_pem(self.clave_publica))

        with self.assertRaises(RegisterError):
            self.censo.register("../etc", CONTRASENA, clave_a_pem(self.clave_publica))

        with self.assertRaises(RegisterError):
            self.censo.register("luis", CONTRASENA, b"no es una clave")

    #TESTS NEGATIVOS --- CONTRASEÑA

    def test_password_incorrecta_y_usuario_inexistente_dan_el_mismo_error(self):
        with self.assertRaises(AuthError) as error1:
            self.censo.begin_login("ana", "Contraseña-Equivocada-1!")

        with self.assertRaises(AuthError) as error2:
            self.censo.begin_login("fantasma", CONTRASENA)

        self.assertEqual(str(error1.exception), str(error2.exception))

    def test_bloqueo_tras_intentos_fallidos_y_desbloqueo(self):
        for _ in range(MAX_INTENTOS_FALLIDOS):
            with self.assertRaises(AuthError):
                self.censo.begin_login("ana", "Contraseña-Equivocada-1!")

        #aunque la contraseña sea correcta, la cuenta sigue bloqueada
        with self.assertRaises(AuthError):
            self.censo.begin_login("ana", CONTRASENA)

        #adelantamos el reloj para comprobar que el bloqueo termina
        self.reloj.avanzar(SEGUNDOS_BLOQUEO + 1)

        self.assertEqual(len(self.censo.begin_login("ana", CONTRASENA)), 32)

    #TESTS NEGATIVOS --- RETO Y FIRMA

    def test_firma_con_clave_de_otro_es_rechazada(self):
        _, firma = self._iniciar_sesion(clave=self.otra_clave_privada)

        with self.assertRaises(AuthError):
            self.censo.complete_login("ana", firma)

    def test_firma_alterada_es_rechazada(self):
        _, firma = self._iniciar_sesion()

        firma_alterada = bytes([firma[0] ^ 1]) + firma[1:]

        with self.assertRaises(AuthError):
            self.censo.complete_login("ana", firma_alterada)

    def test_replay_del_reto(self):
        _, firma = self._iniciar_sesion()

        self.censo.complete_login("ana", firma)

        # Intentamos utilizar otra vez la misma firma y el mismo reto
        with self.assertRaises(AuthError):
            self.censo.complete_login("ana", firma)

    def test_reto_caducado(self):
        _, firma = self._iniciar_sesion()

        self.reloj.avanzar(DURACION_RETO + 1)

        with self.assertRaises(AuthError):
            self.censo.complete_login("ana", firma)

    def test_firma_de_un_reto_antiguo_no_vale_para_uno_nuevo(self):
        _, firma_antigua = self._iniciar_sesion()

        self.censo.begin_login("ana", CONTRASENA)  # Generamos un reto nuevo

        with self.assertRaises(AuthError):
            self.censo.complete_login("ana", firma_antigua)

    def test_sin_begin_login_no_hay_reto(self):
        with self.assertRaises(AuthError):
            self.censo.complete_login("ana", b"x" * 256)

    #TESTS NEGATIVOS -- DOBLE VOTO Y SESIÓN

    def test_doble_voto_rechazado(self):
        _, firma = self._iniciar_sesion()
        token1 = self.censo.complete_login("ana", firma)

        self.censo.claim_vote_right(token1)

        _, firma2 = self._iniciar_sesion()
        token2 = self.censo.complete_login("ana", firma2)

        with self.assertRaises(AlreadyVotedError):
            self.censo.claim_vote_right(token2)

    def test_token_invalido_o_reutilizado(self):
        with self.assertRaises(AuthError):
            self.censo.claim_vote_right("token-inventado")

        _, firma = self._iniciar_sesion()
        token = self.censo.complete_login("ana", firma)

        self.censo.claim_vote_right(token)

        #La sesión ya se ha consumido y no se puede volver a utilizar
        with self.assertRaises(AuthError):
            self.censo.claim_vote_right(token)


if __name__ == "__main__":
    unittest.main()
