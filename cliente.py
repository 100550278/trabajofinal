from crypto_utils import CryptoUtils
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes

class Cliente:
    def __init__(self, name: str):
        self.crypto = CryptoUtils()
        # PAR DE FIRMA. Par de claves para firmar las comunicaciones(voto y clave simétrica encriptada)
        # futuro: Es posible que el usuario deba de aportar una contraseña. En este caso, este par de claves debe cifrase con la contraseña tras pasarla por una función de derivación de claves.
        self.signature_private_key, self.signature_public_key = self.crypto.generate_rsa_key_pair() 

        # CLAVE DE CIFRADO SIMÉTRICO. Clave usada para encriptar el voto emitido
        self.symmetric_key = self.crypto.generate_sesion_symmetric_key() # Esta clave no se puede reutilizar para cifrar dos votos distintos. La clave simétrica se va a generar de manera aleatoria para cada voto que se quiera cifrar.
        self.encrypted_session_symmetric_key = None

        # PARÁMETROS DEL CLIENTE. Estos atributos se usarán para especificar los atributos de los certificados x509
        self.name = name

    def encrypt_vote(self, vote, server_public_key):
        """Cifrar el voto utilizando la clave simétrica"""
        nonce, ciphertext = self.crypto.encrypt_vote(self.symmetric_key, vote)

        # Cifrar la clave simétrica utilizando la clave pública del servidor
        self.encrypted_session_symmetric_key = self.crypto.encrypt_symmetric_key(server_public_key, self.symmetric_key)

        return nonce, ciphertext

    
    def send_encrypted_session_symmetric_key(self):
        """Envía la clave simétrica cifrada al servidor, firmada con la clave privada del votante"""
        signature, data = self.crypto.sign_data(self.signature_private_key, self.encrypted_session_symmetric_key)
        return signature, data

    def send_encrypted_vote(self, nonce, ciphertext):
        """Envía el voto cifrado al servidor, firmado con la clave privada del votante"""
        signature, data = self.crypto.sign_data(self.signature_private_key, nonce + ciphertext)
        return signature, data

    def create_certificate_request(self):
        """Crea una solicitud de certificado sobre la clave pública de firma. Esta solicitud será validada por la junta electoral.
        Si todo esta correcto, la junta electoral emite el certificado y el usuario puede empezar a firmar sus comunicaciones"""
        key_usage = x509.KeyUsage(
            digital_signature=True, # La clave se va a usar para firmar comunicaciones
            content_commitment=False,   
            key_encipherment=False,  
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )
        csr = (
            x509.CertificateSigningRequestBuilder()
            .add_extension(key_usage, critical=True)
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, self.name)])) # Omitimos un gran número de atributos porque la gran mayoría de ellos serán establecidos por la junta electoral. Copiar atributos del soliciante sería una vulnerabildiad.
            .sign(self.signature_private_key, hashes.SHA256()) # Se firma con la clave privada, lo que a su vez prueba la posesión de la clave pública a la junta electoral                       
        )
        return csr.public_bytes(serialization.Encoding.PEM)
    
    def validate_recieved_certificate(self, server_certificate):
        """Validar el certificado del servidor utilizando la clave pública de la junta electoral"""
        # IMPORTANTE: No se si esto es necesario porque se supone que el certificado de la junta electoral ya se considera válido.
            # La validación del certificado solo haría falta en el servidor.
        pass

    
