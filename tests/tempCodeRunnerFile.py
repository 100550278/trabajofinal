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
            with self.assertRaises(ValueError):
                self.cliente.validate_recieved_certificate(modified_cert)
                
    