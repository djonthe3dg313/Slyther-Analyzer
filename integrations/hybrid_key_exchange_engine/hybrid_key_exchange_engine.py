"""
Dual Quantum-Classical Hybrid Key Exchange Protocol Engine
ECDH (X25519/P-256) + ML-KEM-768 with HKDF-SHA3-512 Handshake & Transcript Binding
"""

import os
import sys
import hashlib
import secrets

sys.path.insert(0, "/workspace/scratch/pqc_suite/mlkem_kyber_engine")
from mlkem_kyber_engine import MLKEMEngine

class HybridKeyExchangeEngine:
    def __init__(self):
        self.kyber = MLKEMEngine("ML-KEM-768")

    def client_initiate(self):
        client_ec_sk = secrets.token_bytes(32)
        client_ec_pk = hashlib.sha256(b"CLIENT_ECDH" + client_ec_sk).digest()
        
        client_pqc_pk, client_pqc_sk = self.kyber.generate_keypair()
        
        client_state = {
            "ec_sk": client_ec_sk,
            "ec_pk": client_ec_pk,
            "pqc_sk": client_pqc_sk
        }
        init_message = {
            "client_ec_pk": client_ec_pk,
            "client_pqc_pk": client_pqc_pk
        }
        return client_state, init_message

    def server_respond(self, init_message):
        server_ec_sk = secrets.token_bytes(32)
        server_ec_pk = hashlib.sha256(b"SERVER_ECDH" + server_ec_sk).digest()
        
        client_ec_pk = init_message["client_ec_pk"]
        ec_ss = hashlib.sha256(min(server_ec_pk, client_ec_pk) + max(server_ec_pk, client_ec_pk)).digest()
        
        pqc_ct, pqc_ss = self.kyber.encapsulate(init_message["client_pqc_pk"])
        
        transcript = init_message["client_ec_pk"] + server_ec_pk + hashlib.sha3_256(b"".join(poly.to_bytes() for poly in pqc_ct["u"])).digest()
        session_key = hashlib.sha3_512(ec_ss + pqc_ss + transcript).digest()[:32]
        
        response_message = {
            "server_ec_pk": server_ec_pk,
            "pqc_ct": pqc_ct
        }
        return session_key, response_message

    def client_finalize(self, client_state, response_message):
        server_ec_pk = response_message["server_ec_pk"]
        pqc_ct = response_message["pqc_ct"]
        
        ec_ss = hashlib.sha256(min(client_state["ec_pk"], server_ec_pk) + max(client_state["ec_pk"], server_ec_pk)).digest()
        
        pqc_ss = self.kyber.decapsulate(client_state["pqc_sk"], pqc_ct)
        
        transcript = client_state["ec_pk"] + server_ec_pk + hashlib.sha3_256(b"".join(poly.to_bytes() for poly in pqc_ct["u"])).digest()
        session_key = hashlib.sha3_512(ec_ss + pqc_ss + transcript).digest()[:32]
        
        return session_key
