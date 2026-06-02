from __future__ import annotations
import base64
import hashlib
import hmac as py_hmac
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
ALGORITHM_NAME = "MYRXA-REJX6"
ALGORITHM_VERSION = '1.0-Cascada-IDEA-AES'
MOD_ADD = 2 ** 16
MOD_MUL = 2 ** 16 + 1
BLOCK_SIZE = 8
IDEA_KEY_SIZE = 16

def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode('utf-8')

def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode('utf-8'))

def canonical_json(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def fingerprint(data: bytes, size: int=12) -> str:
    return hashlib.sha256(data).hexdigest()[:size]

def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return py_hmac.new(key, data, hashlib.sha256).digest()

def hkdf_sha256(ikm: bytes, length: int, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)

def now_unix() -> int:
    return int(time.time())

def _add_mod(a: int, b: int) -> int:
    return (a + b) % MOD_ADD

def _mul_mod(a: int, b: int) -> int:
    if a == 0:
        a = 65536
    if b == 0:
        b = 65536
    r = a * b % MOD_MUL
    return 0 if r == 65536 else r

def _words_from_block(block: bytes) -> Tuple[int, int, int, int]:
    if len(block) != 8:
        raise ValueError('IDEA trabaja con bloques exactos de 8 bytes = 64 bits.')
    return (int.from_bytes(block[0:2], 'big'), int.from_bytes(block[2:4], 'big'), int.from_bytes(block[4:6], 'big'), int.from_bytes(block[6:8], 'big'))

def _block_from_words(words: Tuple[int, int, int, int]) -> bytes:
    return b''.join(((w & 65535).to_bytes(2, 'big') for w in words))

def generate_idea_subkeys(key_128: bytes) -> List[int]:
    if len(key_128) != IDEA_KEY_SIZE:
        raise ValueError('IDEA requiere una clave de 16 bytes = 128 bits.')
    key_int = int.from_bytes(key_128, 'big')
    mask = (1 << 128) - 1
    subkeys: List[int] = []
    while len(subkeys) < 52:
        for i in range(8):
            if len(subkeys) >= 52:
                break
            shift = 128 - 16 * (i + 1)
            subkeys.append(key_int >> shift & 65535)
        key_int = (key_int << 25 | key_int >> 128 - 25) & mask
    return subkeys

def idea_encrypt_block(block: bytes, key_128: bytes) -> bytes:
    z = generate_idea_subkeys(key_128)
    x1, x2, x3, x4 = _words_from_block(block)
    for r in range(8):
        k = z[r * 6:r * 6 + 6]
        a = _mul_mod(x1, k[0])
        b = _add_mod(x2, k[1])
        c = _add_mod(x3, k[2])
        d = _mul_mod(x4, k[3])
        e = a ^ c
        f = b ^ d
        g = _mul_mod(e, k[4])
        h = _add_mod(f, g)
        h = _mul_mod(h, k[5])
        g = _add_mod(g, h)
        x1 = a ^ h
        x4 = d ^ g
        x2, x3 = (c ^ h, b ^ g)
    y1 = _mul_mod(x1, z[48])
    y2 = _add_mod(x3, z[49])
    y3 = _add_mod(x2, z[50])
    y4 = _mul_mod(x4, z[51])
    return _block_from_words((y1, y2, y3, y4))

def idea_rej_tctr_xor(data: bytes, key_128: bytes, nonce_8: bytes) -> bytes:
    if len(key_128) != 16:
        raise ValueError('La clave IDEA debe ser de 16 bytes.')
    if len(nonce_8) != 8:
        raise ValueError('El nonce debe ser de 8 bytes.')
    result = bytearray()
    nonce_int = int.from_bytes(nonce_8, 'big')
    for block_index in range((len(data) + BLOCK_SIZE - 1) // BLOCK_SIZE):
        counter = (nonce_int + block_index) % (1 << 64)
        counter_block = counter.to_bytes(8, 'big')
        stream = idea_encrypt_block(counter_block, key_128)
        chunk = data[block_index * BLOCK_SIZE:(block_index + 1) * BLOCK_SIZE]
        result.extend(bytes((a ^ b for a, b in zip(chunk, stream))))
    return bytes(result)

def generate_ec_private_key():
    return ec.generate_private_key(ec.SECP256R1())

def pem_private_key(private_key) -> str:
    return private_key.private_bytes(encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8, encryption_algorithm=serialization.NoEncryption()).decode('utf-8')

def pem_public_key(public_key) -> str:
    return public_key.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo).decode('utf-8')

def load_private_key(pem_text: str):
    return serialization.load_pem_private_key(pem_text.encode('utf-8'), password=None)

def load_public_key(pem_text: str):
    return serialization.load_pem_public_key(pem_text.encode('utf-8'))

def ecdh(private_key, public_key) -> bytes:
    return private_key.exchange(ec.ECDH(), public_key)

def ecdsa_sign(private_key, data: bytes) -> bytes:
    return private_key.sign(data, ec.ECDSA(hashes.SHA256()))

def ecdsa_verify(public_key, signature: bytes, data: bytes) -> bool:
    try:
        public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False

class LocalUser:

    def __init__(self, username: str, ik_private_pem: str, spk_private_pem: str, sig_private_pem: str, send_counters: Dict[str, int] | None=None, seen_messages: List[str] | None=None):
        self.username = username
        self.ik_private = load_private_key(ik_private_pem)
        self.spk_private = load_private_key(spk_private_pem)
        self.sig_private = load_private_key(sig_private_pem)
        self.send_counters = send_counters or {}
        self.seen_messages = seen_messages or []

    @classmethod
    def create(cls, username: str) -> 'LocalUser':
        ik = generate_ec_private_key()
        spk = generate_ec_private_key()
        sig = generate_ec_private_key()
        return cls(username=username, ik_private_pem=pem_private_key(ik), spk_private_pem=pem_private_key(spk), sig_private_pem=pem_private_key(sig))

    def to_json(self) -> Dict[str, Any]:
        return {'username': self.username, 'ik_private_pem': pem_private_key(self.ik_private), 'spk_private_pem': pem_private_key(self.spk_private), 'sig_private_pem': pem_private_key(self.sig_private), 'send_counters': self.send_counters, 'seen_messages': self.seen_messages}

    @classmethod
    def from_json(cls, data: Dict[str, Any]) -> 'LocalUser':
        return cls(username=data['username'], ik_private_pem=data['ik_private_pem'], spk_private_pem=data['spk_private_pem'], sig_private_pem=data['sig_private_pem'], send_counters=data.get('send_counters', {}), seen_messages=data.get('seen_messages', []))

    def save(self, directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f'{self.username}.json'
        path.write_text(json.dumps(self.to_json(), indent=2), encoding='utf-8')

    @classmethod
    def load(cls, directory: Path, username: str) -> 'LocalUser':
        path = directory / f'{username}.json'
        if not path.exists():
            raise FileNotFoundError(f"No existe el usuario local '{username}'. Usa: create-user {username}")
        return cls.from_json(json.loads(path.read_text(encoding='utf-8')))

    def public_bundle(self) -> Dict[str, Any]:
        ik_pub = pem_public_key(self.ik_private.public_key())
        spk_pub = pem_public_key(self.spk_private.public_key())
        sig_pub = pem_public_key(self.sig_private.public_key())
        signature = ecdsa_sign(self.sig_private, spk_pub.encode('utf-8'))
        return {'algorithm': ALGORITHM_NAME, 'username': self.username, 'ik_public_pem': ik_pub, 'spk_public_pem': spk_pub, 'sig_public_pem': sig_pub, 'spk_signature_b64': b64e(signature), 'ik_fingerprint': fingerprint(ik_pub.encode('utf-8')), 'spk_fingerprint': fingerprint(spk_pub.encode('utf-8')), 'sig_fingerprint': fingerprint(sig_pub.encode('utf-8'))}

def verify_public_bundle(bundle: Dict[str, Any]) -> None:
    sig_pub = load_public_key(bundle['sig_public_pem'])
    spk_pub_bytes = bundle['spk_public_pem'].encode('utf-8')
    signature = b64d(bundle['spk_signature_b64'])
    if not ecdsa_verify(sig_pub, signature, spk_pub_bytes):
        raise ValueError('La firma de la preclave pública del usuario no es válida.')

def _session_context(sender_username: str, receiver_username: str, sender_ik_public_pem: str, sender_ek_public_pem: str, receiver_ik_public_pem: str, receiver_spk_public_pem: str) -> bytes:
    ctx = {'algorithm': ALGORITHM_NAME, 'sender': sender_username, 'receiver': receiver_username, 'sender_ik_fp': fingerprint(sender_ik_public_pem.encode('utf-8'), 16), 'sender_ek_fp': fingerprint(sender_ek_public_pem.encode('utf-8'), 16), 'receiver_ik_fp': fingerprint(receiver_ik_public_pem.encode('utf-8'), 16), 'receiver_spk_fp': fingerprint(receiver_spk_public_pem.encode('utf-8'), 16)}
    return canonical_json(ctx)

def aes_ctr_xor(data: bytes, key_16: bytes, nonce_16: bytes) -> bytes:
    if len(key_16) != 16:
        raise ValueError('La clave AES debe ser de 16 bytes.')
    if len(nonce_16) != 16:
        raise ValueError('El nonce AES debe ser de 16 bytes.')
    cipher = Cipher(algorithms.AES(key_16), modes.CTR(nonce_16))
    encryptor = cipher.encryptor()
    return encryptor.update(data) + encryptor.finalize()

def _derive_master_and_keys(dh_material: bytes, context: bytes, message_number: int, nonce_8: bytes) -> Tuple[str, bytes, bytes, bytes, bytes]:
    salt = sha256(b'MYRXA-REJX6-SALT|' + context)
    master = hkdf_sha256(ikm=dh_material, length=64, salt=salt, info=b'MYRXA-REJX6-MASTER-v1')
    root_key = master[:32]
    chain = master[32:64]
    for step in range(1, message_number + 1):
        chain = hmac_sha256(chain, b'STEP|' + step.to_bytes(8, 'big'))
    msg_key = hmac_sha256(chain, b'MESSAGE-KEY|' + nonce_8)
    k_idea = hmac_sha256(msg_key, b'IDEA-KEY')[:16]
    k_aes = hmac_sha256(msg_key, b'AES-KEY')[:16]
    k_mac = hmac_sha256(msg_key, b'MAC-KEY')
    aes_nonce = hmac_sha256(msg_key, b'AES-NONCE|' + nonce_8)[:16]
    session_id = fingerprint(root_key + context, 24)
    return (session_id, k_idea, k_aes, k_mac, aes_nonce)

def derive_sender_keys(sender: LocalUser, receiver_bundle: Dict[str, Any], sender_ek_private, sender_ek_public_pem: str, message_number: int, nonce_8: bytes) -> Tuple[str, bytes, bytes, bytes, bytes]:
    sender_ik_pub_pem = pem_public_key(sender.ik_private.public_key())
    receiver_ik_pub_pem = receiver_bundle['ik_public_pem']
    receiver_spk_pub_pem = receiver_bundle['spk_public_pem']
    receiver_ik_pub = load_public_key(receiver_ik_pub_pem)
    receiver_spk_pub = load_public_key(receiver_spk_pub_pem)
    dh1 = ecdh(sender_ek_private, receiver_spk_pub)
    dh2 = ecdh(sender.ik_private, receiver_spk_pub)
    dh3 = ecdh(sender_ek_private, receiver_ik_pub)
    dh_material = dh1 + dh2 + dh3
    context = _session_context(sender_username=sender.username, receiver_username=receiver_bundle['username'], sender_ik_public_pem=sender_ik_pub_pem, sender_ek_public_pem=sender_ek_public_pem, receiver_ik_public_pem=receiver_ik_pub_pem, receiver_spk_public_pem=receiver_spk_pub_pem)
    return _derive_master_and_keys(dh_material, context, message_number, nonce_8)

def derive_receiver_keys(receiver: LocalUser, sender_bundle: Dict[str, Any], sender_ek_public_pem: str, message_number: int, nonce_8: bytes) -> Tuple[str, bytes, bytes, bytes, bytes]:
    sender_ik_pub_pem = sender_bundle['ik_public_pem']
    receiver_ik_pub_pem = pem_public_key(receiver.ik_private.public_key())
    receiver_spk_pub_pem = pem_public_key(receiver.spk_private.public_key())
    sender_ik_pub = load_public_key(sender_ik_pub_pem)
    sender_ek_pub = load_public_key(sender_ek_public_pem)
    dh1 = ecdh(receiver.spk_private, sender_ek_pub)
    dh2 = ecdh(receiver.spk_private, sender_ik_pub)
    dh3 = ecdh(receiver.ik_private, sender_ek_pub)
    dh_material = dh1 + dh2 + dh3
    context = _session_context(sender_username=sender_bundle['username'], receiver_username=receiver.username, sender_ik_public_pem=sender_ik_pub_pem, sender_ek_public_pem=sender_ek_public_pem, receiver_ik_public_pem=receiver_ik_pub_pem, receiver_spk_public_pem=receiver_spk_pub_pem)
    return _derive_master_and_keys(dh_material, context, message_number, nonce_8)

def encrypt_message(sender: LocalUser, receiver_bundle: Dict[str, Any], message: str) -> Dict[str, Any]:
    verify_public_bundle(receiver_bundle)
    receiver_username = receiver_bundle['username']
    message_number = sender.send_counters.get(receiver_username, 0) + 1
    sender.send_counters[receiver_username] = message_number
    sender_ek_private = generate_ec_private_key()
    sender_ek_public_pem = pem_public_key(sender_ek_private.public_key())
    nonce = os.urandom(8)
    session_id, k_idea, k_aes, k_mac, aes_nonce = derive_sender_keys(sender=sender, receiver_bundle=receiver_bundle, sender_ek_private=sender_ek_private, sender_ek_public_pem=sender_ek_public_pem, message_number=message_number, nonce_8=nonce)
    idea_layer = idea_rej_tctr_xor(message.encode('utf-8'), k_idea, nonce)
    ciphertext = aes_ctr_xor(idea_layer, k_aes, aes_nonce)
    header = {'algorithm': ALGORITHM_NAME, 'version': ALGORITHM_VERSION, 'cipher_stack': 'IDEA-TCTR+AES-CTR', 'sender': sender.username, 'receiver': receiver_username, 'timestamp': now_unix(), 'message_number': message_number, 'session_id': session_id, 'nonce_b64': b64e(nonce), 'aes_nonce_b64': b64e(aes_nonce), 'sender_ek_public_pem': sender_ek_public_pem, 'receiver_spk_fingerprint': receiver_bundle['spk_fingerprint']}
    tag = hmac_sha256(k_mac, canonical_json(header) + ciphertext)
    unsigned_packet = {'header': header, 'ciphertext_b64': b64e(ciphertext), 'tag_b64': b64e(tag)}
    signature = ecdsa_sign(sender.sig_private, canonical_json(unsigned_packet))
    packet = dict(unsigned_packet)
    packet['signature_b64'] = b64e(signature)
    return packet

def decrypt_message(receiver: LocalUser, sender_bundle: Dict[str, Any], packet: Dict[str, Any]) -> str:
    verify_public_bundle(sender_bundle)
    header = packet['header']
    if header['receiver'] != receiver.username:
        raise ValueError('Este paquete no pertenece a este receptor.')
    if header['algorithm'] != ALGORITHM_NAME:
        raise ValueError('Algoritmo no reconocido.')
    replay_key = f"{header['session_id']}:{header['message_number']}:{header['nonce_b64']}"
    if replay_key in receiver.seen_messages:
        raise ValueError('Mensaje rechazado: posible replay, ya fue procesado.')
    if abs(now_unix() - int(header['timestamp'])) > 86400:
        raise ValueError('Mensaje rechazado: timestamp fuera de la ventana aceptada.')
    if header['sender'] != sender_bundle['username']:
        raise ValueError('El bundle público no corresponde al emisor del paquete.')
    nonce = b64d(header['nonce_b64'])
    ciphertext = b64d(packet['ciphertext_b64'])
    received_tag = b64d(packet['tag_b64'])
    session_id, k_idea, k_aes, k_mac, aes_nonce = derive_receiver_keys(receiver=receiver, sender_bundle=sender_bundle, sender_ek_public_pem=header['sender_ek_public_pem'], message_number=int(header['message_number']), nonce_8=nonce)
    if session_id != header['session_id']:
        raise ValueError('Session ID inválido: no coincide con las claves derivadas.')
    expected_tag = hmac_sha256(k_mac, canonical_json(header) + ciphertext)
    if not py_hmac.compare_digest(expected_tag, received_tag):
        raise ValueError('HMAC inválido: el paquete fue alterado o las claves no coinciden.')
    sender_sig_pub = load_public_key(sender_bundle['sig_public_pem'])
    unsigned_packet = {'header': header, 'ciphertext_b64': packet['ciphertext_b64'], 'tag_b64': packet['tag_b64']}
    signature = b64d(packet['signature_b64'])
    if not ecdsa_verify(sender_sig_pub, signature, canonical_json(unsigned_packet)):
        raise ValueError('Firma digital inválida: no se puede autenticar al emisor.')
    idea_layer = aes_ctr_xor(ciphertext, k_aes, aes_nonce)
    plaintext = idea_rej_tctr_xor(idea_layer, k_idea, nonce).decode('utf-8')
    receiver.seen_messages.append(replay_key)
    return plaintext


def decrypt_message_trace(receiver: LocalUser, sender_bundle: Dict[str, Any], packet: Dict[str, Any], marcar_visto: bool=False) -> Dict[str, Any]:
    pasos: List[Dict[str, Any]] = []
    header = packet['header']
    pasos.append({'paso': 1, 'nombre': 'Lectura del paquete', 'resultado': 'Se separan cabecera, texto cifrado final, HMAC y firma digital.', 'algoritmo': header['algorithm'], 'cifrado': header.get('cipher_stack', 'IDEA-TCTR+AES-CTR')})
    verify_public_bundle(sender_bundle)
    pasos.append({'paso': 2, 'nombre': 'Verificación de clave pública del emisor', 'resultado': 'La preclave pública del emisor tiene firma válida.', 'algoritmo': 'ECDSA'})
    if header['receiver'] != receiver.username:
        raise ValueError('Este paquete no pertenece a este receptor.')
    if header['algorithm'] != ALGORITHM_NAME:
        raise ValueError('Algoritmo no reconocido.')
    replay_key = f"{header['session_id']}:{header['message_number']}:{header['nonce_b64']}"
    if marcar_visto and replay_key in receiver.seen_messages:
        raise ValueError('Mensaje rechazado: posible replay, ya fue procesado.')
    if abs(now_unix() - int(header['timestamp'])) > 86400:
        raise ValueError('Mensaje rechazado: timestamp fuera de la ventana aceptada.')
    if header['sender'] != sender_bundle['username']:
        raise ValueError('El bundle público no corresponde al emisor del paquete.')
    pasos.append({'paso': 3, 'nombre': 'Validación de receptor, emisor, timestamp y anti-replay', 'resultado': 'El paquete pertenece a Persona 2, el emisor coincide y el timestamp está dentro de la ventana aceptada.', 'session_id': header['session_id'], 'numero_mensaje': header['message_number']})
    nonce = b64d(header['nonce_b64'])
    ciphertext = b64d(packet['ciphertext_b64'])
    received_tag = b64d(packet['tag_b64'])
    session_id, k_idea, k_aes, k_mac, aes_nonce = derive_receiver_keys(receiver=receiver, sender_bundle=sender_bundle, sender_ek_public_pem=header['sender_ek_public_pem'], message_number=int(header['message_number']), nonce_8=nonce)
    if session_id != header['session_id']:
        raise ValueError('Session ID inválido: no coincide con las claves derivadas.')
    pasos.append({'paso': 4, 'nombre': 'Regeneración de secreto y claves', 'resultado': 'Persona 2 reconstruye las mismas claves usando ECDH + HKDF-SHA256.', 'algoritmos': ['ECC/ECDH', 'HKDF-SHA256'], 'k_idea_fp': fingerprint(k_idea, 16), 'k_aes_fp': fingerprint(k_aes, 16), 'k_mac_fp': fingerprint(k_mac, 16)})
    expected_tag = hmac_sha256(k_mac, canonical_json(header) + ciphertext)
    if not py_hmac.compare_digest(expected_tag, received_tag):
        raise ValueError('HMAC inválido: el paquete fue alterado o las claves no coinciden.')
    pasos.append({'paso': 5, 'nombre': 'Verificación de integridad', 'resultado': 'El HMAC calculado coincide con el HMAC recibido. El paquete no fue alterado.', 'algoritmo': 'HMAC-SHA256', 'hmac_fp': fingerprint(expected_tag, 16)})
    sender_sig_pub = load_public_key(sender_bundle['sig_public_pem'])
    unsigned_packet = {'header': header, 'ciphertext_b64': packet['ciphertext_b64'], 'tag_b64': packet['tag_b64']}
    signature = b64d(packet['signature_b64'])
    if not ecdsa_verify(sender_sig_pub, signature, canonical_json(unsigned_packet)):
        raise ValueError('Firma digital inválida: no se puede autenticar al emisor.')
    pasos.append({'paso': 6, 'nombre': 'Verificación de firma digital', 'resultado': 'La firma digital es válida. El paquete fue generado por la Persona 1 esperada.', 'algoritmo': 'ECDSA', 'firma_fp': fingerprint(signature, 16)})
    idea_layer = aes_ctr_xor(ciphertext, k_aes, aes_nonce)
    pasos.append({
    "paso": 7,
    "nombre": "Descifrado de capa externa AES-CTR",
    "resultado": "El texto cifrado final se convierte de Base64 a bytes y luego se descifra con AES-CTR. La salida obtenida todavía no es el mensaje original, sino una capa intermedia cifrada por IDEA.",
    "algoritmo": "AES-CTR",
    "entrada_base64": packet["ciphertext_b64"],
    "entrada_hex": ciphertext.hex(),
    "nonce_aes_base64": header.get("aes_nonce_b64"),
    "salida_intermedia_base64": b64e(idea_layer),
    "salida_intermedia_hex": idea_layer.hex()
    })
    plaintext_bytes = idea_rej_tctr_xor(idea_layer, k_idea, nonce)
    plaintext = plaintext_bytes.decode('utf-8')
    pasos.append({
    "paso": 8,
    "nombre": "Descifrado de capa interna IDEA-TCTR",
    "resultado": "La capa intermedia obtenida desde AES se descifra con IDEA-TCTR usando la clave IDEA derivada y el nonce IDEA. La salida final es el mensaje original.",
    "algoritmo": "IDEA-TCTR",
    "entrada_intermedia_base64": b64e(idea_layer),
    "entrada_intermedia_hex": idea_layer.hex(),
    "nonce_idea_base64": header["nonce_b64"],
    "salida_texto_plano": plaintext,
    "salida_texto_plano_hex": plaintext_bytes.hex()
    })
    if marcar_visto:
        receiver.seen_messages.append(replay_key)
    return {'algoritmo': ALGORITHM_NAME, 'version': header.get('version'), 'cifrado_cascada': header.get('cipher_stack', 'IDEA-TCTR+AES-CTR'), 'paquete_id_origen': fingerprint(canonical_json(packet), 16), 'mensaje_final': plaintext, 'pasos': pasos}
