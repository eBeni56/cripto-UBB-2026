import os
import sys
import base64
import hashlib
import datetime

import requests
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lab2"))
import lab2

MANDATORY_ALGO = {"cipher": "AES-128", "blocksize": 16, "mode": "CBC", "padding": "SF"}
DEFAULT_ALGORITHMS = [MANDATORY_ALGO]


# bajtokbol base64 szoveget keszit
def b64e(data):
    return base64.b64encode(data).decode("ascii")


# base64 szoveget visszaalakit bajtokka
def b64d(text):
    return base64.b64decode(text)


# nagy egesz szambol base64 szoveget keszit vezeto nullak nelkul
def _int_to_b64(x):
    length = (x.bit_length() + 7) // 8
    return b64e(x.to_bytes(length, "big"))


# base64 szoveget visszaalakit egesz szamma
def _b64_to_int(text):
    return int.from_bytes(b64d(text), "big")


# rsa nyilvanos kulcsbol json szotarat keszit
def pubkey_to_json(pubkey):
    return {"n": _int_to_b64(pubkey.n), "e": _int_to_b64(pubkey.e)}


# json szotarbol visszaepiti az rsa nyilvanos kulcsot
def pubkey_from_json(d):
    return RSA.construct((_b64_to_int(d["n"]), _b64_to_int(d["e"])))


# titkosit egy adatot rsa oaep sha256 hasznalataval
def rsa_encrypt(pubkey, data):
    cipher = PKCS1_OAEP.new(pubkey, hashAlgo=SHA256)
    return cipher.encrypt(data)


# visszafejt egy rsa oaep sha256 titkositott adatot
def rsa_decrypt(privkey, data):
    cipher = PKCS1_OAEP.new(privkey, hashAlgo=SHA256)
    return cipher.decrypt(data)


# kiszamolja a ket felkulcsbol a kozos szimmetrikus kulcsot
def common_key(key_A, key_B, keylen):
    full = hashlib.sha256(key_A + key_B).digest()
    return full[:keylen]


# visszaadja az algoritmushoz tartozo kodolo es dekodolo fuggvenyt meg a kulcshosszt
def algo_funcs(algo):
    cipher = algo["cipher"]
    if cipher == "AES-128":
        return lab2.AES128ENCODE, lab2.AES128DECODE, 16
    if cipher == "VIGENERE-BIN":
        return lab2.VIGENEREBINENCODE, lab2.VIGENEREBINDECODE, algo["blocksize"]
    raise ValueError(f"ismeretlen cipher: {cipher}")


# megnezi hogy ket algoritmusleiro teljesen megegyezik e
def same_algo(a, b):
    fields = ("cipher", "blocksize", "mode", "padding")
    return all(a.get(f) == b.get(f) for f in fields)


# kivalasztja a partner listajabol az elso kozos algoritmust
def choose_algo(their_list, my_list):
    for alg in their_list:
        for mine in my_list:
            if same_algo(alg, mine):
                return mine
    return None


# titkositja az uzenetet a lab2 modullal es base64 ben adja vissza
def encrypt_msg(plaintext, key, algo):
    enc, _, _ = algo_funcs(algo)
    n = algo["blocksize"]
    mode = algo["mode"]
    padding = algo["padding"]
    # ecb modban nincs iv
    if mode == "ECB":
        ct = lab2.arrayEncoder(n, enc, key, mode, plaintext, padding, None)
        return b64e(ct)
    # tobbi modban uj veletlen iv kerul a titkos szoveg ele
    iv = os.urandom(n)
    ct = lab2.arrayEncoder(n, enc, key, mode, plaintext, padding, iv)
    return b64e(iv + ct)


# visszafejti a base64 uzenetet a lab2 modullal
def decrypt_msg(payload, key, algo):
    enc, dec, _ = algo_funcs(algo)
    n = algo["blocksize"]
    mode = algo["mode"]
    padding = algo["padding"]
    raw = b64d(payload)
    # ecb modban a teljes adat a titkos szoveg
    if mode == "ECB":
        return lab2.arrayDecoder(n, enc, dec, key, mode, raw, padding, None)
    # az elso blokk az iv, a maradek a titkos szoveg
    iv = raw[:n]
    ct = raw[n:]
    return lab2.arrayDecoder(n, enc, dec, key, mode, ct, padding, iv)


# kiszedi az osszeget es a tokent az utalasuzenetbol
def parse_transfer(text):
    osszeg = "?"
    token = "?"
    for part in text.split(";"):
        if part.startswith("OSSZEG="):
            osszeg = part[len("OSSZEG="):]
        elif part.startswith("TOKEN="):
            token = part[len("TOKEN="):]
    return osszeg, token


# osszerak egy uzenetboritekot a kozos formatum szerint
def make_envelope(mtype, frm, to, session_id, payload_b64):
    return {
        "type": mtype,
        "from": frm,
        "to": to,
        "session_id": session_id,
        "payload": payload_b64,
    }


# elkuld egy boritekot a cimzett inbox vegpontjara
def send(url, envelope, timeout=30):
    try:
        requests.post(url.rstrip("/") + "/inbox", json=envelope, timeout=timeout)
    except Exception:
        pass


# letrehoz egy naplozo fuggvenyt es a sorok listajat
def make_logger(role):
    lines = []

    # hozzaad egy sort a naplohoz es kiirja a kepernyore
    def log(session_id, event):
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"{ts} | {role} | {session_id} | {event}"
        lines.append(line)
        print(line, flush=True)

    return log, lines
