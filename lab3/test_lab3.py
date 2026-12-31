import re
import time
import threading

import requests
from werkzeug.serving import make_server
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

import common
import keyserver
import client


# letrehoz egy tesztklienst a keyserverhez
def _ks_client():
    app = keyserver.create_keyserver(control_token="titok")
    return app.test_client()


# general egy teszt rsa nyilvanos kulcsot json formatumban
def _dummy_pubkey():
    return common.pubkey_to_json(RSA.generate(2048).publickey())


# teszteli a regisztraciot es a lekerdezest
def test_keyserver_register_and_lookup():
    c = _ks_client()
    pub = _dummy_pubkey()
    r = c.post("/register", json={"client_id": "a-1", "url": "http://a", "pubkey": pub})
    assert r.status_code == 200
    r = c.get("/lookup/a-1")
    assert r.status_code == 200
    assert r.get_json()["url"] == "http://a"


# teszteli hogy a regisztracio felulirja a regit
def test_keyserver_overwrite():
    c = _ks_client()
    pub = _dummy_pubkey()
    c.post("/register", json={"client_id": "a-1", "url": "http://regi", "pubkey": pub})
    c.post("/register", json={"client_id": "a-1", "url": "http://uj", "pubkey": pub})
    assert c.get("/lookup/a-1").get_json()["url"] == "http://uj"


# teszteli a 404 valaszt ismeretlen azonositonal
def test_keyserver_not_found():
    c = _ks_client()
    assert c.get("/lookup/nincs-ilyen").status_code == 404


# teszteli a 400 valaszt hibas keresnel
def test_keyserver_bad_request():
    c = _ks_client()
    assert c.post("/register", json={"client_id": "a-1"}).status_code == 400


# teszteli hogy a naplo csak jo tokennel erheto el
def test_keyserver_log_needs_token():
    c = _ks_client()
    assert c.get("/log").status_code == 401
    assert c.get("/log", headers={"X-Control-Token": "titok"}).status_code == 200


# ellenorzi a feladat 3.3 tesztvektorat
def test_common_key_vector():
    kA = bytes(range(0x00, 0x20))
    kB = bytes(range(0x20, 0x40))
    k = common.common_key(kA, kB, 16)
    assert k.hex() == "fdeab9acf3710362bd2658cdc9a29e8f"


# teszteli az rsa oaep titkositast es visszafejtest
def test_rsa_oaep_roundtrip():
    key = RSA.generate(2048)
    titok = get_random_bytes(32)
    ct = common.rsa_encrypt(key.publickey(), titok)
    assert common.rsa_decrypt(key, ct) == titok


# teszteli a nyilvanos kulcs json atalakitasat oda vissza
def test_pubkey_json_roundtrip():
    key = RSA.generate(2048)
    d = common.pubkey_to_json(key.publickey())
    assert d["e"] == "AQAB"
    vissza = common.pubkey_from_json(d)
    assert vissza.n == key.n and vissza.e == key.e


# teszteli a szimmetrikus uzenettitkositast oda vissza
def test_msg_roundtrip():
    key = common.common_key(b"a" * 32, b"b" * 32, 16)
    algo = common.MANDATORY_ALGO
    pt = "Szia, ez egy hosszabb teszt uzenet a csatornan.".encode("utf-8")
    payload = common.encrypt_msg(pt, key, algo)
    assert common.decrypt_msg(payload, key, algo) == pt


# teszteli az algoritmusvalasztast ha van kozos elem
def test_choose_algo_kozos_van():
    aes = common.MANDATORY_ALGO
    vig = {"cipher": "VIGENERE-BIN", "blocksize": 8, "mode": "ECB", "padding": "DES"}
    assert common.choose_algo([vig, aes], [aes]) == aes


# teszteli az algoritmusvalasztast ha nincs kozos elem
def test_choose_algo_nincs_kozos():
    vig = {"cipher": "VIGENERE-BIN", "blocksize": 8, "mode": "ECB", "padding": "DES"}
    assert common.choose_algo([vig], [common.MANDATORY_ALGO]) is None


# teszteli a boritek osszerakasat
def test_make_envelope():
    env = common.make_envelope("msg", "a-1", "b-2", "sid123", "AAAA")
    assert env == {
        "type": "msg",
        "from": "a-1",
        "to": "b-2",
        "session_id": "sid123",
        "payload": "AAAA",
    }


# teszteli az utalasuzenet szetbontasat
def test_parse_transfer():
    osszeg, token = common.parse_transfer("OSSZEG=000000100;TOKEN=3f9a1c0b7d2e4a65;MEGJEGYZES=valami")
    assert osszeg == "000000100"
    assert token == "3f9a1c0b7d2e4a65"


# ellenorzi a bitflip xor szamitast az iv bajtokon
def test_bitflip_szamitas():
    iv = bytearray(16)
    orig = "000000100"
    targ = "000900100"
    for i in range(len(orig)):
        iv[7 + i] ^= ord(orig[i]) ^ ord(targ[i])
    valtozott = [(i, b) for i, b in enumerate(iv) if b != 0]
    assert valtozott == [(10, 0x09)]


class _Server:
    # letrehoz egy hatterszalon futo tesztszervert
    def __init__(self, app, port):
        self.srv = make_server("127.0.0.1", port, app)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)

    # elinditja a tesztszervert
    def start(self):
        self.thread.start()

    # leallitja a tesztszervert
    def stop(self):
        self.srv.shutdown()


# megvarja amig egy szoveg megjelenik a szerver naplojaban
def _wait_for_log(url, token, needle, timeout=15):
    vege = time.time() + timeout
    while time.time() < vege:
        try:
            r = requests.get(url + "/log", headers={"X-Control-Token": token}, timeout=5)
            if needle in r.text:
                return r.text
        except Exception:
            pass
        time.sleep(0.3)
    return ""


# helyi integracios teszt egy keyserverrel es ket klienssel
def test_teljes_beszelgetes():
    token = "T"
    ks_url = "http://127.0.0.1:5100"
    a_url = "http://127.0.0.1:5101"
    b_url = "http://127.0.0.1:5102"

    ks_app = keyserver.create_keyserver(control_token=token)
    a_app = client.create_client({
        "client_id": "aaaa1234-1",
        "public_url": a_url,
        "keyserver_url": ks_url,
        "control_token": token,
    })
    b_app = client.create_client({
        "client_id": "bbbb5678-2",
        "public_url": b_url,
        "keyserver_url": ks_url,
        "control_token": token,
    })

    servers = [_Server(ks_app, 5100), _Server(a_app, 5101), _Server(b_app, 5102)]
    for s in servers:
        s.start()
    time.sleep(0.5)

    try:
        # regisztracio es beszelgetes inditasa utalassal
        a_app.register_self()
        b_app.register_self()
        time.sleep(0.3)

        requests.post(
            a_url + "/control/start",
            headers={"X-Control-Token": token},
            json={
                "peer": "bbbb5678-2",
                "transfer": {"amount": "000000100", "token": "3f9a1c0b7d2e4a65"},
            },
            timeout=5,
        )

        # megvarjuk az utalas es a valasz naplozasat
        _wait_for_log(b_url, token, "UTALAS")
        _wait_for_log(a_url, token, "msg erkezett")
        a_log = requests.get(a_url + "/log", headers={"X-Control-Token": token}).text
        b_log = requests.get(b_url + "/log", headers={"X-Control-Token": token}).text

        assert "UTALAS osszeg=000000100 token=3f9a1c0b7d2e4a65" in b_log
        assert "kozos_kulcs=" in a_log and "kozos_kulcs=" in b_log

        # kiolvassa a kozos kulcsot a naplobol
        def kulcs(logtext):
            m = re.search(r"kozos_kulcs=([0-9a-f]+)", logtext)
            return m.group(1) if m else None

        assert kulcs(a_log) is not None
        assert kulcs(a_log) == kulcs(b_log)

        # ellenorzi hogy a valaszok legalabb 256 karakteresek
        hosszak = [int(x) for x in re.findall(r"msg erkezett \((\d+) karakter", a_log)]
        assert hosszak and all(h >= 256 for h in hosszak)
    finally:
        for s in servers:
            s.stop()
