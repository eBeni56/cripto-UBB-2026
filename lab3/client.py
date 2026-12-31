import os
import json
import time
import threading

import requests
from flask import Flask, request, jsonify, Response
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

import common


# letrehozza a kliens flask alkalmazast a megadott beallitasokkal
def create_client(cfg):
    app = Flask("client-" + cfg["client_id"])
    log, log_lines = common.make_logger("CLIENT " + cfg["client_id"])

    st = {
        "client_id": cfg["client_id"],
        "public_url": cfg["public_url"],
        "keyserver_url": cfg["keyserver_url"],
        "control_token": cfg.get("control_token", ""),
        "algorithms": cfg.get("algorithms") or list(common.DEFAULT_ALGORITHMS),
        "rsa": RSA.generate(2048),
        "sessions": {},
        "lock": threading.Lock(),
    }
    log("-", "RSA kulcspar generalva (2048 bit)")

    # beregisztralja a sajat cimet es nyilvanos kulcsat a keyserveren
    def register_self():
        pub = common.pubkey_to_json(st["rsa"].publickey())
        body = {"client_id": st["client_id"], "url": st["public_url"], "pubkey": pub}
        try:
            r = requests.post(st["keyserver_url"].rstrip("/") + "/register", json=body, timeout=30)
            if r.status_code == 200:
                log("-", f"regisztralva a KeyServeren mint {st['client_id']}")
            else:
                log("-", f"regisztracio elutasitva: HTTP {r.status_code}")
        except Exception as e:
            log("-", f"regisztracio sikertelen: {e}")

    # lekeri egy masik kliens adatait a keyserverrol
    def lookup(cid):
        r = requests.get(st["keyserver_url"].rstrip("/") + "/lookup/" + cid, timeout=30)
        if r.status_code != 200:
            log("-", f"lookup {cid} sikertelen: HTTP {r.status_code}")
            return None
        log("-", f"lookup {cid} a KeyServerrol")
        return r.json()

    # letrehoz egy ures session szotarat egy uj beszelgeteshez
    def new_session(role, peer_id, peer_url, peer_pubkey):
        return {
            "role": role,
            "peer_id": peer_id,
            "peer_url": peer_url,
            "peer_pubkey": peer_pubkey,
            "algo": None,
            "key_A": None,
            "key_B": None,
            "key": None,
            "transfer": None,
        }

    # osszerak es elkuldi a boritekot a partnernek
    def send_env(mtype, sid, s, payload):
        env = common.make_envelope(mtype, st["client_id"], s["peer_id"], sid, payload)
        common.send(s["peer_url"], env)
        log(sid, f"elkuldve: {mtype} -> {s['peer_id']}")

    # kiszamolja es elnaplozza a kozos szimmetrikus kulcsot
    def finalize_key(sid, s):
        _, _, keylen = common.algo_funcs(s["algo"])
        s["key"] = common.common_key(s["key_A"], s["key_B"], keylen)
        log(sid, f"key_A={s['key_A'].hex()} key_B={s['key_B'].hex()} kozos_kulcs={s['key'].hex()}")

    # kezdemenyezo oldalrol elindit egy uj beszelgetest a hello kuldesevel
    def start_conversation(peer_id, transfer):
        info = lookup(peer_id)
        if info is None:
            log("-", f"ismeretlen partner: {peer_id}")
            return
        sid = get_random_bytes(8).hex()
        s = new_session("initiator", peer_id, info["url"], common.pubkey_from_json(info["pubkey"]))
        s["transfer"] = transfer
        with st["lock"]:
            st["sessions"][sid] = s
        log(sid, f"beszelgetes inditasa -> {peer_id}")
        payload = common.b64e(json.dumps({"algorithms": st["algorithms"]}).encode())
        send_env("hello", sid, s, payload)

    # titkosit es elkuldi egy szoveges uzenetet a partnernek
    def send_message(sid, s, text):
        payload = common.encrypt_msg(text.encode("utf-8"), s["key"], s["algo"])
        env = common.make_envelope("msg", st["client_id"], s["peer_id"], sid, payload)
        common.send(s["peer_url"], env)
        log(sid, f"msg kuldve -> {s['peer_id']} ({len(text)} karakter) | nyilt: {text}")
        log(sid, f"msg payload (base64): {payload}")

    # elkuldi az opcionalis utalast, ket hosszu uzenetet, majd a bye zaro uzenetet
    def send_all_messages(sid):
        s = st["sessions"].get(sid)
        if s is None:
            return
        # ha van utalas, azt kuldjuk el eloszor
        if s.get("transfer"):
            t = s["transfer"]
            note = t.get("note", "utalas")
            text = f"OSSZEG={t['amount']};TOKEN={t['token']};MEGJEGYZES={note}"
            send_message(sid, s, text)
        # ket darab legalabb 256 karakteres uzenet
        minta = "Ez egy teszt uzenet a titkositott csatornan keresztul. "
        for i in range(2):
            text = f"[{i + 1}. uzenet] " + minta * 6
            send_message(sid, s, text[:300])
        # varunk egy kicsit a valaszokra a lezaras elott
        time.sleep(2)
        send_env("bye", sid, s, common.b64e(b""))
        log(sid, "bye elkuldve, session lezarva")
        with st["lock"]:
            st["sessions"].pop(sid, None)

    # fogado oldalon feldolgozza a hello uzenetet es visszakuldi az ack ot
    def handle_hello(env):
        sid = env["session_id"]
        frm = env["from"]
        info = lookup(frm)
        if info is None:
            return
        their = json.loads(common.b64d(env["payload"]))["algorithms"]
        chosen = common.choose_algo(their, st["algorithms"])
        s = new_session("responder", frm, info["url"], common.pubkey_from_json(info["pubkey"]))
        s["algo"] = chosen
        with st["lock"]:
            st["sessions"][sid] = s
        if chosen is None:
            log(sid, f"hello {frm}-tol, nincs kozos algoritmus (chosen=null)")
        else:
            log(sid, f"hello {frm}-tol, valasztott algoritmus: {chosen}")
        payload = common.b64e(json.dumps({"algorithms": st["algorithms"], "chosen": chosen}).encode())
        send_env("ack", sid, s, payload)

    # kezdemenyezo oldalon ellenorzi az ack ot es elkuldja a key a felkulcsot
    def handle_ack(env):
        sid = env["session_id"]
        s = st["sessions"].get(sid)
        if s is None:
            return
        data = json.loads(common.b64d(env["payload"]))
        chosen = data.get("chosen")
        # megnezzuk hogy a valasztott algoritmus tenyleg az elso kozos elem e
        expected = common.choose_algo(st["algorithms"], data.get("algorithms") or [])
        if chosen is None or expected is None or not common.same_algo(chosen, expected):
            log(sid, f"ervenytelen valasztott algoritmus (chosen={chosen}), bye")
            send_env("bye", sid, s, common.b64e(b""))
            with st["lock"]:
                st["sessions"].pop(sid, None)
            return
        s["algo"] = chosen
        s["key_A"] = get_random_bytes(32)
        log(sid, f"ack ok, algoritmus={chosen}, key_A generalva")
        payload = common.b64e(common.rsa_encrypt(s["peer_pubkey"], s["key_A"]))
        send_env("halfsecret", sid, s, payload)

    # feldolgozza a bejovo felkulcsot es ha mindketto megvan kiszamolja a kozos kulcsot
    def handle_halfsecret(env):
        sid = env["session_id"]
        s = st["sessions"].get(sid)
        if s is None:
            return
        half = common.rsa_decrypt(st["rsa"], common.b64d(env["payload"]))
        if s["role"] == "responder":
            # fogado: megkaptuk key a t, generaljuk es visszakuldjuk key b t
            s["key_A"] = half
            s["key_B"] = get_random_bytes(32)
            finalize_key(sid, s)
            payload = common.b64e(common.rsa_encrypt(s["peer_pubkey"], s["key_B"]))
            send_env("halfsecret", sid, s, payload)
        else:
            # kezdemenyezo: megkaptuk key b t, indulhatnak az uzenetek
            s["key_B"] = half
            finalize_key(sid, s)
            threading.Thread(target=send_all_messages, args=(sid,), daemon=True).start()

    # visszafejti a bejovo uzenetet, naplozza es fogadokent valaszol ra
    def handle_msg(env):
        sid = env["session_id"]
        s = st["sessions"].get(sid)
        if s is None or s["key"] is None:
            return
        text = common.decrypt_msg(env["payload"], s["key"], s["algo"]).decode("utf-8", "replace")
        # ha utalas jott, a kotelezo formatumban naplozzuk
        if text.startswith("OSSZEG="):
            osszeg, token = common.parse_transfer(text)
            log(sid, f"UTALAS osszeg={osszeg} token={token}")
        else:
            log(sid, f"msg erkezett ({len(text)} karakter): {text}")
        # a fogado minden uzenetre valaszol egy hosszu uzenettel
        if s["role"] == "responder":
            valasz = "[valasz] " + "Koszonom az uzenetet, ez itt a valaszom. " * 7
            send_message(sid, s, valasz[:300])

    # lezarja es torli a sessiont
    def handle_bye(env):
        sid = env["session_id"]
        log(sid, "bye erkezett, session vege")
        with st["lock"]:
            st["sessions"].pop(sid, None)

    # tipus alapjan tovabbadja a boritekot a megfelelo kezelo fuggvenynek
    def handle(env):
        mtype = env.get("type")
        if mtype == "hello":
            handle_hello(env)
        elif mtype == "ack":
            handle_ack(env)
        elif mtype == "halfsecret":
            handle_halfsecret(env)
        elif mtype == "msg":
            handle_msg(env)
        elif mtype == "bye":
            handle_bye(env)

    # biztonsagosan lefuttatja a feldolgozast a hatterszalon es elkapja a hibakat
    def safe_handle(env):
        try:
            sid = env.get("session_id", "-")
            log(sid, f"boritek erkezett: {env.get('type')} {env.get('from')}->{env.get('to')}")
            handle(env)
        except Exception as e:
            log(env.get("session_id", "-"), f"hiba a feldolgozasban: {e}")

    # ellenorzi a vezerlo tokent a keres fejleceben
    def token_ok():
        return request.headers.get("X-Control-Token", "") == st["control_token"]

    # ellenorzi hogy a boritekban megvan e mind az ot kotelezo mezo
    def valid_envelope(env):
        keys = ("type", "from", "to", "session_id", "payload")
        return isinstance(env, dict) and all(k in env for k in keys)

    # fogadja a bejovo boritekot es azonnal 202 vel valaszol
    @app.post("/inbox")
    def inbox():
        env = request.get_json(silent=True)
        if not valid_envelope(env):
            return jsonify({"error": "bad request"}), 400
        threading.Thread(target=safe_handle, args=(env,), daemon=True).start()
        return jsonify({"status": "accepted"}), 202

    # elindit egy uj beszelgetest egy masik klienssel
    @app.post("/control/start")
    def control_start():
        if not token_ok():
            return jsonify({"error": "unauthorized"}), 401
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or not body.get("peer"):
            return jsonify({"error": "bad request"}), 400
        peer = body.get("peer")
        transfer = body.get("transfer")
        threading.Thread(target=start_conversation, args=(peer, transfer), daemon=True).start()
        return jsonify({"status": "ok"}), 200

    # atallitja a keyservert vagy az algoritmusokat es ujraregisztral uj kulccsal
    @app.post("/control/configure")
    def control_configure():
        if not token_ok():
            return jsonify({"error": "unauthorized"}), 401
        body = request.get_json(silent=True) or {}
        if body.get("keyserver"):
            st["keyserver_url"] = body["keyserver"]
        if body.get("algorithms"):
            st["algorithms"] = body["algorithms"]
        st["rsa"] = RSA.generate(2048)
        log("-", "uj RSA kulcspar generalva (configure)")
        register_self()
        return jsonify({"status": "ok"}), 200

    # visszaadja a naplot ha jo a token
    @app.get("/log")
    def getlog():
        if not token_ok():
            return jsonify({"error": "unauthorized"}), 401
        return Response("\n".join(log_lines), mimetype="text/plain")

    app.register_self = register_self
    return app


if __name__ == "__main__":
    algos = None
    if os.environ.get("ALGORITHMS"):
        algos = json.loads(os.environ["ALGORITHMS"])
    cfg = {
        "client_id": os.environ.get("CLIENT_ID", "kliens-1"),
        "public_url": os.environ.get("PUBLIC_URL", "http://localhost:5001"),
        "keyserver_url": os.environ.get("KEYSERVER_URL", "http://localhost:5000"),
        "control_token": os.environ.get("CONTROL_TOKEN", ""),
        "algorithms": algos,
    }
    app = create_client(cfg)
    app.register_self()
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5001)))
