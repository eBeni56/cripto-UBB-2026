import os
from flask import Flask, request, jsonify, Response

import common


# letrehozza a keyserver flask alkalmazast es a vegpontokat
def create_keyserver(control_token=""):
    app = Flask("keyserver")
    db = {}
    log, log_lines = common.make_logger("KEYSERVER")

    # elmenti vagy felulirja egy kliens adatait
    @app.post("/register")
    def register():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify({"error": "bad request"}), 400
        cid = body.get("client_id")
        url = body.get("url")
        pubkey = body.get("pubkey")
        # alap ellenorzes a kotelezo mezokre
        if not cid or not url or not isinstance(pubkey, dict) or "n" not in pubkey or "e" not in pubkey:
            return jsonify({"error": "bad request"}), 400
        # ha mar letezik a client id, direkt felulirjuk (szandekos gyengeseg)
        db[cid] = {"url": url, "pubkey": pubkey}
        log("-", f"register {cid} -> {url}")
        return jsonify({"status": "ok"}), 200

    # lekerdezi egy kliens cimet es nyilvanos kulcsat
    @app.get("/lookup/<cid>")
    def lookup(cid):
        if cid not in db:
            return jsonify({"error": "not found"}), 404
        log("-", f"lookup {cid}")
        return jsonify({
            "client_id": cid,
            "url": db[cid]["url"],
            "pubkey": db[cid]["pubkey"],
        }), 200

    # visszaadja a naplot ha jo a token
    @app.get("/log")
    def getlog():
        if request.headers.get("X-Control-Token", "") != control_token:
            return jsonify({"error": "unauthorized"}), 401
        return Response("\n".join(log_lines), mimetype="text/plain")

    return app


if __name__ == "__main__":
    token = os.environ.get("CONTROL_TOKEN", "")
    app = create_keyserver(token)
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
