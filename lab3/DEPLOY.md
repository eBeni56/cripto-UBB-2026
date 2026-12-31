# Deploy

Platform: **Render** (ingyenes Web Service csomag), mind a négy szereplő
ugyanabból a GitHub repóból, külön szolgáltatásként.

## Beállítások szolgáltatásonként

| Szolgáltatás | Root Directory | Build Command | Start Command |
|---|---|---|---|
| KeyServer | `lab3` | `pip install -r requirements.txt` | `python keyserver.py` |
| A kliens | `lab3` | ua. | `python client.py` |
| B kliens | `lab3` | ua. | `python client.py` |
| Proxy | `lab3` | ua. | `python proxy.py` |

## Környezeti változók

| Szolgáltatás | Változók |
|---|---|
| KeyServer | `CONTROL_TOKEN` |
| A kliens | `CLIENT_ID=ebim2438-1`, `KEYSERVER_URL`, `CONTROL_TOKEN`, `PUBLIC_URL` |
| B kliens | `CLIENT_ID=ebim2438-2`, `KEYSERVER_URL`, `CONTROL_TOKEN`, `PUBLIC_URL` |
| Proxy | `CONTROL_TOKEN`, `PUBLIC_URL` |

`PORT`-ot nem kellett megadni, azt a Render automatikusan beállítja.

## Végleges URL-ek

| Szereplő | URL |
|---|---|
| KeyServer | `https://cripto-ubb-2026.onrender.com` |
| A kliens | `https://cripto-ubb-2026-1.onrender.com` |
| B kliens | `https://cripto-ubb-2026-2.onrender.com` |
| Proxy | `https://cripto-ubb-2026-proxy.onrender.com` |

A `CONTROL_TOKEN`-t a fenti URL-ekkel együtt a Canvasban adtam le, nem került
a repóba.