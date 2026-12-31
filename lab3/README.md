# Lab3 – Titkosított üzenetküldő rendszer

Két kliens RSA-2048 kulcs cserével és a 2. laboros tömbtitkosítóval beszélget egymással. 
A KeyServer direkt egyszerű, hitelesítés nélküli telefonkönyv, hogy utána meg tudjuk támadni a proxyval.

## Fileok

- `keyserver.py` – nyilvános telefonkönyv (`POST /register`, `GET /lookup/<id>`, `GET /log`).
- `client.py` – maga a kliens (`POST /inbox`, `POST /control/start`, `POST /control/configure`, `GET /log`). Ebből fut két példány: A és B.
- `proxy.py` – a támadó proxy (`POST /inbox`, `POST /control/attack`, `GET /log`).
- `common.py` – közös segédfüggvények (base64, RSA-OAEP, közös kulcs, titkosítás, naplózás).
- `test_lab3.py` – unit tesztek és egy helyi integrációs teszt.

## Működés

1. Mindkét kliens induláskor generál egy RSA-2048 kulcspárt és beregisztrál a KeyServerre.
2. Beszélgetés elején A és B lekéri egymás címét és nyilvános kulcsát a KeyServerről.
3. Megegyeznek egy algoritmusban (`hello` és `ack`).
4. Küldenek egymásnak 32-32 véletlen bájtot (`key_A`, `key_B`) RSA-OAEP-pel (SHA-256) titkosítva.
5. A közös kulcs: `SHA-256(key_A || key_B)` első *L* bájtja (*L* a kulcshossz).
6. Az üzeneteket a `lab2.py` titkosítja

## Környezeti változók

- `CLIENT_ID` – a kliens neve (pl. `ebim2438-1`)
- `PUBLIC_URL` – a szolgáltatás saját címe (kliens, proxy)
- `KEYSERVER_URL` – a KeyServer címe (kliens)
- `CONTROL_TOKEN` – a `/control/*` és `/log` hívásokhoz kellő jelszó (mindegyik)
- `ALGORITHMS` – opcionális JSON lista az algoritmusokról (kliens)
- `PORT` – ezen a porton figyel a szerver (mindegyik)

## Futtatás helyben

Először telepítsük a csomagokat:

```
pip install -r requirements.txt
```

Utána 4 külön terminálban elindítjuk a szereplőket:

```
# KeyServer
PORT=5000 CONTROL_TOKEN=titok python keyserver.py

# A kliens
PORT=5001 CLIENT_ID=ebim2438-1 PUBLIC_URL=http://localhost:5001 \
  KEYSERVER_URL=http://localhost:5000 CONTROL_TOKEN=titok python client.py

# B kliens
PORT=5002 CLIENT_ID=ebim2438-2 PUBLIC_URL=http://localhost:5002 \
  KEYSERVER_URL=http://localhost:5000 CONTROL_TOKEN=titok python client.py

# Proxy
PORT=5003 PUBLIC_URL=http://localhost:5003 CONTROL_TOKEN=titok python proxy.py
```

Beszélgetés indítása egy utalással:

```
curl -X POST http://localhost:5001/control/start \
  -H "X-Control-Token: titok" -H "Content-Type: application/json" \
  -d '{"peer":"ebim2438-2","transfer":{"amount":"000000100","token":"3f9a1c0b7d2e4a65"}}'
```

Napló megnézése:

```
curl -H "X-Control-Token: titok" http://localhost:5002/log
```

## Algoritmusok és kulcshossz

A kötelező algoritmus minden kliensnél: **AES-128 / CBC / SF** (`blocksize = 16`).

Saját / használt algoritmusok kulcshossza:
- `AES-128`: 16 bájt
- `VIGENERE-BIN`: a `blocksize` értéke

## Tesztek

```
pytest
```

Ez lefuttatja a KeyServer, a kripto, az algoritmusválasztás, az utalás-feldolgozás, a bitflip számítás tesztjeit, és egy teljes helyi beszélgetést két kliens között.

A támadások leírása az `ATTACK.md`-ben, a kitelepítés pedig a `DEPLOY.md`-ben van.
