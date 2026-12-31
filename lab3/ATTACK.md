# Támadások

A proxy azért tud beékelődni A és B közé, mert a KeyServer bárkit hagy bármilyen
név alatt regisztrálni és felülírni. Így a proxy mindkét áldozat neve alá a saját
URL-jét írja be.

A támadást a `POST /control/attack` hívással indítjuk (`X-Control-Token` fejléccel).

## 1. Passzív MITM (lehallgatás)

```json
{ "keyserver": "https://...", "victims": ["A", "B"], "mode": "passive" }
```

Így működik:
1. A proxy először lekéri mindkét áldozat valódi címét és kulcsát. Ezt muszáj
   felülírás előtt megtenni, különben később már saját magát kapná vissza.
2. Utána mindkét áldozat neve alá a **saját URL-jét és a saját RSA kulcsát** regisztrálja.
3. Amikor A vagy B elküldi a `halfsecret` üzenetet, azt a proxy kulcsával titkosítja.
   A proxy visszafejti, elmenti (`key_A`, `key_B`), majd a valódi címzett kulcsával
   újratitkosítva továbbküldi.
4. Ha mindkét félkulcs megvan, kiszámolja a közös kulcsot (`SHA-256(key_A || key_B)`),
   és minden üzenetet visszafejtve kiír a naplójába.

A két kliens közben semmit nem vesz észre, a beszélgetés simán lefut.

**Miért kell mindkét nevet felülírni?** Ha csak B-t írnánk felül, B a válaszait
egyenesen A valódi címére küldené, így a proxy nem látná `key_B`-t és nem tudná
kiszámolni a közös kulcsot.

## 2. Aktív támadás: CBC bitflipping

```json
{ "keyserver": "https://...", "victims": ["A", "B"], "mode": "bitflip",
  "original_amount": "000000100", "target_amount": "000900100" }
```

Itt a proxy **csak az URL-t** írja felül, a nyilvános kulcs marad a valódi.
Ezért nem tudja elolvasni a félkulcsokat sem és az üzeneteket sem, mégis át tudja
írni az utalás összegét.

### Miért működik?

CBC módban az első blokk visszafejtése:

```
P1 = Dec(C1) XOR IV
```

Az `IV` titkosítatlanul megy az üzenet elején (`base64(IV || titkos szöveg)`).
Ha megváltoztatunk egy bitet az `IV`-ben, akkor a visszafejtett első blokkban
pont ugyanaz a bit fog megfordulni. A `C1` és a többi blokk érintetlen marad,
így a token sem sérül.

Az utalásüzenet eleje mindig így néz ki:

```
OSSZEG=000000100;TOKEN=3f9a1c0b7d2e4a65;MEGJEGYZES=...
```

Az `OSSZEG=` 7 bájt, utána jön a 9 jegyű összeg. Tehát az összeg a 7..15. bájton
van (0-tól számolva), ami teljesen belefér az első 16 bájtos blokkba. A képlet:

```
uj_IV[7+i] = regi_IV[7+i] XOR eredeti[i] XOR cel[i]
```

### Példa: `000000100` → `000900100`

Csak a 4. számjegy változik (`0` helyett `9`), ez az `IV[10]` bájt:
- `'0'` = `0x30`
- `'9'` = `0x39`
- `0x30 XOR 0x39` = **`0x09`**

A proxy tehát csak `IV[10]`-et XOR-olja `0x09`-cel. A fogadó naplójában már az új
összeg jelenik meg az eredeti tokennel:

```
UTALAS osszeg=000900100 token=3f9a1c0b7d2e4a65
```

A beszélgetés utána hiba nélkül folytatódik tovább.
