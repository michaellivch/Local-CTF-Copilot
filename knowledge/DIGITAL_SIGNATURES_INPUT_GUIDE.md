# Digital Signatures — Input Guide

**Voor `digital_signatures_autosolver.py`.** Praktische spiekbrief voor de CNS-oefeningen: vertrek van de gegevens die je hebt, zoek de rij in de tabel, kopieer de JSON en vervang de waarden. Geen versienummers. Geen gespecialiseerde externe factorisatietools.

```bash
python3 -m pip install sympy cryptography pyyaml
python3 digital_signatures_autosolver.py challenge.json --verbose
```

SymPy dient voor priemcontroles. `cryptography` is nodig voor PEM/DER-sleutels en de interoperabiliteitstests; `pyyaml` alleen voor YAML. De wiskundige kern gebruikt Python-integers. Gebruik de solver alleen voor je eigen oefengegevens.

## 1. Kies eerst het algoritme

| `scheme` | Betekenis | Cursus |
|---|---|---|
| `dsa` | Digital Signature Algorithm | Slides 73–76 |
| `rsa-pss` | RSA Probabilistic Signature Scheme | Slides 77–81 |
| `rsa` | Textbook RSA: modulaire exponentiatie van bericht/hash | Aanvulling bij RSA, geen veilige praktijk |
| `rsa-pkcs1` | RSA PKCS#1 v1.5-handtekening | Aanvulling |
| `elgamal` | Klassieke ElGamal-handtekening, **niet encryptie** | Aanvulling |
| `ecdsa` | Elliptic-curve DSA, secp256k1 of P-256 | Aanvulling; elliptic-curvevarianten worden genoemd op slide 73 |

Zet altijd expliciet `scheme` in de JSON. De solver probeert anders het type te raden: `p,q,g` → DSA; `p,g` → ElGamal; `n` → textbook RSA; `curve` → ECDSA. Een RSA-PSS- of PKCS#1-sleutel is op zichzelf niet genoeg om het paddingschema te raden.

## 2. Snel zoeken: welke variabelen heb ik minimaal nodig?

De aantallen zijn het aantal **wiskundige waarden**, niet het aantal JSON-sleutels: `(r,s)` telt als twee. `scheme`, encodings en algoritmenamen zijn instellingen en worden niet meegeteld. Voor een bericht telt `z` (integer) of `message` (tekst/bytes) als één waarde. De lijst geeft de invoer voor deze solver, niet altijd het absolute theoretische minimum. Aanvallen slagen alleen als hun voorwaarden vervuld zijn.

### DSA (meest relevant voor Double Entry)

| Doel / situatie | Minimale invoer | Aantal | Voorwaarde | Voorbeeld |
|---|---|---:|---|---|
| Public key berekenen | `p,q,g,x` | 4 | Geldige groepsparameters | D1 |
| Generator berekenen, daarna public key | `p,q,h_base,x` | 4 | g = h_base^((p−1)/q) mod p, g > 1 | D1 (variant) |
| Signature maken | `p,q,g,x,k,z` | 6 | 0 < x,k < q; r,s niet nul | D2 |
| Signature controleren | `p,q,g,y,r,s,z` | 7 | Public key en hash juist | D3 |
| Gelekte nonce | `p,q,g,r,s,z,k` | 7 | Geldige signature, k bekend; voeg y toe voor verificatie van x | D4 |
| Hergebruik nonce | `p,q,g,r1,s1,z1,r2,s2,z2` | 9 | Zelfde sleutel, r1=r2, verschillende hashes; voeg y toe voor verificatie | D5 |
| Zelfde r één keer gegeven | `p,q,g,r,s1,z1,s2,z2` | 8 | Zelfde r; voeg y toe voor verificatie | D5 (variant) |
| Automatisch gerelateerde nonces | `p,q,g,y` + twee `(r,s,z)` | 10 | Zelfde sleutel; eenvoudige affine relatie binnen zoeklimieten | D6 |
| Bekende nonce-relatie | `p,q,g` + twee `(r,s,z)` + `nonce_a,nonce_b` op tweede record | 11 | k2=a*k1+b; voeg y toe voor verificatie | D6 |
| Kleine nonce | `p,q,g,r,s,z` | 6 | Binnen zoekbereik; y aanbevolen | D7 |
| Nonce in interval | bovenstaande + `k_min,k_max` | 8 | Begrensde zoekruimte | D7 |
| Bekende hoge bits k | bovenstaande + `k_high,k_unknown_bits` | 8 | Onbekend laag deel voldoende klein | D8 |
| Bekende lage bits k | bovenstaande + `k_low,k_low_bits` | 8 | Optioneel k_max; begrensde kandidaten | D8 |
| Kleine private key | `p,q,g,y,x_max` | 5 | Kleine exponent of expliciet interval met x_min | D9 |

Zonder `y` kan een teruggevonden `x` slechts als kandidaat worden gemeld. Met `y` controleert de solver `pow(g,x,p)==y`.

### ElGamal-handtekeningen

| Doel / situatie | Minimale invoer | Aantal | Voorwaarde | Voorbeeld |
|---|---|---:|---|---|
| Public key | `p,g,x` | 3 | Geldige groep | G1 |
| Signeren | `p,g,x,k,z` | 5 | gcd(k,p−1)=1 | G1 |
| Verifiëren | `p,g,y,r,s,z` | 6 | Juiste public key | G2 |
| Bekende nonce | `p,g,r,s,z,k` | 6 | y optioneel voor controle; lineaire congruentie kan meerdere kandidaten geven | G2 |
| Nonce reuse | `p,g` + twee `(r,s,z)` | 8 | Zelfde private key en r; y aanbevolen | G3 |
| Gerelateerde nonces | `p,g,y` + twee `(r,s,z)` | 9 | Affine relatie binnen grenzen; niet altijd unieke oplossing | G3 (variant D6) |
| Kleine/gelekte nonce | `p,g,r,s,z` | 5 | Zoeklimieten zoals bij D7/D8; y aanbevolen | D7/D8 met ElGamal-parameters |

ElGamal werkt modulo **p−1** voor de signaturevergelijkingen; DSA modulo **q**. De formules hebben ook een ander teken. Zet daarom nooit `scheme: dsa` bij ElGamal.

### RSA-handtekeningen

| Doel / situatie | Minimale invoer | Aantal | Voorwaarde | Voorbeeld |
|---|---|---:|---|---|
| Private exponent afleiden | `p,q,e` | 3 | Verschillende priemfactoren | R1 |
| Private exponent met totient | `n,e,phi` | 3 | Correcte phi en invertibele e | R1 (variant) |
| Textbook signature | `n,d,z` | 3 | 0 ≤ z < n; alternatief `em` | R2 |
| Textbook verify | `n,e,z,signature` | 4 | Verwacht bericht/hashinteger bekend | R3 |
| Signature representative uitlezen | `n,e,signature` | 3 | Geen verificatie zonder verwacht bericht | R3 (zonder z) |
| PSS signeren | `n,d,message` | 3 | Geldige sleutel, voldoende grote n, juiste hash/saltinstellingen | R4 |
| PSS verifiëren | `n,e,message,signature` | 4 | Juiste hash, MGF en saltlengte | R4 |
| PKCS#1 v1.5 signeren | `n,d,message` | 3 | Geldige sleutel, modulus past bij hash | R4 (`rsa-pkcs1`) |
| PKCS#1 v1.5 verifiëren | `n,e,message,signature` | 4 | Exacte encoding, juiste hash | R4 (`rsa-pkcs1`) |
| CRT-fout (2 samples) | `n,correct_signature,faulty_signature` | 3 | Zelfde representatie; één CRT-component fout | R5 |
| CRT-fout (1 sample) | `n,e,em,faulty_signature` | 4 | Exacte verwachte encoded representative bekend | R5 |
| MGF1 (losse berekening) | `seed_hex,mask_length` | 2 | `action: mgf1`; hash optioneel | R6 |
| PSS encoding (losse berekening) | `message,em_bits,salt_hex` | 3 | `action: pss_encode`; juiste hash/MGF | R7 |

RSA met `message` in textbookmodus gebruikt de **hash** van de UTF-8-bytes, standaard SHA-256. Gebruik `m`, `z` of `em` als de opdracht een integer geeft. Voor algemene factorisatie of aanvallen op RSA-encryptie gebruik je je afzonderlijke `rsa_autosolver.py`.

### ECDSA (aanvulling; alleen secp256k1 en secp256r1/P-256)

| Doel / situatie | Minimale invoer | Aantal | Voorwaarde | Voorbeeld |
|---|---|---:|---|---|
| Public key afleiden | `x` + `curve` | 1 + curve | Juiste curve | C1 |
| Signeren | `x,k,z` + `curve` | 3 + curve | Geldige scalars | C1 |
| Verifiëren | `qx,qy,r,s,z` + `curve` | 5 + curve | Geldig publiek punt | C2 |
| Bekende nonce | `r,s,z,k` + `curve` | 4 + curve | Voeg qx,qy toe voor controle | C2 |
| Nonce reuse / tekenvariant | twee `(r,s,z)` + `curve` | 6 + curve | Zelfde sleutel; r gelijk, k of −k | C3 |
| Bekende affine nonce-relatie | twee `(r,s,z)` + `nonce_a,nonce_b` + `curve` | 8 + curve | Relatie expliciet gegeven op tweede record; qx,qy aanbevolen | D6 met EC-velden |
| Kleine / gedeeltelijk gelekte nonce | `r,s,z` + `curve` | 3 + curve | Begrensd; k_min/k_max of bitvelden optioneel | D7/D8 met EC-velden |

Geen willekeurige EC-curves, EdDSA of automatische affine-relatiedetectie voor ECDSA. `curve` weglaten kiest secp256k1; geef hem liever altijd op.

## 3. Kopieerbare voorbeelden

Alle numerieke voorbeelden hieronder zijn synthetisch. De resultaten worden standaard onderaan bij `FLAG SUMMARY` weergegeven. Vervang **alle** waarden door die van jouw oefening.

### D1 — DSA public key

```json
{"scheme":"dsa","p":607,"q":101,"g":64,"x":37}
```

Verwacht `public_key = 143`. Variant: vervang `g:64` door `h_base:2`; de solver berekent g zelf. `h` betekent **hash**, niet generatorseed.

### D2 — DSA signature maken

```json
{"scheme":"dsa","p":607,"q":101,"g":64,"x":37,"k":29,"z":17}
```

Verwacht `[45,58]` (r,s). Nonce zelf invullen; er wordt geen willekeurige DSA-nonce voor je gekozen.

### D3 — DSA signature controleren

```json
{"scheme":"dsa","p":607,"q":101,"g":64,"y":143,"r":45,"s":58,"z":17}
```

Verwacht `valid: True`.

### D4 — DSA bekende nonce

```json
{"scheme":"dsa","p":607,"q":101,"g":64,"y":143,"r":45,"s":58,"z":17,"k":29}
```

Verwacht x=37. y is aanbevolen: dan is het antwoord geverifieerd.

### D5 — DSA Double Entry / nonce reuse

```json
{
  "scheme":"dsa", "p":607, "q":101, "g":64, "y":143,
  "signatures":[
    {"r":45,"s":58,"z":17},
    {"r":45,"s":31,"z":42}
  ]
}
```

Verwacht x=37, k=29. Ook de volgende vlakke vorm is ondersteund:

```json
{"scheme":"dsa","p":607,"q":101,"g":64,"y":143,"r":45,"s1":58,"h1":17,"s2":31,"h2":42}
```

Of schrijf `r1:45,r2:45` in plaats van de gedeelde `r`. `h1/h2`, `z1/z2`, `hash1/hash2` worden aan de juiste handtekeningen gekoppeld. Ook `sig1:[45,58]` en `sig2:[45,31]` werken met de hashes. Gebruik bij voorkeur de eerste structuur.

### D6 — DSA verschillende r's, gerelateerde nonces

```json
{
  "scheme":"dsa", "p":607, "q":101, "g":64, "y":143,
  "signatures":[
    {"r":45,"s":58,"z":17},
    {"r":54,"s":42,"z":42}
  ]
}
```

Hier is k2=2*k1+5. De solver zoekt automatisch naar eenvoudige relaties. Als de relatie gegeven is, zet `nonce_a:2,nonce_b:5` in het tweede record. Niet alle mogelijke niet-lineaire verbanden worden onderzocht.

### D7 — DSA kleine nonce of interval

```json
{"scheme":"dsa","p":607,"q":101,"g":64,"y":143,"r":45,"s":58,"z":17,"k_min":20,"k_max":40}
```

Verwacht k=29, x=37. Zonder interval probeert de solver kleine k vanaf 1.

### D8 — Gedeeltelijk gelekte nonce

```json
{"scheme":"dsa","p":607,"q":101,"g":64,"y":143,"r":45,"s":58,"z":17,"k_high":7,"k_unknown_bits":2}
```

k_high=7 is het bekende deel **zonder** de twee ontbrekende lage bits. Variant: gebruik `k_low:1,k_low_bits:2,k_max:40` in plaats van k_high/k_unknown_bits; k_low bevat de twee bekende onderste bits van 29. Verwacht x=37.

### D9 — Kleine private key

```json
{"scheme":"dsa","p":607,"q":101,"g":64,"y":143,"x_min":30,"x_max":40}
```

Verwacht x=37. Geef expliciet een interval of ten minste x_max op.

### G1 — ElGamal-handtekening

```json
{"scheme":"elgamal","p":467,"g":2,"x":127,"k":53,"z":123}
```

Verwacht y=132 en signature [399,242].

### G2 — ElGamal verify en bekende nonce

```json
{"scheme":"elgamal","p":467,"g":2,"y":132,"r":399,"s":242,"z":123,"k":53}
```

Verwacht valid=True en x=127. Verwijder k als je uitsluitend wilt verifiëren (de solver kan nog een begrensde noncezoektocht doen).

### G3 — ElGamal nonce reuse

```json
{
  "scheme":"elgamal","p":467,"g":2,"y":132,
  "signatures":[{"r":399,"s":242,"z":123},{"r":399,"s":345,"z":456}]
}
```

Verwacht x=127 en k=53. Bij verschillende r-waarden probeert de solver eenvoudige affine relaties; expliciete `nonce_a,nonce_b` kunnen ook worden toegevoegd.

### R1 — RSA private exponent en signature

```json
{"scheme":"rsa","p":61,"q":53,"e":17,"z":65}
```

Verwacht n=3233, phi=3120, d=2753, signature=588. Verwijder z als je alleen sleutelberekeningen wilt.

### R2 — RSA directe signature

```json
{"scheme":"rsa","n":3233,"d":2753,"z":65}
```

Verwacht signature=588. Dit is textbook RSA, geen RSA-PSS.

### R3 — RSA verify

```json
{"scheme":"rsa","n":3233,"e":17,"z":65,"signature":588}
```

Verwacht valid=True en recovered_representative=65.

### R4 — RSA-PSS of PKCS#1 met een sleutelbestand

Voor signeren: `private.pem` is jouw oefensleutel. Maak `challenge.json`:

```json
{"scheme":"rsa-pss","message":"hello","hash_algorithm":"sha256","salt_length":32}
```

```bash
python3 digital_signatures_autosolver.py challenge.json private.pem --verbose
```

Voor verifiëren: voeg `signature` toe als decimale integer, of `signature_hex` als hexstring, of `signature_b64` als Base64. Geef `public.pem` mee in plaats van private.pem. Gebruik `scheme: rsa-pkcs1` voor PKCS#1 v1.5. PSS gebruikt standaard een willekeurige salt van hash-lengte; `salt_hex` kan de salt voor een oefening vastleggen. Geef `salt_length` gelijk aan de lengte in bytes. MGF1 gebruikt standaard dezelfde hash; pas `mgf_hash` alleen aan wanneer de opgave dat voorschrijft.

Dit voorbeeld is alleen volledig met het sleutelbestand; de tests genereren zelf een oefensleutel.

### R5 — CRT-fout in synthetische samples

```json
{"scheme":"rsa","n":3233,"correct_signature":100,"faulty_signature":161}
```

Verwacht factor 61 en 53. Dit is een klein rekenvoorbeeld voor een verschil dat één factor deelt met n, geen echte gestandaardiseerde handtekening.

### R6 — MGF1

```json
{"action":"mgf1","seed_hex":"616263","mask_length":40,"hash_algorithm":"sha256"}
```

Verwacht een mask_hex van 40 bytes. `mask_length` is bytes, geen bits. Seed 616263 is hex voor abc.

### R7 — RSA-PSS message encoding

```json
{"action":"pss_encode","message":"hello","em_bits":1023,"hash_algorithm":"sha256","salt_hex":"0000000000000000000000000000000000000000000000000000000000000000"}
```

Verwacht een encoded_message_hex van 128 bytes met trailer bc. In een normale signature wordt de salt willekeurig gekozen; deze is uitsluitend een vaste testvector.

### C1 — ECDSA signeren

```json
{"scheme":"ecdsa","curve":"secp256k1","x":127,"k":53,"z":123}
```

Verwacht het (qx,qy)-punt en de signature (r,s). Kleine x en k zijn uitsluitend testwaarden.

### C2 — ECDSA verify + bekende nonce

```json
{
 "scheme":"ecdsa","curve":"secp256k1",
 "qx":59757199831985803063258861155590945323274916778537213861841761251128847378561,
 "qy":3265850877202437352564708587060002316627909249385655507505588671348225171796,
 "r":109204401742901676102938274178210524270147101032576152349016621748734496666183,
 "s":82528447243180846044157359432459021478792482268925079036820520461977204416410,
 "z":123,"k":53
}
```

Verwacht valid=True, x=127. Zonder k wordt eerst geprobeerd te verifiëren, daarna begrensd gezocht.

### C3 — ECDSA nonce reuse

```json
{
 "scheme":"ecdsa","curve":"secp256k1",
 "qx":59757199831985803063258861155590945323274916778537213861841761251128847378561,
 "qy":3265850877202437352564708587060002316627909249385655507505588671348225171796,
 "signatures":[
   {"r":109204401742901676102938274178210524270147101032576152349016621748734496666183,"s":82528447243180846044157359432459021478792482268925079036820520461977204416410,"z":123},
   {"r":109204401742901676102938274178210524270147101032576152349016621748734496666183,"s":65050396037548212772674946600958959916100019736234527431898986402880123436139,"z":456}
 ]
}
```

Verwacht x=127, k=53. Ook de tekenvariant k2=−k1 mod groepsorde wordt geprobeerd.

## 4. Variabelennamen: exacte mapping

Alle namen worden hoofdletterongevoelig verwerkt. Kies de aanbevolen naam om ambiguïteit te vermijden. Een onbekende naam kun je via `--map` koppelen. De hier vermelde aliassen zijn uit deze Python-code afgeleid.

| Betekenis | Aanbevolen | Ondersteunde alternatieven |
|---|---|---|
| Algoritme | `scheme` | `algorithm`, `type`, `signature_scheme` |
| DSA/ElGamal priem | `p` | `prime`, `modulus_p` |
| DSA groepsorde | `q` | `order`, `subgroup_order` |
| Generator | `g` | `generator`, `alpha`, `base` |
| DSA generatorseed | `h_base` | `generator_seed` |
| DSA/ElGamal private key | `x` | `private_key`, `private_exponent`, `xa`, `secret_key` |
| DSA/ElGamal publieke waarde | `y` | `public_key`, `public_value`, `ya` |
| Nonce | `k` | `nonce`, `ephemeral_exponent` |
| Hashinteger | `z` | `hash`, `digest`, `message_hash`, `hash_value`, `h`, `hm` |
| Tekst/bytes | `message` | `msg`, `text`, `plaintext`, `m_text` |
| Bericht als integer | `m` | `message_integer` |
| Hashfunctie | `hash_algorithm` | `hash_alg`, `hash_name`, `hash_function`, `digest_algorithm` |
| Signaturecomponent | `r` | `signature_r` |
| Signaturecomponent | `s` | `signature_s` |
| RSA modulus | `n` | `modulus`, `rsa_modulus` |
| RSA public exponent | `e` | `public_exponent` |
| RSA private exponent | `d` | `rsa_private_exponent` |
| RSA signatureinteger | `signature` | `sig`, `signed`; `s` werkt ook |
| RSA encoded representative | `em` | `encoded_message`, `representative` |
| RSA totient | `phi` | `totient` |
| PSS saltlengte | `salt_length` | `salt_len`, `slen` |
| PSS salt (hex) | `salt_hex` | `salt` |
| MGF hashfunctie | `mgf_hash` | `mgf_algorithm` |
| ECDSA curve | `curve` | `curve_name` |
| ECDSA publiek punt x | `qx` | `public_x`, `public_key_x` |
| ECDSA publiek punt y | `qy` | `public_y`, `public_key_y` |
| Nonce interval | `k_min`, `k_max` | `nonce_min`, `nonce_max` |
| Private key interval | `x_min`, `x_max` | `private_min`, `private_max` |
| Bekend hoog deel nonce | `k_high` | `nonce_high` |
| Aantal ontbrekende lage bits | `k_unknown_bits` | `nonce_unknown_bits` |
| Bekend laag deel nonce | `k_low` | `nonce_low` |
| Aantal bekende lage bits | `k_low_bits` | `nonce_low_bits` |
| Affine noncefactor | `nonce_a` | `relation_a` |
| Affine nonce-offset | `nonce_b` | `relation_b`, `nonce_delta` |
| Foutieve RSA signature | `faulty_signature` | `bad_signature`, `sig_faulty` |
| Correcte RSA signature | `correct_signature` | `good_signature`, `sig_correct` |
| MGF1 maskerlengte | `mask_length` | `mask_len` |
| PSS encoded lengte in bits | `em_bits` | `embits` |

**Valkuilen:** `h` is bij DSA een hashinteger; voor de seed van de generator gebruik je `h_base`. `modulus` betekent bij deze solver RSA-n; voor DSA/ElGamal gebruik je p. `private_key` als getal betekent x, niet RSA-d. Bij ECDSA zijn `qx,qy` de coördinaten van het publieke punt; `x` is de private scalar. Een `hash` met waarde `"SHA256"` wordt als hashfunctienaam herkend, niet als digest.

### Mapping gebruiken

```bash
python3 digital_signatures_autosolver.py challenge.json \
  --map primeNumber=p \
  --map groupOrder=q \
  --map publicValue=y \
  --map hashedMessage=z \
  --verbose
```

`--map oudeNaam=nieuweNaam` werkt op de exacte oorspronkelijke JSON-naam. Voor onbekende handtekeningnamen kun je bijvoorbeeld `--map signA=sig1 --map signB=sig2` gebruiken. Zet de hashes dan als `z1,z2`. Bij complexe geneste structuren is het aanbevolen om ze om te zetten naar de expliciete `signatures`-array uit D5. De parser probeert geen arbitraire namen of recordrelaties te raden.

## 5. Getallen, berichten en bestanden

| Je gegevens | Schrijf als |
|---|---|
| Decimaal getal | `"z":12345` of `"z":"12345"` |
| Hexinteger | `"z":"0xabc"` of `"z_hex":"abc"` |
| Binaire integer | `"z":"0b101"` |
| Base64-gecodeerde integer | `"signature_b64":"AQI="` |
| Bericht als tekst | `"message":"Hello"` |
| Bericht als exacte bytes (hex) | `"message_hex":"48656c6c6f"` |
| Bericht als exacte bytes (Base64) | `"message_b64":"SGVsbG8="` |
| Twee componenten | `"signature":[45,58]` (DSA/ElGamal/ECDSA) |
| Twee signatures | `"signatures":[{"r":45,"s":58,"z":17},{"r":45,"s":31,"z":42}]` |

Nooit grote integers als floats of wetenschappelijke notatie opslaan. Hex zonder 0x is enkel ondersteund met de `_hex`-suffix. Een numerieke hash `z` wordt letterlijk gebruikt. Als je `message` geeft in plaats van z, wordt de hash berekend (SHA-256 standaard); bij DSA/ECDSA worden de linkerbits gebruikt tot de bitlengte van de groepsorde. Sommige onderwijsopgaven gebruiken de volledige hashinteger: geef dan hun z rechtstreeks mee. `hash_algorithm` is de naam van de hashfunctie, `z` de reeds berekende waarde. Bij RSA-PSS en PKCS#1 moet het echte bericht beschikbaar zijn; een digestinteger alleen is niet voldoende voor de huidige interface.

Ondersteunde bestanden: JSON, Python/TXT met letterlijke assignments (ook bytes en tuples), YAML (optioneel), niet-versleutelde PEM/DER private/public keys (RSA, DSA, ondersteunde EC-curves), ZIP, map. Python-code wordt niet uitgevoerd. CSV, willekeurige binaire signaturebestanden, wachtwoordbeveiligde keys, OpenPGP, DER-gecodeerde ECDSA signaturetuples en uitvoerbare Python-berekeningen worden niet automatisch geïnterpreteerd. Zet die signaturetuples zelf om naar r en s. Een los JSON-bestand met alleen parameters/sleutel kan aan een of meer records worden gekoppeld als er precies één ondubbelzinnige gedeelde parameterset is. Anders: één JSON per sleutel, of zet de parameters expliciet per record.

```bash
python3 digital_signatures_autosolver.py params.json signatures.json --verbose
python3 digital_signatures_autosolver.py challenge.zip --verbose
python3 digital_signatures_autosolver.py challenge.json --profile deep --verbose
python3 digital_signatures_autosolver.py challenge.json --save results.json
python3 digital_signatures_autosolver.py --self-test
```

## 6. Wiskunde uit de cursus en aanvullingen

**DSA (slides 74–76):**

- g = h_base^((p−1)/q) mod p; y = g^x mod p.
- r = (g^k mod p) mod q; s = k^(-1)(z+x*r) mod q.
- w = s^(-1) mod q; u1 = z*w mod q; u2 = r*w mod q.
- v = ((g^u1 * y^u2) mod p) mod q. Geldig als v=r en r,s binnen bereik liggen.

**Nonce reuse (aanvulling op de cursus):** bij dezelfde nonce en dezelfde private key ontstaat dezelfde r. De twee lineaire vergelijkingen maken het mogelijk om k en x te bepalen. De solver verifieert kandidaten tegen de public key wanneer die beschikbaar is. Gelijke r alleen is niet het bewijs van nonce reuse: de modulo-reductie kan ook een botsing veroorzaken.

**ElGamal-signatures (aanvulling):** r=g^k mod p; s=k^(-1)(z−xr) mod (p−1); verificatie g^z = y^r*r^s mod p. Omdat p−1 samengesteld kan zijn, bestaan er niet altijd unieke modulaire inversen. De solver gebruikt lineaire congruenties met een bovengrens van 4096 oplossingen.

**RSA-PSS (slides 77–80):** hash het bericht, vorm M' uit acht nulbytes, de message hash en salt; hash M' naar H; vorm DB uit nulpadding, 01 en salt; XOR DB met MGF1(H); wis de ongebruikte hoogste bits en voeg H en bc toe. Onderteken de resulterende integer EM met d; verifieer met e en de volledige encoding. PSS gebruikt standaard een willekeurige salt; verschillende geldige signatures voor hetzelfde bericht zijn normaal. SHA-1 in de slides is historische context, geen hedendaagse aanbeveling; deze solver kiest standaard SHA-256.

**RSA textbook (aanvulling):** s = z^d mod n; controleer s^e mod n = z. Dit is geen veilige signatureconstructie voor echte toepassingen. PKCS#1 v1.5 en PSS verifiëren de volledige encoding.

## 7. Instellingen en troubleshooting

| Profiel | Max. lineaire zoekkandidaten / BSGS-tabel | Affine A | Affine B | Zacht tijdsbudget |
|---|---:|---:|---:|---:|
| fast | 1.000 | ±3 | ±32 | 3 sec |
| balanced | 20.000 | ±16 | ±256 | 15 sec |
| deep | 200.000 | ±100 | ±2.000 | 60 sec |

```bash
python3 digital_signatures_autosolver.py challenge.json --small-bound 50000 --relation-a 32 --relation-b 500 --seconds 30 --verbose
```

Het tijdbudget wordt tussen zoekstappen gecontroleerd; het is geen harde timeout. BSGS wordt gebruikt voor de finite-field nonceberekening wanneer het groepselement bekend is; het expliciete interval moet binnen het tabelbudget passen. Voor DSA kan de solver het oorspronkelijke g^k reconstrueren uit de geldige handtekening en publieke sleutel. De affine zoekmethode voor DSA/ElGamal gebruikt groepselementen en een begrensde tabel, niet alle denkbare noncepatronen.

- `valid=False`: controleer hash, q, p, g, publieke sleutel, en of r/s correct gekoppeld zijn.
- `valid=None`: onvoldoende publieke gegevens om te verifiëren. Een eventuele x is slechts een kandidaat.
- `Records: 0`: controleer bestandspad, formaat en mappings.
- `No submission candidate recovered`: onvoldoende gegevens, geen bekende kwetsbaarheid of zoeklimiet. Voeg geen verzonnen waarden toe.
- `FLAG CANDIDATE`: kan een integer, sleutel, tuple, hexwaarde of True/False zijn; selecteer het antwoord dat de opgave vraagt. Een correcte tussenberekening is niet automatisch de flag.
- `TEXT FLAG`: herkende tekststructuur in een gereconstrueerde integer; geen serververificatie.

## 8. Wat deze solver niet automatisch doet

De focus ligt op de wiskundige signatureberekeningen en klassieke offline cursus-/CTF-patronen. Niet inbegrepen: willekeurige nonce-PRNG-reconstructie, algemene Hidden Number Problem/lattice-aanvallen, timing/power/fault-injectie, actieve protocol- en oracle-aanvallen, algemene DSA-parametervervalsingen, gebrekkige verifier-specifieke padding-forgery, algemene RSA-factorisatie, automatisch zoeken naar hashbotsingen, EdDSA/Schnorr/BLS en arbitraire elliptische curves. Een veilige signature met voldoende grote sleutels, correcte randomness en correcte verificatie kan niet in het algemeen uit alleen publieke gegevens worden opgelost. De solver is educatieve Python, niet constant-time en niet bedoeld voor echte sleutelproductie of productiecryptografie.

Bronbasis: `Security-2627-04-AsymmetricEncryption.pdf`, Digital Signatures, slides 70–81 (DSA en RSA-PSS). De extra signaturefamilies en offline zwakteanalyse zijn aanvullende oefeningen, niet een bewering dat iedere aanval in de slides wordt onderwezen.

## 9. Verificatie en voorbeeldbestanden

- `--self-test`: 39/39 geslaagd in de testomgeving met cryptography en SymPy.
- 22 zelfstandige JSON-blokken uit deze gids via de CLI uitgevoerd; het resterende R4-voorbeeld is afzonderlijk getest met een gegenereerde PEM-private en publieke sleutel.
- Extra: een synthetische 1024-bit DSA-oefening met grote affine nonces (`examples/dsa_affine_large.json`), en TXT-mapping getest.
- Dit zijn regressietests, geen garantie voor een willekeurige challenge.
