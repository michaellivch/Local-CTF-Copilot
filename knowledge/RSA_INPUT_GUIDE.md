# RSA — JSON Input Guide

> Voor `rsa_autosolver.py` (versie met FLAG SUMMARY). Dit is een invoerreferentie, geen installatie- of theoriehandleiding.

Deze gids is bedoeld om tijdens een oefening snel de juiste JSON te maken. De namen zijn afgeleid uit de daadwerkelijke Python-broncode van de solver, niet uit een algemene cryptografische woordenlijst.

**Hoe gebruiken?**

1. Zoek jouw beschikbare gegevens in de tabel hieronder.
2. Kies de methode die bij de opdracht past. Een minimale invoer betekent niet dat de aanval gegarandeerd slaagt.
3. Kopieer het passende JSON-voorbeeld, vervang alle voorbeeldwaarden door die van de oefening en sla op als `challenge.json`.
4. Voer de solver uit. Controleer met `--verbose` of de juiste waarden in hetzelfde record terechtkomen.

Getallen mogen JSON-integers zijn of decimale strings. Gebruik nooit wetenschappelijke notatie of een float voor grote cryptografische integers. De aantallen tellen afzonderlijke waarden, niet het aantal JSON-sleutels: een tuple met twee waarden telt als twee. Gedeelde parameters tellen maar één keer.

```bash
python3 rsa_autosolver.py challenge.json --verbose
```

## 1. Snel kiezen vanuit jouw variabelen

Kernnotatie: `n` = modulus, `e` = publieke exponent, `d` = private exponent, `c` = ciphertext, `m` = plaintext, `p` en `q` = priemfactoren, `phi` = Euler-totient, `lam` = Carmichael-functie. `dp`, `dq` zijn CRT-exponenten, geen priemfactoren.

**Meest voorkomende invoer:** `n,e,c` → R7; `p,q` → R2; `p,q,e` → R3; `n,d,c` → R4. Zoek met Ctrl+F/Cmd+F naar het voorbeeldnummer uit de laatste kolom. Soms verwijst de tabel naar een verwant voorbeeld waarvan je de velden moet aanpassen zoals aangegeven; — betekent geen apart voorbeeld.

| Doel / methode | Minimale invoer voor deze route | Aantal | Voorwaarde / resultaat | Voorbeeld |
|---|---|---:|---|---|
| Modulaire machtsverheffing / RSA encryptie | `m`, `e`, `n` | 3 | Geeft C = M^e mod n. Ook `base`, `exponent`, `modulus`. | R1 |
| Encryptie zonder gegeven n | `m`, `e`, `p`, `q` | 4 | n = p × q. | R1 |
| Euler totient | `p`, `q` | 2 | Onderscheiden priemgetallen; standaard numeriek antwoord phi. Ook n wordt afgeleid. | R2 |
| Private exponent | `p`, `q`, `e` | 3 | gcd(e, phi) = 1. | R3 |
| Private exponent met bekende totient | `n`, `e`, `phi` | 3 | n is nodig voor deze solver, ook al is de inverse wiskundig mogelijk zonder n. | R13 |
| Private exponent met Carmichael | `n`, `e`, `lam` | 3 | gcd(e, lam) = 1. | R13 |
| Factorisatie alleen | `n` | 1 | Kleine/zwakke modulus; kleinste factor bij geslaagde semiprime-factorisatie. | R6 |
| Direct decrypten | `n`, `d`, `c` | 3 | e optioneel; voor verificatie toevoegen indien bekend. | R4 |
| Decryptie met priemfactoren | `p`, `q`, `e`, `c` | 4 | n wordt afgeleid; geldige e. | R5 |
| Eén bekende priemfactor | `n`, `p`, `e`, `c` | 4 | Of q in plaats van p; p moet n delen. | R5 |
| Bekende phi of lambda | `n`, `e`, `phi`, `c` | 4 | Of lam in plaats van phi. | R13 |
| Bekende som / verschil | `n`, `e`, `prime_sum`, `c` | 4 | Of prime_diff; geschikt voor semiprime. | R13 |
| CRT-decryptie | `p`, `q`, `dp`, `dq`, `c` | 5 | qinv is optioneel; n wordt afgeleid. | R15 |
| Gelekte CRT-exponent | `n`, `e`, `dp`, `c` | 4 | Of dq; factorherstel niet gegarandeerd. | R14 |
| Factorisatie met bekende d | `n`, `e`, `d` | 3 | Kan factoren herstellen; d hoeft niet klein te zijn. | R4 |
| Factorisatie, Fermat, Pollard rho / p−1 | `n`, `e`, `c` | 3 | Zelfde standaardinvoer, andere kwetsbaarheid; zoeklimieten. | R7 |
| Wiener | `n`, `e`, `c` | 3 | Zeer kleine d; n en e volstaan voor poging tot sleutelherstel. | R7 |
| Low public exponent / integer root | `n`, `e`, `c` | 3 | Exacte e-de macht; code e = 2..32. | R8 |
| Low exponent met C + t*n | `n`, `e`, `c` | 3 | e ≤ 7; begrensd aantal t. | R8 |
| Ciphertext-GCD | `n`, `e`, `c` | 3 | Niet-triviale gcd(c,n) kan factoren lekken. | R7 |
| Håstad broadcast (e=3) | `e`, `n1`, `n2`, `n3`, `c1`, `c2`, `c3` | 7 | Algemeen 1+2e waarden, onderling coprieme n, zelfde M en e. | R9 |
| Common modulus | `n`, `e1`, `e2`, `c1`, `c2` | 5 | Zelfde M en n; doorgaans gcd(e1,e2)=1. | R10 |
| Shared prime | `n1`, `n2` | 2 | Factorherstel; voeg e en c per doel toe voor decryptie. | R11 |
| Franklin–Reiter | `n`, `e`, `c1`, `c2`, `affine_b` | 5 | M2=M1+b; voeg affine_a toe bij M2=a*M1+b. | R12 |
| Bekende plaintextprefix | `n`, `e`, `c`, `prefix_int`, `unknown_bits` | 5 | Kleine onbekende suffix in bits; geen algemene Coppersmith. | R16 |
| Multiprime RSA, factoren bekend | `factors`, `e`, `c` | t+2 | factors is array van t priemfactoren (met multipliciteiten). | R17 |
| Niet-inverteerbare e | `p`, `q`, `e`, `c` | 4 | Begrensde wortelzoektocht; meerdere kandidaten mogelijk. | R18 |
| Textbook RSA signature | `n`, `d`, `signed_message` | 3 | signed_message is integerrepresentatie of hashinteger. | R19 |
| Signatureverificatie | `n`, `e`, `signature`, `signed_message` | 4 | Controle in diagnostiek; geen automatische PSS-verificatie. | R19 |
| CRT-fout: goed/fout paar | `n`, `e`, `signature`, `faulty_signature` | 4 | e is door dispatcher vereist; voor decryptie ook c. | — |
| CRT-fout: fout + bekende representatie | `n`, `e`, `faulty_signature`, `signed_message` | 4 | Voor decryptie ook c. | — |
| CRT-fout: foutieve decryptie | `n`, `e`, `c`, `faulty_plaintext` | 4 | Voor factorherstel. | — |

**Belangrijk:** `p,q` alleen geeft de totient als standaardantwoord; `n` alleen vraagt een factorisatiepoging. `n,e` alleen is geen volledige decryptie-invoer. Voor een gewone decryptie met publieke sleutel heb je `n,e,c` nodig én een kwetsbaarheid. `e,phi` alleen is mathematisch genoeg voor de inverse, maar deze solver vereist ook `n` (of `p,q`).

## 2. Kopieerbare JSON-voorbeelden

Alle getallen zijn kleine demonstratiewaarden, geen gegevens uit jouw oefening. Verschillende methoden kunnen hetzelfde antwoord opleveren. Kijk naar de gevraagde uitkomst en de methode, niet alleen naar het eerste gevonden getal.

### R1 · Encryptie

Voor een oefening met base/exponent/modulus.

```json
{
  "m": 101,
  "e": 17,
  "n": 22663
}
```

**Verwacht:** 19906 (C).

### R2 · Totient

Let op: als de vraag n vraagt, is de bedoelde uitkomst 391, niet de standaardflag 352.

```json
{
  "p": 17,
  "q": 23
}
```

**Verwacht:** 352 (phi); n = 391.

### R3 · Private exponent

```json
{
  "p": 17,
  "q": 23,
  "e": 7
}
```

**Verwacht:** 151 (d).

### R4 · Direct decrypten

```json
{
  "n": 391,
  "d": 151,
  "c": 15
}
```

**Verwacht:** 42 (M).

### R5 · Met p en q

```json
{
  "p": 17,
  "q": 23,
  "e": 7,
  "c": 15
}
```

**Verwacht:** 42 (M).

### R6 · Factorisatie

```json
{
  "n": 187
}
```

**Verwacht:** 11 (kleinste priemfactor).

### R7 · Standaard n/e/c

Dezelfde JSON voor Fermat, Pollard, Wiener, gewone factorisatie en andere automatische pogingen. De daadwerkelijke methode hangt af van de getallen.

```json
{
  "n": 187,
  "e": 7,
  "c": 11
}
```

**Verwacht:** 88 (M).

### R8 · Exacte wortel

```json
{
  "n": 1000036000099,
  "e": 3,
  "c": 74088
}
```

**Verwacht:** 42 (M).

### R9 · Broadcast

```json
{
  "e": 3,
  "n1": 55,
  "n2": 391,
  "n3": 1189,
  "c1": 35,
  "c2": 267,
  "c3": 983
}
```

**Verwacht:** 40 (M).

### R10 · Common modulus

```json
{
  "n": 187,
  "recipients": [
    {
      "e": 7,
      "c": 15
    },
    {
      "e": 11,
      "c": 53
    }
  ]
}
```

**Verwacht:** 42 (M).

### R11 · Shared prime

```json
{
  "keys": [
    {
      "n": 187,
      "e": 7,
      "c": 11
    },
    {
      "n": 253,
      "e": 7,
      "c": 176
    }
  ]
}
```

**Verwacht:** 88 (M), gedeelde factor 11.

### R12 · Franklin–Reiter

Zet `affine_a` op de bekende multiplier wanneer deze niet 1 is.

```json
{
  "n": 1260503,
  "e": 3,
  "affine_b": 1,
  "c1": 977635,
  "c2": 328689
}
```

**Verwacht:** 451 en 452 (M1 en M2).

### R13 · Bekende phi

Alternatief: `lam` voor lambda; `prime_sum` = 28; `prime_diff` = 6. Gebruik slechts de parameter die je kent.

```json
{
  "n": 187,
  "phi": 160,
  "e": 7,
  "c": 11
}
```

**Verwacht:** 88 (M).

### R14 · Gelekte CRT exponent

Vervang dp door dq indien je alleen dq kent.

```json
{
  "n": 1260503,
  "e": 65537,
  "dp": 431,
  "c": 251027
}
```

**Verwacht:** 67 (M).

### R15 · CRT decryptie

```json
{
  "p": 17,
  "q": 23,
  "dp": 7,
  "dq": 19,
  "c": 15
}
```

**Verwacht:** 42 (M).

### R16 · Bekende prefix

prefix_int is M zonder de onbekende laatste bits. Voor een echte tekstprefix kan `known_prefix` gebruikt worden.

```json
{
  "n": 1260503,
  "e": 65537,
  "c": 564741,
  "prefix_int": 135,
  "unknown_bits": 5
}
```

**Verwacht:** 4321 (M).

### R17 · Multiprime

```json
{
  "factors": [
    5,
    7,
    11
  ],
  "e": 7,
  "c": 378
}
```

**Verwacht:** 42 (M).

### R18 · Niet-inverteerbare exponent

```json
{
  "p": 7,
  "q": 13,
  "e": 3,
  "c": 8
}
```

**Verwacht:** 18 is één van de kandidaten.

### R19 · Handtekening

```json
{
  "n": 187,
  "d": 23,
  "signed_message": 42
}
```

**Verwacht:** 168 (S).

### R20 · Handtekening van tekstbestand

Dit speciale message/hash-formaat werkt via JSON-bestand, niet als gewone `m`-tekst. In echte RSA zijn gestandaardiseerde signature encoding en padding vereist.

```json
{
  "message": "voorbeeld",
  "hash": "SHA256",
  "n": 1260503,
  "d": 1109033
}
```

**Verwacht:** 306903 (textbook S).

## 3. Alle scalaire namen die de parser kent

De solver normaliseert hoofdletters en veel scheidingstekens. Gebruik bij voorkeur de linker kolom. Onderstaande aliassen komen rechtstreeks uit `ALIASES` in de Python-broncode.

| Gebruik bij voorkeur | Andere herkende namen |
|---|---|
| `n` | `mod`, `moduli`, `modulo`, `modulus`, `moduluses`, `ns`, `public_modulus`, `rsa_modulus` |
| `e` | `encryption_exponent`, `es`, `exponent`, `exponents`, `pubexp`, `public_exponent`, `publicexp`, `publicexponent` |
| `c` | `cipher`, `cipher_text`, `ciphered`, `ciphertext`, `ciphertexts`, `cs`, `ct`, `cts`, `enc`, `encrypted`, `encrypted_data`, `encrypted_flag`, `encrypted_message`, `encryptedmessage` |
| `m` | `base`, `cleartext`, `message`, `msg`, `original_message`, `plain`, `plain_text`, `plaintext` |
| `d` | `private_exponent`, `privateexp`, `privateexponent`, `privexp`, `secret_exponent` |
| `p` | `first_prime`, `firstprime`, `prime1`, `prime_p` |
| `q` | `prime2`, `prime_q`, `second_prime`, `secondprime` |
| `phi` | `euler_phi`, `eulers_totient`, `phi_n`, `phin`, `totient` |
| `lam` | `carmichael`, `lambda`, `lambda_n` |
| `dp` | `d_mod_p_1`, `d_p`, `dmodpminus1`, `dmp1`, `exp1` |
| `dq` | `d_mod_q_1`, `d_q`, `dmodqminus1`, `dmq1`, `exp2` |
| `qinv` | `coefficient`, `inverse_q`, `iqmp`, `q_inv` |
| `prime_sum` | `p_plus_q`, `p_q_sum`, `pq_sum`, `sum_pq` |
| `prime_diff` | `difference_pq`, `p_minus_q`, `p_q_diff`, `pq_diff` |
| `signature` | `good_signature`, `s`, `sig`, `valid_signature` |
| `faulty_signature` | `bad_signature`, `faulty_sig`, `s_fault`, `sfault` |
| `signed_message` | `em`, `encoded_message`, `message_representative` |
| `faulty_plaintext` | `faulty_decryption`, `m_fault` |
| `prefix_int` | `known_prefix_int` |
| `unknown_bits` | `missing_bits`, `suffix_bits` |
| `affine_a` | `known_multiplier`, `message_multiplier`, `relation_a` |
| `affine_b` | `delta`, `known_delta`, `message_difference`, `message_offset`, `offset`, `relation_b` |

### Speciale structuren en encodings

- `public_key` / `publickey` / `pubkey` / `pub` / `pk`: array `[e,n]`. De solver probeert de omgekeerde volgorde te herkennen bij bekende exponenten. Gebruik liever losse `n` en `e`.
- `private_key` / `privatekey` / `privkey` / `sk`: array `[d,n]`.
- `factors`, `prime_factors`, `primes`: lijst van priemfactoren.
- `known_prefix`, `plaintext_prefix`: tekstprefix omgezet naar UTF-8 big-endian integer.
- `message` + `hash` (bijvoorbeeld `SHA256`): speciale verwerking door de bestandsloader voor textbook signatures. Algoritmen SHA1, SHA224, SHA256, SHA384, SHA512.
- `c_hex`, `ciphertext_hex`, `c_b64`, `c_base64`: expliciete waarde-encoding. Geldt ook voor andere herkende numerieke velden. Gebruik liever een expliciete suffix of `0x` dan een ambigu ongeprefixeerd getal.
- `n1`, `n2`, `e1`, `e2`, `c1`, `c2` of `n_1`, `c_1`: genummerde RSA-records. **Hier is c1 een volledige eerste RSA-ciphertext, geen ElGamal-component.**
- Parallelle arrays `n: [...]`, `c: [...]` worden op index gekoppeld; zet gedeelde `e` als scalar.
- Voor letterlijke tekst zonder hash is `m` niet algemeen een tekstveld: zet bytes vooraf om naar een integer, of gebruik `m_hex` / `m_b64`.

## 4. Als de variabelen anders heten

Voorbeeld: originele JSON met `modulusValue`, `pubExpValue`, `encryptedFlagValue`.

```bash
python3 rsa_autosolver.py challenge.json --map modulusvalue=n --map pubexpvalue=e --map encryptedflagvalue=c --verbose
```

Rechterkant moet een canonieke naam uit §3 zijn. Voor meerdere ciphertexts is JSON hernoemen naar `n1,e1,c1` enz. doorgaans betrouwbaarder dan `--map`: de map accepteert geen genummerde canonieke doelen.

## 5. Losse bestanden en problemen

```bash
python3 rsa_autosolver.py public.pem ciphertext.b64 --verbose
python3 rsa_autosolver.py challenge.json private.key --verbose
python3 rsa_autosolver.py challenge4.json challenge5.json --verbose
python3 rsa_autosolver.py public.pem --ciphertext-file ciphertext.txt --ciphertext-format hex --verbose
python3 rsa_autosolver.py challenge.json --profile deep --verbose
```

- Combineer slechts bestanden van dezelfde oefening of expliciet samenhangende oefeningen. Een JSON met alleen URL's is geen sleutelbestand; download de bijbehorende challengebestanden zelf. Bij meerdere keys is een expliciete koppeling nodig.
- `FLAG SUMMARY` bevat numerieke antwoorden en tekstuele flagkandidaten. Een bekende invoerplaintext is niet automatisch een oplossing. Een kandidaat kan verkeerd zijn voor de gestelde vraag.
- `--verbose` toont meer informatie; het verhoogt geen rekenlimieten. `--profile deep` doet dat wel. Ook dan kan factorisatie onhaalbaar zijn.
- Geen `FLAG SUMMARY`-kandidaat betekent niet dat er geen tussenresultaat bestaat. Lees ook de factor-, sleutel- en verificatie-uitvoer. Bij een losse vraag om n: bereken p*q zelf als dit niet als flag wordt getoond.
- OAEP en PKCS#1 v1.5 worden na decryptie geprobeerd voor ondersteunde encodings; geen garantie voor onbekende hashes/labels of hybride constructies.
- Geen automatische CLI-oplossing voor interactieve padding/parity oracles, algemene lattice-aanvallen (Coppersmith/Boneh–Durfee), side channels of onbekende PRNG's. Sommige lokale hulpfuncties bestaan wel; alleen JSON volstaat daar niet.

## 6. Snelle controle

- Heeft elke ciphertext een juiste modulus en exponent, of een bekende d?
- Zijn alle getallen exact, niet afgerond, en is de encoding juist?
- Is het echt hetzelfde bericht voor broadcast/common modulus, of een bekende relatie voor Franklin–Reiter?
- Is `n` correct gekoppeld aan p en q uit een eerdere oefening?
- Is het antwoord een integer, tekstflag, sleutel of handtekening? Selecteer de juiste uitkomst.

Bron: lokale `rsa_autosolver.py`, met name `ALIASES`, `parse_records`, `load_blob`, `combine_records`, `AutoSolver`, `collect_flag_candidates`. De solver is niet aangepast voor deze gids.
