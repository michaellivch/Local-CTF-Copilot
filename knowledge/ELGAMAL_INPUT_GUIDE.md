# ElGamal — JSON Input Guide

> Voor `elgamal_autosolver.py` (versie met automatische affine-relatieherkenning). Deze gids gaat over de bestaande finite-field solver, niet Elliptic Curve ElGamal.

Deze gids is bedoeld om tijdens een oefening snel de juiste JSON te maken. De namen zijn afgeleid uit de daadwerkelijke Python-broncode van de solver, niet uit een algemene cryptografische woordenlijst.

**Hoe gebruiken?**

1. Zoek jouw beschikbare gegevens in de tabel hieronder.
2. Kies de methode die bij de opdracht past. Een minimale invoer betekent niet dat de aanval gegarandeerd slaagt.
3. Kopieer het passende JSON-voorbeeld, vervang alle voorbeeldwaarden door die van de oefening en sla op als `challenge.json`.
4. Voer de solver uit. Controleer met `--verbose` of de juiste waarden in hetzelfde record terechtkomen.

Getallen mogen JSON-integers zijn of decimale strings. Gebruik nooit wetenschappelijke notatie of een float voor grote cryptografische integers. De aantallen tellen afzonderlijke waarden, niet het aantal JSON-sleutels: een tuple met twee waarden telt als twee. Gedeelde parameters tellen maar één keer.

```bash
python3 elgamal_autosolver.py challenge.json --verbose
```

## 1. Eerst de notatie juist zetten

| Betekenis | Cursus | Gebruik in JSON |
|---|---|---|
| Priemmodulus | q | `p` |
| Generator | α | `g` |
| Private exponent | X_A | `x` |
| Publieke waarde | Y_A | `y` (ook h) |
| Tijdelijke exponent | k | `k` |
| Gedeeld masker | K | `K` (hoofdletter!) |
| Ciphertext | (C1,C2) | `c1`, `c2` |
| Plaintextinteger | M | `m` |

`q` wordt alleen als modulus gebruikt als `p` ontbreekt. Met zowel `p` als een afwijkende `q` wordt q behandeld als groepsorde. Zet daarom voor gewone ElGamal altijd `p`, en voor een expliciete groepsorde `order`. Dit is essentieel bij DSA.

## 2. Snel kiezen vanuit jouw variabelen

**Meest voorkomende invoer:** `p,g,y,c1,c2` → E4; bekend bericht + twee ciphertexts → E5; private key bekend → E1; nonce bekend → E2. Zoek met Ctrl+F/Cmd+F naar het voorbeeldnummer uit de laatste kolom. Soms verwijst de tabel naar een verwant voorbeeld waarvan je de velden moet aanpassen zoals aangegeven; — betekent geen apart voorbeeld.

| Doel / methode | Minimale invoer voor deze route | Aantal | Voorwaarde / resultaat | Voorbeeld |
|---|---|---:|---|---|
| Private key bekend | `p`, `x`, `c1`, `c2` | 4 | Directe decryptie; g/y optioneel voor controle. | E1 |
| Nonce bekend | `p`, `y`, `k`, `c2` | 4 | c1 en g optioneel voor controle. | E2 |
| Shared secret bekend | `p`, `K`, `c2` | 3 | K is het masker, niet de nonce k. | E3 |
| Public key berekenen | `p`, `g`, `x` | 3 | y intern afgeleid; CLI toont x, niet afzonderlijk y als antwoord. | — |
| Private exponent zoeken | `p`, `g`, `y` | 3 | DLP; kleine x, zwakke groep of gegeven interval. | E4 |
| Nonce zoeken + decryptie | `p`, `g`, `y`, `c1`, `c2` | 5 | DLP van x of k; kleine exponent, zwakke parameters. | E4 |
| Known plaintext → shared mask | `p`, `c1`, `c2`, `m` | 4 | m niet nul mod p; code vereist volledig ciphertextpaar. | E7 |
| Nonce reuse | `p`, `known_plaintext`, `cipher_known`, `cipher_flag` | 6 | Zelfde c1 en ontvanger; tuples tellen elk twee. Voeg g/y toe indien bekend. | E5 |
| Affine / gerelateerde nonce | `p`, `g`, `y`, `known_plaintext`, `cipher_known`, `cipher_flag` | 8 | Zelfde ontvanger, beperkte zoekrange; ook negatieve offsets/veelvouden. | E8 |
| Expliciete nonce-afwijking | `p`, `g`, `y` + twee `ciphertexts`-records (beide `c1,c2`, één `m`, één `nonce_delta`) | 9 | Zet nonce_delta in doelrecord (geneste JSON). | E9 |
| Twee bekende berichten | `p`, `g`, `y`, `ciphertexts` | 11 | 2 bekende paren met m en 1 doelpaar: 3+3+3+2 waarden. | E7 |
| Gerelateerde public keys | `p`, `g` + twee records met `y`, `c1`, `c2` en één `m` | 9 | Gebruik records met aparte y; beperkte affine relaties. | E7 |
| Kleine orde / Pohlig–Hellman | `p`, `g`, `y`, `c1`, `c2` | 5 | order optioneel; kleine factoren of kleine subgroep. | E4 |
| Gelekte bovenste bits van x | `p`, `g`, `y`, `x_high`, `x_unknown_bits` | 5 | Voeg c1,c2 toe voor decryptie. | E10 |
| Gelekte onderste bits van x | `p`, `g`, `y`, `x_low`, `x_low_bits` | 5 | Voeg c1,c2 toe voor decryptie. | E10 |
| Gelekte bits van k | `p`, `g`, `y`, `c1`, `c2`, `k_high`, `k_unknown_bits` | 7 | Of k_low,k_low_bits; beperkte zoekruimte. | E10 |
| Exponent binnen interval | `p`, `g`, `y`, `x_min`, `x_max` | 5 | Voor nonce: p,g,y,c1,c2,k_min,k_max (7). | E11 |
| Bekend zwak PRNG-model | `p`, `g`, `y`, `c1`, `c2`, `prng`, `seed_min`, `seed_max` | 8 | Specifiek Python random-randrange model; bereik begrensd. | E4 |
| Ciphertext met c1=1 of y=1 | `p`, `c1`, `c2` | 3 | Of p,y,c1,c2 bij y=1; degeneraat masker. | E4 |
| Nonce reuse zonder bekend bericht | `p`, `cipher_known`, `cipher_flag` | 5 | Alleen plaintextverhouding, geen volledige plaintext. | E5 |
| Dictionary / prefix / suffix | `p`, `g`, `y`, `c1`, `c2`, `unknown_bytes` | 6 | prefix/suffix/alphabet optioneel; slechts kandidaten, kleine maskorde. | E4 |
| Multiplicative split | `p`, `g`, `y`, `c1`, `c2`, `split_bound` | 6 | mask_order optioneel; slechts kandidaten. | E4 |
| ElGamal signature-verificatie | `p`, `g`, `y`, `hash`, `r`, `s` | 6 | hash is integer, geen algoritmenaam. | E12 |
| ElGamal signature, bekende nonce | `p`, `g`, `y`, `hash`, `r`, `s`, `k` | 7 | Geldige handtekening; levert x bij juiste nonce. | E12 |
| ElGamal signature, nonce reuse / affine | `p`, `g`, `y` + twee records met `hash`, `r`, `s` | 9 | Gebruik signatures-array; geldige handtekeningen. | E13 |
| DSA signature, bekende/kleine nonce | `p`, `g`, `y`, `order`, `hash`, `r`, `s` | 7 | scheme=dsa verplicht; k indien bekend. order is DSA-q. | E12 |
| DSA signature, nonce reuse | `p`, `g`, `y`, `order` + twee records met `hash`, `r`, `s` | 10 | scheme=dsa verplicht; gedeelde r, verschillende hashes. | E13 |

**Belangrijk:** de solver kan sommige afgeleide waarden intern berekenen zonder ze als afzonderlijke flag te tonen. Het script zoekt vooral naar decryptie en exponenten; het is geen algemene encryptiecalculator. Bij alleen `p,g,x` kun je y zelf berekenen met `pow(g,x,p)`. Bij een encryptieopgave: `c1=pow(g,k,p)` en `c2=m*pow(y,k,p)%p`.

## 3. Kopieerbare JSON-voorbeelden

Kleine voorbeeldwaarden. Vervang alles door jouw challengegegevens. De voorbeelden zijn geldig JSON (geen Python bytes-literals of tuples).

### E1 · Private key bekend

```json
{
  "p": 19,
  "x": 5,
  "c1": 11,
  "c2": 5
}
```

**Verwacht:** 17 (plaintext).

### E2 · Nonce bekend

```json
{
  "p": 1009,
  "y": 91,
  "k": 83,
  "c2": 713
}
```

**Verwacht:** 321 (plaintext).

### E3 · Gedeeld masker bekend

```json
{
  "p": 1009,
  "K": 458,
  "c2": 713
}
```

**Verwacht:** 321 (plaintext).

### E4 · Standaard p/g/y/c1/c2

Voor alle DLP-methoden, zoals BSGS, Pohlig–Hellman, zwakke generator, kleine nonce of kleine private exponent.

```json
{
  "p": 1009,
  "g": 11,
  "y": 91,
  "c1": 198,
  "c2": 713
}
```

**Verwacht:** 321 (plaintext) bij deze kleine groep.

### E5 · Nonce reuse: aanbevolen JSON

Voor tekst gebruik bijvoorbeeld `"known_plaintext": "Meet at the old bridge at midnight."` met de bijbehorende eigen ciphertext. Niet met de voorbeeldgetallen combineren.

```json
{
  "p": 1009,
  "g": 11,
  "y": 91,
  "known_plaintext": 321,
  "cipher_known": [
    198,
    713
  ],
  "cipher_flag": [
    198,
    946
  ]
}
```

**Verwacht:** 99 (plaintext doel).

### E6 · Nonce reuse: aparte componenten

```json
{
  "p": 1009,
  "g": 11,
  "y": 91,
  "known_plaintext": 321,
  "c1_known": 198,
  "c2_known": 713,
  "c1_flag": 198,
  "c2_flag": 946
}
```

**Verwacht:** 99 (plaintext doel).

### E7 · Nonce reuse: geneste records

Zet m uitsluitend in het record van het bekende bericht.

```json
{
  "p": 1009,
  "g": 11,
  "y": 91,
  "ciphertexts": [
    {
      "c1": 198,
      "c2": 713,
      "m": 321
    },
    {
      "c1": 198,
      "c2": 946
    }
  ]
}
```

**Verwacht:** 99 (plaintext doel).

### E8 · Gerelateerde nonces

Zelfde JSON als E5, ook als de c1-waarden verschillen.

```json
{
  "p": 1009,
  "g": 11,
  "y": 91,
  "known_plaintext": 321,
  "cipher_known": [
    198,
    713
  ],
  "cipher_flag": [
    751,
    959
  ]
}
```

**Verwacht:** 99 (plaintext doel); relatie k2=k1+2.

### E9 · Expliciete relatie

```json
{
  "p": 1009,
  "g": 11,
  "y": 91,
  "ciphertexts": [
    {
      "c1": 198,
      "c2": 713,
      "m": 321
    },
    {
      "c1": 751,
      "c2": 959,
      "nonce_delta": 2
    }
  ]
}
```

**Verwacht:** 99 (plaintext doel).

### E10 · Gelekte hoge bits

Voor k gebruik k_high en k_unknown_bits. Voor onderste bits: x_low=x % 16 en x_low_bits=4.

```json
{
  "p": 1009,
  "g": 11,
  "y": 91,
  "c1": 198,
  "c2": 713,
  "x_high": 8,
  "x_unknown_bits": 4
}
```

**Verwacht:** 321 (M); x=137.

### E11 · Exponentinterval

Gebruik k_min/k_max voor nonce-interval.

```json
{
  "p": 1009,
  "g": 11,
  "y": 91,
  "c1": 198,
  "c2": 713,
  "x_min": 100,
  "x_max": 200
}
```

**Verwacht:** 321 (M).

### E12 · Handtekening, bekende nonce

hash is de numerieke representatie van het bericht.

```json
{
  "p": 1009,
  "g": 11,
  "y": 91,
  "hash": 111,
  "r": 620,
  "s": 775,
  "k": 5
}
```

**Verwacht:** x=137.

### E13 · Handtekeningen, zelfde nonce

```json
{
  "p": 1009,
  "g": 11,
  "y": 91,
  "signatures": [
    {
      "hash": 111,
      "r": 620,
      "s": 775
    },
    {
      "hash": 222,
      "r": 620,
      "s": 394
    }
  ]
}
```

**Verwacht:** x=137.

## 4. Alle scalaire namen die de parser kent

Gebruik bij voorkeur de linker kolom. De aliassen komen rechtstreeks uit de Python-broncode. Voor hoofdletter `K` bestaat een aparte behandeling; gebruik niet `k` als je het masker bedoelt.

| Gebruik bij voorkeur | Andere herkende namen |
|---|---|
| `p` | `mod`, `modulus`, `prime`, `prime_modulus` |
| `q` | — |
| `g` | `alpha`, `base`, `generator`, `α` |
| `x` | `priv`, `private_exponent`, `private_key`, `secret_exponent`, `secret_key`, `x_a`, `xa` |
| `y` | `beta`, `h`, `pub`, `public_key`, `public_value`, `y_a`, `ya`, `β` |
| `k` | `ephemeral_exponent`, `ephemeral_key`, `nonce`, `randomness` |
| `K` | `mask`, `session_key`, `shared_key`, `shared_secret` |
| `c1` | `a`, `c_1`, `gamma`, `u`, `γ` |
| `c2` | `b`, `c_2`, `delta`, `v`, `δ` |
| `m` | `known_message`, `known_plaintext`, `knownmessage`, `knownplaintext`, `m_known`, `message`, `plaintext` |
| `order` | `group_order`, `subgroup_order` |
| `x_min` | — |
| `x_max` | — |
| `k_min` | — |
| `k_max` | — |
| `x_low` | `x_known_low` |
| `x_low_bits` | — |
| `k_low` | `k_known_low` |
| `k_low_bits` | — |
| `x_high` | — |
| `x_unknown_bits` | — |
| `k_high` | — |
| `k_unknown_bits` | — |
| `nonce_delta` | `k_delta` |
| `seed_min` | — |
| `seed_max` | — |
| `prng` | — |
| `r` | — |
| `s` | — |
| `hash` | `digest`, `message_hash`, `z` |
| `scheme` | `algorithm` |
| `recipient` | — |
| `id` | `label` |
| `prefix` | `known_prefix` |
| `suffix` | `known_suffix` |
| `unknown_bytes` | — |
| `alphabet` | — |
| `block_size` | — |
| `mask_order` | `public_key_order` |
| `split_bound` | — |

### Extra: veilige namen voor bekende plaintext en meerdere ciphertexts

| Gebruik bij voorkeur | Andere herkende vormen | Vermijd zonder mapping |
|---|---|---|
| `known_plaintext` | `knownplaintext`, `known_message`, `m_known`, `plaintext_known` | `greeting` |
| `cipher_known` | `ciphertext_known`, `ct_known`, `known_cipher`, `known_ct`, `known` (paar/object) | `ct1`, `cypher_known` |
| `cipher_flag` | `ciphertext_flag`, `ct_flag`, `cipher_target`, `cipher_secret`, `cipher_unknown`, `flag` (paar/object) | `ct2`, `cypher_flag` |
| `c1_known`, `c2_known` | `known_c1`, `known_c2`, `C1Known`, `C2Known` | willekeurige letters zonder label |
| `c1_flag`, `c2_flag` | `flag_c1`, `flag_c2`, `c1_target`, `c2_target` | `C1A`, `C2B` |

Bij geneste JSON: `ciphertexts: [{"c1": ..., "c2": ..., "m": ...}, {"c1": ..., "c2": ...}]` (illustratie, vervang de puntjes door getallen). Gedeelde p,g,y staan bovenaan. Zet m alleen bij het bekende ciphertextrecord; een losse top-level `known_plaintext` met willekeurige `ct1`/`ct2` wordt niet betrouwbaar gekoppeld. Voor geneste signatures gebruik `signatures` met `hash`, `r`, `s` per record. Voor verschillende ontvangers zet de juiste `y` in elk record.

### Waardeformaten

- `m` en `known_plaintext` accepteren gewone tekst; gebruik `m_text` of `known_plaintext_text` als een string zoals `"123"` echt drie tekstbytes betekent en niet integer 123.
- Gebruik `c1_hex`, `c2_hex`, `c1_b64`, `c2_base64` voor expliciete encodings. Suffixen worden ook op andere numerieke velden verwerkt.
- JSON kent geen `b'...'`-literal. Een Python bytes-string kun je omzetten naar integer met `int.from_bytes(data, "big")`, naar hex via `data.hex()` of naar een gewone JSON-string als het UTF-8-tekst is. Zet arbitraire bytes niet als `"b'...'"` in JSON; dat zou als tekst kunnen worden geïnterpreteerd.
- `public_key`, `pubkey`, `public`, `parameters`, `params` accepteren een object met p,g,y of een array `[p,g,y]`. `private_key` als object kan globale parameters bevatten. Geen algemene PEM/DER/OpenPGP-ondersteuning.

## 5. Mapping: als de opgave andere namen gebruikt

Dit is de concrete oplossing voor de parserproblemen met `ct1`, `ct2`, `cypher_known` en `cypher_flag`.

```bash
python3 elgamal_autosolver.py challenge.json --map ct1=cipher_known --map ct2=cipher_flag --verbose
```

```bash
python3 elgamal_autosolver.py ch1_data.txt --map cypher_known=cipher_known --map cypher_flag=cipher_flag --verbose
```

De originele namen links zijn hoofdlettergevoelig bij `--map`. Rechts kun je zowel een canonieke scalaire naam als de speciale gelabelde naam `cipher_known`/`cipher_flag` gebruiken. `h` wordt al als `y` herkend; daarvoor is geen map nodig.

**Bij twijfel maak je E5 rechtstreeks als JSON.** Dat omzeilt dubbelzinnige automatische koppelingen. Controleer dat `--verbose` twee `[RECORD]`-regels toont, met `m` alleen bij de bekende ciphertext. Bij tekst moet m de big-endian integer van de oorspronkelijke bytes zijn.

## 6. Als beide c1-waarden niet gelijk zijn

Gebruik nog steeds E5. De solver probeert automatisch beperkte affine relaties tussen nonces en public keys; een gelijke c1 is alleen noodzakelijk voor de eenvoudige reuse-aanval. Met onafhankelijke veilige nonces en sterke groepsparameters is de bekende plaintext niet genoeg.

```bash
python3 elgamal_autosolver.py challenge.json --profile deep --verbose
python3 elgamal_autosolver.py challenge.json --relation-a 100 --relation-b 1000 --verbose
```

De tweede opdracht gebruikt de huidige standaardgrenzen voor de affine zoekactie. De zoekgrenzen zijn geen garantie dat iedere mogelijke relatie wordt gevonden.

## 7. Output begrijpen

| Output | Betekenis |
|---|---|
| `plaintext` + `Value` | Teruggevonden plaintextinteger |
| `UTF-8` / `FLAG candidate` | Tekstdecodering / herkenbaar flagpatroon |
| `private_exponent` | Gevonden private exponent (x), niet automatisch een plaintext |
| `nonce` / `signature_nonce` | Gevonden exponent k |
| `shared_mask` | Gedeeld masker K |
| `plaintext_ratio` | Alleen verhouding tussen plaintexts; controleer of m bij bekende ciphertext staat |
| `plaintext_character` | Informatielek, geen volledige plaintext |
| `exponent_residue` | Deel van exponent modulo een getal, niet noodzakelijk volledige exponent |
| `candidate_only` | Mogelijke waarde, niet bewezen |

De ElGamal-versie heeft geen RSA-achtig centraal FLAG SUMMARY; flags staan bij de plaintextresultaten of joined-block output. Als het gevraagde antwoord een getal is, lees `Value` bij de relevante methode. Een exitcode 0 betekent dat er resultaten zijn, niet noodzakelijk een gevonden plaintext.

## 8. Snelle controle bij No plaintext recovered

1. Zijn p, g, y correct? `p` moet priem zijn voor de gewone finite-field route.
2. Zijn de twee componenten juist gekoppeld? Gebruik E5, E6 of E7.
3. Staat de bekende plaintext alleen in het juiste record? Is tekst/hex/base64 correct gedecodeerd?
4. Is een gevonden `plaintext_ratio` slechts een verhouding? Dan ontbreekt meestal een bruikbaar bekend bericht/masker.
5. Heb je een bekende nonce, private exponent of masker? Geef die expliciet mee.
6. Zijn de nonces echt gerelateerd, of is de groep zwak? Zonder kwetsbaarheid zijn de gegevens niet genoeg voor efficiënte decryptie.

Andere ondersteunde invoer: `.py` met letterlijke variabelen (geen uitvoering), TXT, CSV, YAML, ZIP/mappen, afzonderlijke `c1.b64` en `c2.hex`, raw paar met `--pair-width` per component. Gebruik bij twijfel JSON. Interactieve oracle-/subgroup-confinement-aanvallen, algemene lattice/PRNG-state-aanvallen, onbekende KDF's en EC ElGamal zijn niet automatisch oplosbaar met deze CLI. Lokale hulpfuncties voor malleability en rerandomization zijn geen automatische aanvalsroutes.

Bron: lokale `elgamal_autosolver.py`, met name `ALIASES`, `canon`, `normalize`, `named_cipher_records`, `records`, `combine`, `solve`, `automatic_relations`, `signature_attacks` en `main`. De solver is niet aangepast voor deze gids.
