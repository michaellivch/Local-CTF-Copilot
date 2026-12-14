#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RSA AUTO SOLVER — CTF / STUDY EDITION
====================================
One file; Python 3.10+; SymPy optional; PyCryptodome optional for PEM keys.

Examples
--------
    python rsa_autosolver.py challenge.txt
    python rsa_autosolver.py challenge.json
    python rsa_autosolver.py ./challenges --recursive
    python rsa_autosolver.py --n 187 --e 7 --c 11
    python rsa_autosolver.py --data '{"n": 187, "e": 7, "c": 11}'
    cat challenge.txt | python rsa_autosolver.py -
    python rsa_autosolver.py task.json --map modulus=n --map encrypted=c
    python rsa_autosolver.py task.json --profile deep --save results.json
    python rsa_autosolver.py --self-test

Input formats: JSON, TXT, Python-style variable assignments (NEVER executed),
CSV/TSV, YAML (if PyYAML is installed), and public/private RSA PEM keys (if
PyCryptodome or cryptography is installed). Also handles several recipients, lists, nested
objects, numeric strings, hex, base64 ciphertext and multi-line integers. The solver also reads DER, bare Base64 keys, raw/hex/Base64 ciphertext files, and bounded ZIP archives; it joins compatible separate records.

Included attacks / approaches:
    Known d/p/q/phi; recovery of p,q from n+phi, sum, difference, CRT exponents;
    trial division, bounded Pollard rho / p-1, Fermat, optional bounded SymPy;
    Wiener continued fractions; e*d-1 factor recovery; dp/dq leakage;
    e-th root (small message), c + k*n search, Håstad broadcast via CRT;
    common modulus (Bezout), shared prime/GCD, standard RSA CRT decryption;
    PEM key extraction, automatic integer->bytes->UTF-8/ASCII/flag detection.

Additional features: bounded multiprime factoring, non-coprime roots in limited cases, CRT fault leakage with supplied outputs, known-prefix search, diagnostics and a hard timeout per SymPy factorization. Local oracle helpers are opt-in functions, not network attacks.

LIMITS: Strong RSA cannot be 'auto-solved' from public data. Full Coppersmith,
Boneh-Durfee, Bleichenbacher, remote padding oracles, physical fault/timing attacks, ciphertexts
with unknown encodings, and online challenge-specific interactions need extra
information and/or specialized tools. This program DOES NOT connect to servers,
use unsafe eval(), or run arbitrary input Python code.

For authorized CTF exercises, labs, and your own test keys only.
"""

from __future__ import annotations

import argparse
import ast
import base64
import csv
import io
import hashlib
import itertools
import json
import math
import os
import random
import re
import sys
import subprocess
import time
import zipfile
import binascii
from collections import Counter
from fractions import Fraction
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Iterable, Optional

try:
    import sympy  # optional, best-effort factoring for moderate sized n
except ImportError:
    sympy = None

try:
    from Crypto.PublicKey import RSA as CryptoRSA
except ImportError:
    CryptoRSA = None

try:
    import yaml
except ImportError:
    yaml = None

try:
    from cryptography.hazmat.primitives import serialization as CryptoSerialization
except ImportError:
    CryptoSerialization = None

FLAG_PATTERN = re.compile(rb'(?i)(?:CNS|CTF|FLAG|HTB|PICOCTF|DUCTF|CRYPTO|RSA)\{[^\x00\r\n}]{1,300}\}')
MAX_PRINT_INT = 170

ALIASES = {
    "n": {"n", "ns", "moduli", "moduluses", "modulus", "mod", "rsa_modulus", "public_modulus", "modulo"},
    "e": {"e", "es", "exponents", "exponent", "public_exponent", "publicexponent", "pubexp", "publicexp", "encryption_exponent"},
    "c": {"c", "cs", "cts", "ciphertexts", "ct", "cipher", "ciphertext", "encrypted", "encrypted_message", "encryptedmessage", "cipher_text", "encrypted_flag", "enc", "ciphered", "encrypted_data"},
    "m": {"m", "base", "msg", "message", "plaintext", "plain_text", "cleartext", "plain", "original_message"},
    "d": {"d", "private_exponent", "privateexponent", "privateexp", "privexp", "secret_exponent"},
    "p": {"p", "prime_p", "prime1", "first_prime", "firstprime"},
    "q": {"q", "prime_q", "prime2", "second_prime", "secondprime"},
    "phi": {"phi", "totient", "euler_phi", "phi_n", "phin", "eulers_totient"},
    "lam": {"lam", "lambda", "carmichael", "lambda_n"},
    "dp": {"dp", "d_p", "dmodpminus1", "d_mod_p_1", "exp1", "dmp1"},
    "dq": {"dq", "d_q", "dmodqminus1", "d_mod_q_1", "exp2", "dmq1"},
    "qinv": {"qinv", "q_inv", "inverse_q", "iqmp", "coefficient"},
    "prime_sum": {"p_plus_q", "p_q_sum", "sum_pq", "prime_sum", "pq_sum"},
    "prime_diff": {"p_minus_q", "p_q_diff", "difference_pq", "prime_diff", "pq_diff"},
    "signature": {"signature", "good_signature", "valid_signature", "s", "sig"},
    "faulty_signature": {"faulty_signature", "bad_signature", "faulty_sig", "s_fault", "sfault"},
    "signed_message": {"signed_message", "message_representative", "encoded_message", "em"},
    "faulty_plaintext": {"faulty_plaintext", "faulty_decryption", "m_fault"},
    "prefix_int": {"prefix_int", "known_prefix_int"},
    "unknown_bits": {"unknown_bits", "missing_bits", "suffix_bits"},
    "affine_a": {"affine_a", "relation_a", "message_multiplier", "known_multiplier"},
    "affine_b": {"affine_b", "relation_b", "known_delta", "message_offset", "message_difference", "delta", "offset"},
}
CANONICAL = {alias: name for name, aliases in ALIASES.items() for alias in aliases}
COMMON_EXPONENTS = {3, 5, 7, 11, 17, 257, 65537}


def short_num(x: Any, maxlen: int = MAX_PRINT_INT) -> str:
    s = str(x)
    return s if len(s) <= maxlen else s[:80] + f"... <{len(s)} digits> ..." + s[-32:]


def to_int(x: Any) -> Optional[int]:
    """Convert decimal, 0x hex, int, integer-like strings; never eval user text."""
    if isinstance(x, bool):
        return None
    if isinstance(x, int):
        return x
    if isinstance(x, float):
        return int(x) if x.is_integer() and abs(x) < 2**53 else None
    if isinstance(x, str):
        s = x.strip().replace("_", "").replace(" ", "")
        # Deliberately reject arbitrary expressions such as 17*11.
        if re.fullmatch(r"[+-]?0[xX][0-9a-fA-F]+", s):
            return int(s, 16)
        if re.fullmatch(r"[+-]?0[bB][01]+", s):
            return int(s, 2)
        if re.fullmatch(r"[+-]?\d+", s):
            return int(s, 10)
    return None


def canonical_name(key: str, user_map: dict[str, str]) -> tuple[Optional[str], Optional[str]]:
    """Map 'ciphertext_2', 'N[2]', 'n2' => ('c'|'n', '2')."""
    name = str(key).strip().lower().translate(str.maketrans("₀₁₂₃₄₅₆₇₈₉", "0123456789"))
    name = re.sub(r"[\s.\[\]{}()-]+", "_", name).strip("_")
    name = user_map.get(name, name)
    if name in CANONICAL:
        return CANONICAL[name], None
    # Only break trailing numbers when the prefix names a recognized variable.
    m = re.fullmatch(r"(.+?)_?(\d+)", name)
    if m:
        base, index = m.groups()
        base = base.rstrip("_")
        if base in CANONICAL:
            return CANONICAL[base], index
    return None, None


def parse_value(v: Any, raw_key: str = "") -> Optional[int]:
    low_key = raw_key.lower()
    if isinstance(v, str):
        s = v.strip()
        if low_key.endswith("_hex"):
            try:
                return int(re.sub(r"\s+", "", s), 16)
            except ValueError:
                return None
        if low_key.endswith(("_b64", "_base64")):
            try:
                return int.from_bytes(base64.b64decode(re.sub(r"\s+", "", s), validate=True), "big")
            except Exception:
                return None
    num = to_int(v)
    if num is not None:
        return num
    if isinstance(v, (bytes, bytearray)):
        return int.from_bytes(v, "big")
    if not isinstance(v, str):
        return None
    s = v.strip()
    # Unprefixed hexadecimal containing A-F is unambiguous as a number.
    if re.fullmatch(r"[0-9a-fA-F]+", s) and re.search(r"[a-fA-F]", s):
        return int(s, 16)
    if (s.startswith("b'") or s.startswith('b"')) and len(s) < 1000000:
        try:
            val = ast.literal_eval(s)
            if isinstance(val, bytes):
                return int.from_bytes(val, "big")
        except (SyntaxError, ValueError):
            pass
    return None


@dataclass
class RSARecord:
    name: str
    n: Optional[int] = None
    e: Optional[int] = None
    c: Optional[int] = None
    d: Optional[int] = None
    p: Optional[int] = None
    q: Optional[int] = None
    phi: Optional[int] = None
    lam: Optional[int] = None
    dp: Optional[int] = None
    dq: Optional[int] = None
    qinv: Optional[int] = None
    m: Optional[int] = None
    prime_sum: Optional[int] = None
    prime_diff: Optional[int] = None
    signature: Optional[int] = None
    faulty_signature: Optional[int] = None
    signed_message: Optional[int] = None
    faulty_plaintext: Optional[int] = None
    prefix_int: Optional[int] = None
    unknown_bits: Optional[int] = None
    affine_a: Optional[int] = None
    affine_b: Optional[int] = None
    notes: list[str] = field(default_factory=list)

    def populated(self) -> int:
        return sum(getattr(self, k) is not None for k in ALIASES)

    def describe(self) -> str:
        return ", ".join(f"{k}={short_num(getattr(self,k))}" for k in ALIASES if getattr(self,k) is not None)


def parse_assignments(text: str) -> dict[str, Any]:
    """Python-style variables + generic 'name: value' plaintext; no execution."""
    found: dict[str, Any] = {}
    # Use AST for syntactically valid Python assignments and arrays.
    try:
        tree = ast.parse(text)
        for node in tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                try:
                    val = ast.literal_eval(node.value)
                except Exception:
                    continue
                for t in targets:
                    if isinstance(t, ast.Name):
                        found[t.id] = val
    except (SyntaxError, ValueError):
        pass
    # Named values, including big integers and multiline integer values.
    line_pat = re.compile(r"(?im)^\s*([a-zA-Z][a-zA-Z_0-9\[\]]*)\s*(?::\s*(?:int|str|bytes)\s*)?[:=]\s*" +
                          r"(0[xX][0-9A-Fa-f_]+|0[bB][01_]+|[+-]?\d[\d_ ]*|\[[^\n]*\]|\([^\n]*\))")
    for match in line_pat.finditer(text):
        key, value = match.groups()
        if key not in found:
            if value.startswith(("[", "(")):
                try:
                    found[key] = ast.literal_eval(value)
                except Exception:
                    pass
            else:
                found[key] = value
    # Additional support for a key on one line and its integer on the next.
    multi_pat = re.compile(r"(?im)^\s*([a-zA-Z][a-zA-Z_0-9]*)\s*[:=]\s*\n\s*(\d+)\s*$")
    for match in multi_pat.finditer(text):
        found.setdefault(match.group(1), match.group(2))
    for match in re.finditer(r"(?im)^\s*([a-zA-Z][a-zA-Z_0-9]*)\s*[:=]\s*([^\n#]+)", text):
        key, value = match.groups()
        value = value.strip().strip('"\'')
        if key.lower().endswith(("_hex", "_b64", "_base64")) or re.fullmatch(r"[0-9a-fA-F]+", value):
            found[key] = value
    return found


def extract_pem(text: str, filename: str) -> list[RSARecord]:
    result = []
    if CryptoRSA is None and CryptoSerialization is None:
        return result
    blocks = re.findall(r"-----BEGIN (?:RSA )?(?:PUBLIC|PRIVATE) KEY-----.*?-----END (?:RSA )?(?:PUBLIC|PRIVATE) KEY-----",
                        text, flags=re.S)
    for i, block in enumerate(blocks):
        try:
            if CryptoRSA is not None:
                key = CryptoRSA.import_key(block)
                result.append(RSARecord(
                    name=f"{filename}:PEM-{i+1}", n=int(key.n), e=int(key.e),
                    d=int(key.d) if key.has_private() else None,
                    p=int(key.p) if key.has_private() else None,
                    q=int(key.q) if key.has_private() else None,
                ))
            elif CryptoSerialization is not None:
                pem=block.encode("ascii")
                is_private="PRIVATE" in block.split("-----",3)[1]
                if is_private:
                    obj=CryptoSerialization.load_pem_private_key(pem,password=None)
                    nums=obj.private_numbers()
                    result.append(RSARecord(name=f"{filename}:PEM-{i+1}",
                                            n=nums.public_numbers.n,e=nums.public_numbers.e,
                                            d=nums.d,p=nums.p,q=nums.q))
                else:
                    obj=CryptoSerialization.load_pem_public_key(pem)
                    nums=obj.public_numbers()
                    result.append(RSARecord(name=f"{filename}:PEM-{i+1}",n=nums.n,e=nums.e))
        except Exception:
            continue
    return result


def parse_records(data: Any, label: str, user_map: dict[str, str]) -> list[RSARecord]:
    """Turn arbitrary nested dictionaries and indexed arrays into RSA records."""
    output: list[RSARecord] = []

    def scalars_from_obj(obj: dict[str, Any]) -> tuple[dict[str,int], dict[str,dict[str,int]],dict[str,list[int]]]:
        plain: dict[str, int] = {}
        grouped: dict[str,dict[str,int]] = {}
        arrays: dict[str,list[int]] = {}
        for key, v in obj.items():
            if str(key).lower() in {"factors", "prime_factors", "primes"} and isinstance(v, (list, tuple)):
                nums = [to_int(z) for z in v]
                if nums and all(z is not None and z > 1 and is_probable_prime(z) for z in nums):
                    multiplicities = Counter(nums)
                    plain.setdefault("n", math.prod(nums))
                    plain.setdefault("phi", math.prod(p**(a-1)*(p-1) for p,a in multiplicities.items()))
                    plain.setdefault("lam", math.lcm(*(prime_power_lambda(p,a) for p,a in multiplicities.items())))
                continue
            raw = str(key)
            if raw.lower() in {"known_prefix", "plaintext_prefix"} and isinstance(v,(str,bytes)):
                plain["prefix_int"]=int.from_bytes(v.encode("utf-8") if isinstance(v,str) else v,"big")
                continue
            key_lower=raw.lower().replace(" ","_")
            if key_lower in {"public_key","publickey","pubkey","pub","pk"} and isinstance(v,(tuple,list)) and len(v)==2:
                nums=[to_int(x) for x in v]
                if all(z is not None and z>0 for z in nums):
                    left,right=nums
                    if left in COMMON_EXPONENTS and right not in COMMON_EXPONENTS:
                        plain.update({"e":left,"n":right})
                    elif right in COMMON_EXPONENTS and left not in COMMON_EXPONENTS:
                        plain.update({"e":right,"n":left})
                    else:
                        # Conventional tuple order (e,n) in this course.
                        plain.update({"e":left,"n":right})
                continue
            if key_lower in {"private_key","privatekey","privkey","sk"} and isinstance(v,(tuple,list)) and len(v)==2:
                nums=[to_int(x) for x in v]
                if all(z is not None and z>0 for z in nums):
                    plain.update({"d":nums[0],"n":nums[1]})
                continue
            # suffix _hex / _base64 is a value encoding, not another RSA field
            key_for_name = re.sub(r"_(?:hex|base64|b64)$", "", raw, flags=re.I)
            kind, idx = canonical_name(key_for_name, user_map)
            if kind is None:
                continue
            if isinstance(v, (list, tuple)) and v:
                nums = [parse_value(x, raw) for x in v]
                if all(z is not None for z in nums):
                    arrays[kind] = [int(z) for z in nums]
                continue
            val = parse_value(v, raw)
            if val is None:
                continue
            if idx is not None:
                grouped.setdefault(idx, {})[kind] = val
            else:
                plain[kind] = val
        return plain, grouped, arrays

    def walk(obj: Any, path: str, inherited: dict[str,int]):
        if isinstance(obj, list):
            for i, child in enumerate(obj):
                if isinstance(child, (dict,list)):
                    walk(child, f"{path}[{i}]", inherited)
            return
        if not isinstance(obj, dict):
            return
        plain, grouped, arrays = scalars_from_obj(obj)
        # Allow parent public keys / global 'e' to flow into nested recipients.
        merged = {**inherited, **plain}
        has_children = any(isinstance(v, (list, dict)) for v in obj.values())
        if grouped:
            for idx, values in sorted(grouped.items(), key=lambda kv: int(kv[0])):
                fields = {**merged, **values}
                if fields:
                    output.append(RSARecord(name=f"{path}[{idx}]", **fields))
        if arrays:
            length = max(map(len, arrays.values()))
            for i in range(length):
                fields = dict(merged)
                for key, arr in arrays.items():
                    if len(arr) == length:
                        fields[key] = arr[i]
                    elif len(arr) == 1:
                        fields[key] = arr[0]
                if fields:
                    output.append(RSARecord(name=f"{path}[{i}]", **fields))
        if not grouped and not arrays and plain:
            # A wrapper containing {ciphertext: ..., public_key: {n,e}} is not
            # its own RSA record: its child inherits c and carries the key.
            nested_key=any(isinstance(v,dict) and str(k).lower() in
                           {"public_key","private_key","pubkey","privkey","key"}
                           for k,v in obj.items())
            if not (nested_key and "n" not in plain and "p" not in plain and "q" not in plain):
                if (not has_children) or ("c" in plain) or ("d" in plain) or ("p" in plain) or ("signed_message" in plain):
                    output.append(RSARecord(name=path, **merged))
        for key, val in obj.items():
            if isinstance(val, (dict,list)):
                walk(val, f"{path}.{key}", merged)

    walk(data, label, {})
    # Deduplicate exact (n,e,c,d,p,q...), especially when public key is nested.
    unique = {}
    for rec in output:
        key = tuple(getattr(rec, k) for k in ALIASES)
        unique.setdefault(key, rec)
    return list(unique.values())


MAX_INPUT_BYTES = 8 * 1024 * 1024
INPUT_SUFFIXES = {".txt", ".json", ".py", ".csv", ".tsv", ".yaml", ".yml", ".pem", ".key", ".der", ".b64", ".base64", ".hex", ".bin", ".dat", ".zip"}


def key_from_bytes(raw: bytes, label: str) -> Optional[RSARecord]:
    """Read RSA DER/PEM via available libraries; never execute the bytes."""
    if CryptoRSA is not None:
        try:
            key = CryptoRSA.import_key(raw)
            return RSARecord(name=label, n=int(key.n), e=int(key.e),
                d=int(key.d) if key.has_private() else None,
                p=int(key.p) if key.has_private() else None,
                q=int(key.q) if key.has_private() else None)
        except Exception:
            pass
    if CryptoSerialization is not None:
        for loader, kwargs in ((CryptoSerialization.load_der_public_key, {}),
            (CryptoSerialization.load_der_private_key, {"password":None}),
            (CryptoSerialization.load_pem_public_key, {}),
            (CryptoSerialization.load_pem_private_key, {"password":None})):
            try:
                obj = loader(raw, **kwargs)
                if hasattr(obj, "private_numbers"):
                    nums = obj.private_numbers()
                    return RSARecord(name=label,n=nums.public_numbers.n,e=nums.public_numbers.e,d=nums.d,p=nums.p,q=nums.q)
                nums = obj.public_numbers()
                return RSARecord(name=label,n=nums.n,e=nums.e)
            except Exception:
                pass
    return None


def load_blob(raw: bytes, title: str, user_map: dict[str,str], allow_zip: bool = True) -> list[RSARecord]:
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("Input larger than 8 MiB")
    suffix = Path(title).suffix.lower()
    if suffix == ".zip":
        if not allow_zip:
            raise ValueError("Nested ZIP is not supported")
        out = []
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            entries = [i for i in z.infolist() if not i.is_dir() and Path(i.filename).suffix.lower() in INPUT_SUFFIXES - {".zip"}]
            if len(entries)>100 or sum(i.file_size for i in entries)>MAX_INPUT_BYTES:
                raise ValueError("ZIP exceeds 100 files or 8 MiB uncompressed")
            for i in entries:
                out.extend(load_blob(z.read(i), i.filename, user_map, False))
        return out
    text = raw.decode("utf-8-sig", errors="replace")
    out = extract_pem(text, title)
    if not out and (raw.startswith(b"\x30") or suffix in {".pem", ".der", ".key"}):
        key = key_from_bytes(raw,title+":RSA-key")
        if key:
            out.append(key)
    obj = None
    if suffix == ".json" or text.lstrip().startswith(("{", "[")):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            pass
    if obj is None and suffix in {".yaml", ".yml"} and yaml is not None:
        obj = yaml.safe_load(text)
    if obj is None and suffix in {".csv", ".tsv"}:
        obj = list(csv.DictReader(io.StringIO(text), dialect="excel-tab" if suffix==".tsv" else "excel"))
    if obj is None:
        obj = parse_assignments(text)
    if isinstance(obj,dict) and isinstance(obj.get("message"),str) and isinstance(obj.get("hash"),str):
        alg=obj["hash"].lower().replace("-","")
        if alg in {"sha1","sha224","sha256","sha384","sha512"}:
            obj=dict(obj)
            obj["signed_message"]=int.from_bytes(hashlib.new(alg,obj.pop("message").encode("utf8")).digest(),"big")
    extras = parse_records(obj,title,user_map)
    if out or extras:
        return out+extras
    compact = re.sub(r"\s+", "", text)
    decoded = None
    encoding = None
    # Prefer explicitly named encodings; otherwise use conservative heuristics.
    if suffix in {".b64", ".base64"}:
        decoded = base64.b64decode(compact,validate=True)
        encoding="Base64"
    elif suffix==".hex" or compact.startswith(("0x","0X")) or (len(compact)%2==0 and re.fullmatch(r"[a-fA-F0-9]+",compact) and re.search(r"[a-fA-F]",compact)):
        decoded = bytes.fromhex(compact.removeprefix("0x").removeprefix("0X"))
        encoding="hex"
    elif suffix not in {".bin", ".dat", ".py", ".json", ".yaml", ".yml", ".csv", ".tsv"} and len(compact)>=16 and len(compact)%4==0 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}",compact) and (not compact.isdecimal()):
        try:
            decoded=base64.b64decode(compact,validate=True)
            encoding="Base64 (inferred)"
        except (ValueError,binascii.Error):
            pass
    if decoded is not None:
        key=key_from_bytes(decoded,title+":"+encoding+" RSA-key") if decoded.startswith(b"\x30") else None
        if key:
            return [key]
        # Unparseable key files must not silently become ciphertexts.
        if suffix in {".pem", ".der", ".key"} or re.search(r"(?:pubkey|public[_-]?key|private[_-]?key)",title,re.I):
            raise ValueError("RSA key could not be parsed (check key library / format)")
        return [RSARecord(name=title+":"+encoding,c=int.from_bytes(decoded,"big"))]
    if suffix in {".bin", ".dat"}:
        return [RSARecord(name=title+":binary",c=int.from_bytes(raw,"big"))]
    if compact.isdecimal():
        return [RSARecord(name=title+":decimal",c=int(compact))]
    return []


def load_input(path: Path, user_map: dict[str,str]) -> list[RSARecord]:
    if str(path)=="-":
        return load_blob(sys.stdin.buffer.read(MAX_INPUT_BYTES+1),"stdin",user_map)
    if path.stat().st_size>MAX_INPUT_BYTES:
        raise ValueError("Input larger than 8 MiB")
    return load_blob(path.read_bytes(),path.name,user_map)


def combine_records(records: list[RSARecord]) -> list[RSARecord]:
    """Fill uniquely known fields; join keys with separate ciphertexts.
    Never overwrite conflicting data. For ambiguous matches preserve originals
    and ask the user to specify the association, rather than guessing.
    """
    for r in records:
        if r.n is None and r.p and r.q:r.n=r.p*r.q
    keys=[r for r in records if r.n is not None and r.e is not None]
    # Singleton metadata (e.g. e=3 in source) applies only when not conflicting.
    for field in ("e", "n"):
        vals={getattr(r,field) for r in records if getattr(r,field) is not None}
        if len(vals)==1:
            value=next(iter(vals))
            for r in records:
                if getattr(r,field) is None:
                    setattr(r,field,value)
    keys=[r for r in records if r.n is not None and r.e is not None]
    def index(name):
        # Indexed variable names and filename stems e.g. pubkey_2 / cipher_2.
        bracket=re.search(r"\[(\d+)\]",name)
        if bracket:return bracket.group(1)
        stem=Path(name.split(":",1)[0]).stem
        match=re.search(r"(\d+)(?!.*\d)",stem)
        return match.group(1) if match else None
    for r in records:
        if r.c is None and r.faulty_signature is None and r.signature is None and r.faulty_plaintext is None:
            continue
        if r.n is None or r.e is None:
            compatible=[k for k in keys if (r.n is None or k.n==r.n) and (r.e is None or k.e==r.e) and (r.c is None or 0<=r.c<k.n)]
            matched=[k for k in compatible if index(r.name) is not None and index(r.name)==index(k.name)]
            if matched:compatible=matched
            pairs={(k.n,k.e) for k in compatible}
            if len(pairs)==1:
                r.n,r.e=next(iter(pairs))
            elif len(pairs)>1:
                r.notes.append("Ambiguous public key association; use --n/--e or a combined JSON record")
    # Propagate compatible unique key metadata only within a known modulus.
    for r in records:
        if r.n is None:continue
        compatible=[k for k in records if k.n==r.n and (r.e is None or k.e is None or k.e==r.e)]
        for field in ("p","q","d","phi","lam","dp","dq","qinv","prime_sum","prime_diff"):
            vals={getattr(k,field) for k in compatible if getattr(k,field) is not None}
            if getattr(r,field) is None and len(vals)==1:setattr(r,field,next(iter(vals)))
    # Drop empty context duplicates if a complete ciphertext record exists.
    complete=[r for r in records if r.n is not None and r.e is not None and r.c is not None]
    kept=[];seen=set()
    for r in records:
        fields=tuple(getattr(r,k) for k in ALIASES)
        if fields in seen:continue
        if r.c is None and r.signature is None and r.faulty_signature is None and r.m is None and r.faulty_plaintext is None:
            if any(all(getattr(r,k) is None or getattr(r,k)==getattr(x,k) for k in ALIASES) for x in complete):continue
        seen.add(fields);kept.append(r)
    return kept


def bytes_from_int(num: int, fixed_length: Optional[int] = None) -> bytes:
    if num < 0:
        return b""
    length = fixed_length if fixed_length is not None else max(1, (num.bit_length()+7)//8)
    if length < (num.bit_length()+7)//8:
        return b""
    return num.to_bytes(length, "big")


def mgf1(seed:bytes, length:int, algorithm:str) -> bytes:
    """RSA-OAEP mask generation function MGF1 (RFC 8017)."""
    hlen=hashlib.new(algorithm).digest_size
    return b"".join(hashlib.new(algorithm,seed+i.to_bytes(4,"big")).digest()
                    for i in range((length+hlen-1)//hlen))[:length]


def rsa_unpad_pkcs1_v15(encoded:bytes) -> Optional[bytes]:
    """Strip valid PKCS#1 v1.5 encryption padding. Reject nonconforming bytes."""
    if len(encoded)<11 or encoded[:2]!=b"\x00\x02":
        return None
    pos=encoded.find(b"\x00",2)
    if pos<10 or not all(encoded[2:pos]):
        return None
    return encoded[pos+1:]


def rsa_unpad_oaep(encoded:bytes, algorithm:str="sha256", label:bytes=b"") -> Optional[bytes]:
    """OAEP decode after raw RSA private-key operation; supports MGF1 same hash."""
    try:
        hlen=hashlib.new(algorithm).digest_size
        if len(encoded)<2*hlen+2 or encoded[0]!=0:
            return None
        masked_seed=encoded[1:1+hlen]
        masked_db=encoded[1+hlen:]
        seed_mask=mgf1(masked_db,hlen,algorithm)
        seed=bytes(a^b for a,b in zip(masked_seed,seed_mask))
        db_mask=mgf1(seed,len(masked_db),algorithm)
        db=bytes(a^b for a,b in zip(masked_db,db_mask))
        if db[:hlen]!=hashlib.new(algorithm,label).digest():
            return None
        padding=db[hlen:]
        i=padding.find(b"\x01")
        if i<0 or any(padding[:i]):
            return None
        return padding[i+1:]
    except (ValueError,TypeError):
        return None


def decoded_summary(num: int, flag_regex: re.Pattern[bytes] = FLAG_PATTERN) -> dict[str,Any]:
    b = bytes_from_int(num)
    result: dict[str,Any] = {"hex": b.hex(), "length_bytes": len(b)}
    matches = [m.group(0).decode("ascii", "replace") for m in flag_regex.finditer(b)]
    if matches:
        result["flags"] = matches
    try:
        value = b.decode("utf-8")
        if len(value) <= 1000 and (sum(ch.isprintable() or ch in "\r\n\t" for ch in value) / max(1,len(value))) >= 0.75:
            result["text"] = value
    except UnicodeDecodeError:
        pass
    if "text" not in result and len(b) <= 120:
        result["repr"] = repr(b)
    return result

# --- Number theory: pure Python, no optional package required -----------------

def xgcd(a: int, b: int) -> tuple[int,int,int]:
    """Return gcd, x, y such that a*x+b*y=gcd."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q*r
        old_s, s = s, old_s - q*s
        old_t, t = t, old_t - q*t
    return old_r, old_s, old_t


def modinv(a: int, m: int) -> int:
    return pow(a, -1, m)


def nth_root(n: int, k: int) -> tuple[int,bool]:
    """Exact integer k-th root, avoiding floats for 10,000+ bit values."""
    if n < 0 or k < 1:
        raise ValueError("Expected n>=0, k>=1")
    if n < 2 or k == 1:
        return n, True
    if sympy is not None:
        root, exact = sympy.integer_nthroot(n, k)
        return int(root), bool(exact)
    # Newton iteration; exact even on massive integers.
    x = 1 << ((n.bit_length()+k-1)//k)
    while True:
        y = ((k-1)*x + n//pow(x,k-1))//k
        if y >= x:
            break
        x = y
    while pow(x+1,k) <= n:
        x += 1
    while pow(x,k) > n:
        x -= 1
    return x, pow(x,k)==n


def crt_equations(congruences: list[tuple[int,int]]) -> Optional[tuple[int,int]]:
    """Generalized CRT: compatible moduli need not be coprime."""
    x, N = 0, 1
    for a, n in congruences:
        if n <= 0:
            return None
        g, u, _ = xgcd(N, n)
        diff = a-x
        if diff % g:
            return None
        n_g = n//g
        k = ((diff//g)*u) % n_g
        x += N*k
        N *= n_g
        x %= N
    return x, N


def is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    if sympy is not None:
        return bool(sympy.isprime(n))
    for prime in (2,3,5,7,11,13,17,19,23,29,31,37):
        if n == prime:
            return True
        if n % prime == 0:
            return False
    d, s = n-1, 0
    while not d & 1:
        d //= 2; s += 1
    bases = (2,325,9375,28178,450775,9780504,1795265022) if n<2**64 else (2,3,5,7,11,13,17,19,23,29,31,37,41)
    for a in bases:
        a %= n
        if a < 2:
            continue
        x = pow(a, d, n)
        if x in (1, n-1):
            continue
        for _ in range(s-1):
            x = x*x%n
            if x == n-1:
                break
        else:
            return False
    return True


def factors_from_phi(n: int, phi: int) -> Optional[tuple[int,int]]:
    """If n=pq and phi=(p-1)(q-1), solve t^2-(n-phi+1)t+n."""
    if n < 4 or phi < 1 or phi >= n:
        return None
    s = n-phi+1
    delta = s*s-4*n
    if delta < 0:
        return None
    t = math.isqrt(delta)
    if t*t != delta or (s+t)%2:
        return None
    p, q = (s-t)//2, (s+t)//2
    if p > 1 and q > 1 and p*q == n:
        return p,q
    return None


def factors_from_sum(n: int, sum_pq: int) -> Optional[tuple[int,int]]:
    discriminant = sum_pq*sum_pq-4*n
    if discriminant < 0:
        return None
    t = math.isqrt(discriminant)
    if t*t != discriminant or (sum_pq+t)%2:
        return None
    p, q = (sum_pq-t)//2, (sum_pq+t)//2
    return (p,q) if p>1 and q>1 and p*q==n else None


def fermat_factor(n: int, max_steps: int) -> Optional[tuple[int,int]]:
    if n < 4:
        return None
    if n % 2 == 0:
        return 2, n//2
    a = math.isqrt(n)
    if a*a < n:
        a += 1
    for _ in range(max_steps+1):
        b2 = a*a-n
        b = math.isqrt(b2)
        if b*b == b2:
            p, q = a-b, a+b
            if p>1 and q>1 and p*q==n:
                return p,q
        a += 1
    return None


def primes_up_to(limit: int) -> list[int]:
    if limit < 2:
        return []
    sieve = bytearray(b"\x01") * (limit+1)
    sieve[:2] = b"\x00\x00"
    for k in range(2,math.isqrt(limit)+1):
        if sieve[k]:
            sieve[k*k::k] = b"\x00" * (((limit-k*k)//k)+1)
    return [i for i in range(2,limit+1) if sieve[i]]


def pollard_pm1(n: int, bound: int) -> Optional[int]:
    if n%2 == 0:
        return 2
    if n<3 or bound<2:
        return None
    primes = primes_up_to(bound)
    for a in (2,3,5):
        x = a
        for p in primes:
            pk = p
            while pk*p <= bound:
                pk *= p
            x = pow(x,pk,n)
            if p % 31 == 1:
                d = math.gcd(x-1,n)
                if 1<d<n:
                    return d
        d=math.gcd(x-1,n)
        if 1<d<n:
            return d
    return None


def pollard_rho(n: int, max_steps: int = 30000) -> Optional[int]:
    if n%2 == 0:
        return 2
    if n%3 == 0:
        return 3
    rng = random.Random((n & ((1<<64)-1)) ^ (n.bit_length()<<7))
    # Reproducible, bounded Brent-cycle rho.
    spent = 0
    while spent < max_steps:
        y,c = rng.randrange(1,n),rng.randrange(1,n)
        m, g, r, q = 64,1,1,1
        x, ys = y, y
        while g==1 and spent < max_steps:
            x=y
            for _ in range(r):
                y = (y*y+c)%n
                spent += 1
                if spent>=max_steps:
                    break
            k=0
            while k<r and g==1 and spent<max_steps:
                ys=y
                for _ in range(min(m,r-k)):
                    y=(y*y+c)%n
                    q=(q*abs(x-y))%n
                    spent += 1
                    if spent>=max_steps:
                        break
                g=math.gcd(q,n)
                k += m
            r *= 2
        if g==n:
            while spent<max_steps:
                ys=(ys*ys+c)%n
                g=math.gcd(abs(x-ys),n)
                spent += 1
                if g>1:
                    break
        if 1<g<n:
            return g
    return None


def factor_with_ed(n: int, e: int, d: int, attempts: int = 60) -> Optional[tuple[int,int]]:
    """Recover factors when e*d-1 is a known multiple of lambda(n)."""
    if n%2==0:
        return 2,n//2
    k=e*d-1
    if k<=0 or k%2:
        return None
    s=0
    while k%2==0:
        k//=2; s+=1
    rng=random.Random(2026)
    for _ in range(attempts):
        a=rng.randrange(2,n-1)
        g=math.gcd(a,n)
        if 1<g<n:
            return g,n//g
        x=pow(a,k,n)
        if x in (1,n-1):
            continue
        for __ in range(s):
            y=(x*x)%n
            if y==1 and x!=1 and x!=n-1:
                p=math.gcd(x-1,n)
                if 1<p<n:
                    return p,n//p
            x=y
            if x==n-1:
                break
    return None


def factor_with_dp(n: int,e: int,dp: int,attempts: int=48) -> Optional[tuple[int,int]]:
    """Leak of d modulo (p-1): gcd(a^(e*dp-1)-1,n) may reveal p."""
    power=e*dp-1
    if power <= 0:
        return None
    rng = random.Random(143)
    for _ in range(attempts):
        a=rng.randrange(2,n-1)
        d=math.gcd(pow(a,power,n)-1,n)
        if 1<d<n:
            return d,n//d
    return None


def wiener_attack(e: int, n: int) -> Optional[tuple[int,int,int]]:
    """Wiener's continued-fraction candidates k/d; return (p,q,d) if verified."""
    if e <= 1 or n <= 4:
        return None
    a,b=e,n
    h_prev,h=0,1
    k_prev,k=1,0
    while b:
        quotient=a//b
        h_prev,h = h,quotient*h+h_prev
        k_prev,k = k,quotient*k+k_prev
        # k is the denominator candidate for the private exponent d
        num, private_d=h,k
        if num and private_d and (e*private_d-1)%num==0:
            phi=(e*private_d-1)//num
            pq=factors_from_phi(n,phi)
            if pq and (e*private_d)%phi==1:
                return *pq, private_d
        a,b=b,a%b
    return None


@dataclass
class Config:
    profile: str = "balanced"
    max_fermat: int = 25000
    max_root_k: int = 5000
    max_rho: int = 30000
    pm1_bound: int = 2000
    sympy_limit: int = 2000
    sympy_max_bits: int = 180
    sympy_timeout: int = 20
    broadcast_max_e: int = 8
    max_broadcast_combinations: int = 500
    max_unknown_bits: int = 16
    verbose: bool = False


def factor_pair(n:int, cfg:Config, trace:Optional[list[str]]=None) -> tuple[Optional[tuple[int,int]],str]:
    """Try targeted finite strategies. Never run an unbounded general factorizer."""
    def log(msg):
        if trace is not None:trace.append(f"Factorization {n.bit_length()} bits: {msg}")
    if n<=3:
        return None,"none"
    for p in (2,3,5,7,11,13,17,19,23,29,31,37,41,43,47,53,59,61,67,71,73):
        if n%p==0 and n!=p:
            return (p,n//p),"small-prime division"
    log(f"Fermat (max {cfg.max_fermat} iterations)")
    pq=fermat_factor(n,cfg.max_fermat)
    if pq:
        return pq,"Fermat factorization"
    log(f"Pollard p-1 (bound {cfg.pm1_bound})")
    p=pollard_pm1(n,cfg.pm1_bound)
    if p:
        return (p,n//p),"Pollard p−1"
    log(f"Pollard rho (max {cfg.max_rho} steps)")
    p=pollard_rho(n,cfg.max_rho)
    if p:
        return (p,n//p),"Pollard rho"
    if sympy is not None and n.bit_length()<=cfg.sympy_max_bits:
        try:
            # ~80-bit semiprimes can need ~10^6 rho trials: a small
            # factorint limit prematurely returns {n:1}, even when an
            # ordinary CTF puzzle is easy. Keep the search capped.
            effective_limit=max(cfg.sympy_limit, 1000000) if n.bit_length()<=88 else cfg.sympy_limit
            log(f"SymPy factorint (limit {effective_limit})")
            # Separate Python worker so a hard wall-clock limit is possible.
            # Input is decimal JSON, not executable Python supplied by the challenge.
            worker="import json,sys,sympy; n,limit=json.load(sys.stdin); print(json.dumps([str(x) for x in sympy.factorint(int(n),limit=limit)]))"
            job=subprocess.run([sys.executable,"-c",worker],input=json.dumps([str(n),effective_limit]),text=True,capture_output=True,timeout=cfg.sympy_timeout,check=True)
            ff=json.loads(job.stdout)
            for factor in ff:
                factor=int(factor)
                if 1<factor<n and n%factor==0:
                    return (factor,n//factor),"bounded SymPy factorint"
        except subprocess.TimeoutExpired:
            log(f"SymPy timed out after {cfg.sympy_timeout} seconds")
        except Exception as err:
            log(f"SymPy error: {type(err).__name__}")
    else:
        log(f"SymPy skipped (unavailable or exceeds {cfg.sympy_max_bits}-bit limit)")
    log("No factor found within configured limits")
    return None,"not factored within configured limits"


def prime_power_lambda(p:int,a:int)->int:
    return 2**(a-2) if p==2 and a>=3 else p**(a-1)*(p-1)


def complete_factorization(parts:list[int], cfg:Config, trace:list[str]) -> Optional[list[int]]:
    todo=list(parts); primes=[]; attempts=0
    while todo:
        x=todo.pop()
        if is_probable_prime(x):primes.append(x);continue
        if attempts>=8:return None
        attempts+=1
        pair,_=factor_pair(x,cfg,trace)
        if not pair or min(pair)<=1 or math.prod(pair)!=x:return None
        todo.extend(pair)
    return primes


@dataclass
class Discovery:
    attack: str
    sources: list[str]
    message: Optional[int] = None
    n: Optional[int] = None
    e: Optional[int] = None
    d: Optional[int] = None
    p: Optional[int] = None
    q: Optional[int] = None
    details: str = ""
    answer: Optional[int] = None
    answer_kind: str = ""

    def as_dict(self) -> dict[str,Any]:
        result: dict[str,Any] = {"attack":self.attack,"sources":self.sources,"details":self.details}
        for key in ("message","n","e","d","p","q"):
            val=getattr(self,key)
            if val is not None:
                result[key]=str(val)  # JSON-safe even for huge integers
        if self.answer is not None:
            result["answer"] = str(self.answer)
            result["answer_kind"] = self.answer_kind
            result["flag"] = str(self.answer)
        if self.message is not None:
            result.update(decoded_summary(self.message))
        return result


# --- Related-message attack for known M2 = a*M1+b (mod n) -------------------

def poly_reduce(coeffs: list[int], n:int) -> list[int]:
    result=[v%n for v in coeffs]
    while len(result)>1 and result[-1]==0:
        result.pop()
    return result


def poly_remainder(f:list[int],g:list[int],n:int) -> list[int]:
    f=poly_reduce(f,n);g=poly_reduce(g,n)
    if len(g)==1 and g[0]==0:
        raise ZeroDivisionError('polynomial zero divisor')
    # A leading coefficient must be a unit modulo n; this is why arbitrary
    # composite-modulus polynomial gcd is more subtle than a field gcd.
    inv=pow(g[-1],-1,n)
    while len(f)>=len(g) and f != [0]:
        offset=len(f)-len(g)
        factor=f[-1]*inv%n
        for j,c in enumerate(g):
            f[offset+j]=(f[offset+j]-factor*c)%n
        f=poly_reduce(f,n)
    return f


def poly_gcd_mod(f:list[int],g:list[int],n:int) -> list[int]:
    f=poly_reduce(f,n);g=poly_reduce(g,n)
    while g != [0]:
        f,g=g,poly_remainder(f,g,n)
    inv=pow(f[-1],-1,n)
    return poly_reduce([(a*inv)%n for a in f],n)


def franklin_reiter(n:int,e:int,c1:int,c2:int,a:int,b:int) -> Optional[int]:
    """Recover M1 if C1=M1^e, C2=(a*M1+b)^e mod n.

    Uses Euclidean polynomial gcd over Z/nZ when divisions are defined.
    This is NOT general Coppersmith lattice reduction.
    """
    if n<=1 or e<2 or e>20:
        return None
    f1=[(-c1)%n]+[0]*(e-1)+[1]
    f2=[(math.comb(e,i)*pow(a,i,n)*pow(b,e-i,n))%n for i in range(e+1)]
    f2[0]=(f2[0]-c2)%n
    try:
        g=poly_gcd_mod(f1,f2,n)
        if len(g)==2:
            result=(-g[0]*pow(g[1],-1,n))%n
            if pow(result,e,n)==c1%n and pow(a*result+b,e,n)==c2%n:
                return result
    except (ValueError,ZeroDivisionError):
        pass
    return None


class AutoSolver:
    def __init__(self, records:list[RSARecord], cfg:Config):
        self.records=records
        self.cfg=cfg
        self.discoveries:list[Discovery]=[]
        self.seen:set[tuple[str,tuple[str,...],Optional[int],Optional[int]]]=set()
        self.primes_by_modulus:dict[int,tuple[int,int]]={}
        self.errors:list[str]=[]
        self.trace:list[str]=[]

    def add(self, attack:str, recs:list[RSARecord], message:Optional[int]=None,
            details:str="", n:Optional[int]=None,e:Optional[int]=None,
            d:Optional[int]=None,p:Optional[int]=None,q:Optional[int]=None,
            answer:Optional[int]=None,answer_kind:str=""):
        names=[x.name for x in recs]
        key=(attack,tuple(names),message,answer)
        if key in self.seen:
            return
        self.seen.add(key)
        self.discoveries.append(Discovery(attack,names,message,n,e,d,p,q,details,answer,answer_kind))

    def register_factors(self, rec:RSARecord, pq:tuple[int,int], method:str):
        p,q=map(int,pq)
        if p<=1 or q<=1 or p*q!=rec.n:
            return False
        if not (is_probable_prime(p) and is_probable_prime(q)):
            return False
        rec.p,rec.q=p,q
        self.primes_by_modulus[rec.n]=(p,q)
        self.add(method,[rec],n=rec.n,e=rec.e,p=p,q=q,
                 details="Recovered prime factors of RSA modulus")
        return True

    def derive_keys(self,rec:RSARecord):
        if rec.n is None and rec.p and rec.q:
            rec.n=rec.p*rec.q
        if rec.n is None:
            return
        n=rec.n
        if rec.p and n%rec.p==0:
            rec.q=n//rec.p
        if rec.q and n%rec.q==0:
            rec.p=n//rec.q
        if rec.p and rec.q and rec.p*rec.q==n:
            if not is_probable_prime(rec.p) or not is_probable_prime(rec.q):
                self.errors.append(f"{rec.name}: supplied p,q are not two primes; skipping phi formula")
                return
            rec.phi = rec.phi if rec.phi is not None else ((rec.p-1)*(rec.q-1) if rec.p!=rec.q else rec.p*(rec.p-1))
            rec.lam = rec.lam if rec.lam is not None else (math.lcm(rec.p-1,rec.q-1) if rec.p!=rec.q else rec.p*(rec.p-1))
            self.primes_by_modulus[n]=(rec.p,rec.q)
        if rec.phi is not None and not (rec.p and rec.q):
            pq=factors_from_phi(n,rec.phi)
            if pq and self.register_factors(rec,pq,"Known phi(n) -> quadratic factors"):
                self.derive_keys(rec)
                return
        if rec.prime_sum is not None and not (rec.p and rec.q):
            pq=factors_from_sum(n,rec.prime_sum)
            if pq and self.register_factors(rec,pq,"Known p+q -> quadratic factors"):
                self.derive_keys(rec)
                return
        if rec.prime_diff is not None and not (rec.p and rec.q):
            t=abs(rec.prime_diff)
            s=math.isqrt(t*t+4*n)
            pq=factors_from_sum(n,s)
            if pq and self.register_factors(rec,pq,"Known |p-q| -> quadratic factors"):
                self.derive_keys(rec)
                return
        if rec.d is None and rec.e is not None:
            mod=rec.phi if rec.phi is not None else rec.lam
            if mod and math.gcd(rec.e,mod)==1:
                rec.d=modinv(rec.e,mod)
                self.add("Private exponent from e and phi/lambda",[rec],n=n,e=rec.e,d=rec.d,
                         p=rec.p,q=rec.q)
        if rec.e is None and rec.d is not None:
            mod=rec.phi if rec.phi is not None else rec.lam
            if mod and math.gcd(rec.d,mod)==1:
                rec.e=modinv(rec.d,mod)
        if rec.p and rec.q and rec.d is not None:
            rec.dp=rec.dp if rec.dp is not None else rec.d%(rec.p-1)
            rec.dq=rec.dq if rec.dq is not None else rec.d%(rec.q-1)
            if rec.p != rec.q:
                rec.qinv=rec.qinv if rec.qinv is not None else pow(rec.q,-1,rec.p)

    def inspect_padding(self, rec:RSARecord, number:int):
        if rec.n is None:
            return
        k=(rec.n.bit_length()+7)//8
        block=bytes_from_int(number,k)
        candidate=rsa_unpad_pkcs1_v15(block)
        if candidate is not None:
            self.add("RSA PKCS#1 v1.5 padding removal",[rec],
                     message=int.from_bytes(candidate,"big"),n=rec.n,e=rec.e,d=rec.d,
                     details="Decrypted an RSAES-PKCS1-v1_5 encoded block")
        for algorithm in ("sha1","sha224","sha256","sha384","sha512"):
            candidate=rsa_unpad_oaep(block,algorithm)
            if candidate is not None:
                self.add(f"RSA OAEP padding removal ({algorithm})",[rec],
                         message=int.from_bytes(candidate,"big"),n=rec.n,e=rec.e,d=rec.d,
                         details="Decrypted an RSAES-OAEP encoded block")
                break

    def direct_operations(self, rec:RSARecord):
        if rec.c is not None and rec.n is not None and rec.d is not None:
            m=pow(rec.c,rec.d,rec.n)
            if rec.e is None or pow(m,rec.e,rec.n)==rec.c%rec.n:
                self.add("RSA private-key decryption",[rec],message=m,n=rec.n,e=rec.e,d=rec.d,
                         p=rec.p,q=rec.q)
                self.inspect_padding(rec,m)
            else:
                self.errors.append(f"{rec.name}: private exponent did not reproduce ciphertext")
        if rec.c is not None and rec.n and rec.p and rec.q and rec.dp is not None and rec.dq is not None:
            # Garner's CRT recombination, valid when p,q distinct primes.
            if rec.p == rec.q:
                return
            mp=0 if rec.c%rec.p==0 else pow(rec.c,rec.dp,rec.p)
            mq=0 if rec.c%rec.q==0 else pow(rec.c,rec.dq,rec.q)
            h=((mp-mq)*pow(rec.q,-1,rec.p))%rec.p
            m=(mq+h*rec.q)%rec.n
            # Verify with public exponent if known; CRT dp,dq could be unrelated.
            if rec.e is None or pow(m,rec.e,rec.n)==rec.c%rec.n:
                self.add("RSA CRT private-key decryption",[rec],message=m,n=rec.n,e=rec.e,
                         d=rec.d,p=rec.p,q=rec.q)
                self.inspect_padding(rec,m)
        if rec.signed_message is not None and rec.n and rec.d is not None and rec.signature is None and rec.faulty_signature is None and rec.c is None:
            sig=pow(rec.signed_message,rec.d,rec.n)
            if rec.e is None or pow(sig,rec.e,rec.n)==rec.signed_message%rec.n:
                self.add("Textbook RSA signature",[rec],n=rec.n,e=rec.e,d=rec.d,answer=sig,answer_kind="signature")
        if rec.m is not None:
            if rec.n and rec.e:
                c=pow(rec.m,rec.e,rec.n)
                self.add("Known plaintext / RSA encryption",[rec],message=rec.m,n=rec.n,e=rec.e,
                         details=f"Encrypting this plaintext yields ciphertext {c}",
                         answer=c if rec.c is None and rec.signed_message is None else None,answer_kind="ciphertext")
            else:
                self.add("Supplied plaintext",[rec],message=rec.m)

    def integer_root_attacks(self,rec:RSARecord):
        if rec.c is None or rec.e is None or rec.n is None:
            return
        if rec.c < 0 or rec.n <= 1 or rec.e < 2 or rec.e > 32:
            return
        if rec.c >= rec.n:
            # RSA ciphertexts are residues modulo n; normalize if represented unusually.
            c=rec.c%rec.n
        else:
            c=rec.c
        root,exact=nth_root(c,rec.e)
        if exact and root<rec.n and pow(root,rec.e,rec.n)==c:
            self.add("Small e / exact integer-root attack",[rec],message=root,n=rec.n,e=rec.e)
            return
        # When M^e = c + k*n and k is small, trial k is reasonable.
        if rec.e > 7 or self.cfg.max_root_k <= 0:
            return
        for k in range(1,self.cfg.max_root_k+1):
            candidate = c+k*rec.n
            root, exact=nth_root(candidate,rec.e)
            if exact and root < rec.n:
                self.add("Low-exponent c+k*n exact-root attack",[rec],message=root,n=rec.n,e=rec.e,
                         details=f"Found k={k} such that M^e=c+k*n")
                return

    def extra_single(self, rec:RSARecord):
        if not rec.n or not rec.e or rec.n<=1 or rec.e<=0:return
        n,e=rec.n,rec.e
        # A non-unit ciphertext itself can leak a factor.
        if rec.c is not None:
            g=math.gcd(rec.c,n)
            if 1<g<n:self.register_factors(rec,(g,n//g),"Ciphertext GCD factor leak")
        # Bellcore/Lenstra: require an actual faulty CRT output and the
        # corresponding valid output or RSA message representative.
        tests=[]
        if rec.signature is not None and rec.signed_message is not None:
            ok=0<=rec.signature<n and pow(rec.signature,e,n)==rec.signed_message%n
            self.trace.append(f"{rec.name}: raw signature representative verification: {'matches' if ok else 'does not match'} (not PSS validation)")
        if rec.faulty_signature is not None:
            if rec.signature is not None:tests.append((rec.faulty_signature-rec.signature,"CRT fault: correct/faulty signature"))
            if rec.signed_message is not None:tests.append((pow(rec.faulty_signature,e,n)-rec.signed_message,"CRT fault: faulty signature/encoded message"))
        if rec.faulty_plaintext is not None and rec.c is not None:
            tests.append((pow(rec.faulty_plaintext,e,n)-rec.c,"CRT fault: faulty decryption"))
        for value,label in tests:
            g=math.gcd(value,n)
            if 1<g<n:self.register_factors(rec,(g,n//g),label)
        # Known high bits and a small unknown suffix. Exact search is capped.
        if rec.prefix_int is not None and rec.unknown_bits is not None and rec.c is not None:
            bits=rec.unknown_bits
            if 0<=bits<=self.cfg.max_unknown_bits and rec.prefix_int>=0:
                base=rec.prefix_int<<bits
                for suffix in range(1<<bits):
                    m=base+suffix
                    if m>=n:break
                    if pow(m,e,n)==rec.c%n:
                        self.add("Known prefix / bounded unknown-bit search",[rec],message=m,n=n,e=e)
                        break
            else:self.errors.append(f"{rec.name}: unknown bits exceed configured cap ({self.cfg.max_unknown_bits})")

    def special_single(self,rec:RSARecord):
        if not rec.n or not rec.e:
            return
        if rec.d is None and rec.p is None and rec.q is None:
            w=wiener_attack(rec.e,rec.n)
            if w:
                p,q,d=w
                if self.register_factors(rec,(p,q),"Wiener continued-fraction attack"):
                    rec.d=d
        if rec.p is None and rec.d is not None:
            pq=factor_with_ed(rec.n,rec.e,rec.d)
            if pq:
                self.register_factors(rec,pq,"Factors recovered from e*d−1")
        if rec.p is None and rec.dp is not None:
            pq=factor_with_dp(rec.n,rec.e,rec.dp)
            if pq:
                self.register_factors(rec,pq,"Partial CRT private-exponent leak (dp)")
        if rec.p is None and rec.dq is not None:
            pq=factor_with_dp(rec.n,rec.e,rec.dq)
            if pq:
                self.register_factors(rec,pq,"Partial CRT private-exponent leak (dq)")

    def shared_prime(self):
        # O(records^2); for massive collections use a batch-GCD product tree instead.
        known=[rec for rec in self.records if rec.n is not None and rec.n>2]
        for a,b in itertools.combinations(known,2):
            if a.n==b.n:
                continue
            p=math.gcd(a.n,b.n)
            if 1<p<min(a.n,b.n):
                for rec in (a,b):
                    if rec.p is None:
                        self.register_factors(rec,(p,rec.n//p),"Shared-prime / GCD attack")

    def related_message(self):
        groups:dict[tuple[int,int],list[RSARecord]]={}
        for r in self.records:
            if r.n is not None and r.e is not None and r.c is not None:
                groups.setdefault((r.n,r.e),[]).append(r)
        for (n,e),rr in groups.items():
            for first,second in itertools.combinations(rr,2):
                a=first.affine_a if first.affine_a is not None else second.affine_a
                b=first.affine_b if first.affine_b is not None else second.affine_b
                if a is None and b is None:
                    continue
                a=1 if a is None else a
                b=0 if b is None else b
                m=franklin_reiter(n,e,first.c,second.c,a,b)
                if m is not None:
                    self.add("Franklin-Reiter related-message attack",[first,second],message=m,n=n,e=e,
                             details=f"Recovered first plaintext; second M2=({a})*M1+({b}) mod n")
                    self.add("Franklin-Reiter related-message attack (related plaintext)",[first,second],
                             message=(a*m+b)%n,n=n,e=e)

    def common_modulus(self):
        groups:dict[int,list[RSARecord]]={}
        for r in self.records:
            if r.n is not None and r.e is not None and r.c is not None:
                groups.setdefault(r.n,[]).append(r)
        for n,rr in groups.items():
            for a,b in itertools.combinations(rr,2):
                if a.e==b.e:
                    continue
                g, alpha, beta=xgcd(a.e,b.e)
                if g<1:
                    continue
                try:
                    value=(pow(a.c,alpha,n)*pow(b.c,beta,n))%n
                except ValueError: # Negative power requires modular inverse.
                    continue
                m,exact=nth_root(value,g) if g<=32 else (None,False)
                if g==1:
                    m=value;exact=True
                if exact and m is not None and pow(m,a.e,n)==a.c%n and pow(m,b.e,n)==b.c%n:
                    self.add("Common modulus / Bezout exponent attack",[a,b],message=m,n=n,
                             details=f"gcd(e1,e2)={g}; coefficients {alpha}, {beta}")

    def broadcast(self):
        groups:dict[int,list[RSARecord]]={}
        for r in self.records:
            if r.n and r.e and r.c is not None:
                groups.setdefault(r.e,[]).append(r)
        for e,rr in groups.items():
            if e<2 or e>self.cfg.broadcast_max_e or len(rr)<e:
                continue
            attempted=0
            for subset in itertools.combinations(rr,e):
                if attempted>=self.cfg.max_broadcast_combinations:
                    break
                attempted+=1
                if len({x.n for x in subset})!=len(subset):
                    continue
                if any(math.gcd(a.n,b.n)!=1 for a,b in itertools.combinations(subset,2)):
                    continue
                result=crt_equations([(r.c%r.n,r.n) for r in subset])
                if result is None:
                    continue
                x,N=result
                m,exact=nth_root(x,e)
                if exact and all(m<r.n and pow(m,e,r.n)==r.c%r.n for r in subset):
                    self.add("Hastad broadcast / Chinese Remainder Theorem",list(subset),
                             message=m,e=e,details=f"CRT reconstructed M^{e} as {x} modulo {short_num(N)}")
                    break

    def solve(self):
        # 1: Information supplied directly: cheapest decryptions.
        for rec in self.records:
            if rec.n is not None and rec.n<=1 or rec.e is not None and rec.e<=0 or rec.d is not None and rec.d<=0:
                self.errors.append(f"{rec.name}: invalid RSA integer parameters")
                continue
            self.extra_single(rec)
            self.derive_keys(rec)
            self.direct_operations(rec)
            self.integer_root_attacks(rec)
            self.trace.append(f"{rec.name}: integer roots {'attempted' if rec.e and 2<=rec.e<=32 and rec.n and rec.c is not None else 'skipped (requires c,n and 2<=e<=32)'}")
        # 2: Cross-key weaknesses can reveal p or plaintext.
        self.shared_prime()
        self.common_modulus()
        self.related_message()
        self.broadcast()
        self.trace.append(f"Cross-record attacks checked across {len(self.records)} records (matching keys/exponents/relations required)")
        # 3: Private-key attacks (Wiener, leaked CRT exponent).
        for rec in self.records:
            self.special_single(rec)
            self.trace.append(f"{rec.name}: Wiener / key-leak checks completed if parameters available")
        # 4: Focus factorization on records still missing a decryptable message.
        for rec in self.records:
            if not rec.n or rec.p or rec.q or rec.d or rec.phi:
                continue
            # Skip factoring when some attack already recovered that record's plaintext.
            has_message=any(rec.name in result.sources and result.message is not None
                            for result in self.discoveries)
            if has_message or (rec.c is None and (rec.e is not None or rec.m is not None or rec.signed_message is not None)):
                continue
            pq,method=factor_pair(rec.n,self.cfg,self.trace)
            if pq:
                if not self.register_factors(rec,pq,method):
                    # Multi-prime: split composite factors recursively, under the same bounds.
                    factors=complete_factorization(list(pq),self.cfg,self.trace)
                    if factors and math.prod(factors)==rec.n:
                        counts=Counter(factors)
                        rec.phi=math.prod(p**(a-1)*(p-1) for p,a in counts.items())
                        rec.lam=math.lcm(*(prime_power_lambda(p,a) for p,a in counts.items()))
                        self.add("Complete multi-prime factorization",[rec],n=rec.n,e=rec.e,details=f"Prime factors: {factors}")
                        self.derive_keys(rec)
        # 5: Propagate found factors to other ciphertexts using the same n.
        for rec in self.records:
            if rec.n in self.primes_by_modulus and not (rec.p and rec.q):
                rec.p,rec.q=self.primes_by_modulus[rec.n]
            self.derive_keys(rec)
            self.direct_operations(rec)
            self.non_coprime_roots(rec)
            # Standalone number-theory exercises: infer the most specific
            # requested operation from the fields, not the filename.
            if rec.c is None and rec.m is None and rec.signed_message is None and rec.signature is None and rec.faulty_signature is None:
                if rec.e is not None and rec.d is not None and (rec.phi is not None or rec.lam is not None):
                    for result in self.discoveries:
                        if result.attack == "Private exponent from e and phi/lambda" and rec.name in result.sources and result.d == rec.d:
                            result.answer=rec.d; result.answer_kind="private exponent"
                elif rec.e is None and rec.p and rec.q and rec.phi is not None:
                    factor_result=next((r for r in self.discoveries if rec.name in r.sources and r.p and r.q and r.details=="Recovered prime factors of RSA modulus"),None)
                    if factor_result is not None:
                        factor_result.answer=min(rec.p,rec.q); factor_result.answer_kind="smaller prime factor"
                    else:
                        self.add("Euler totient",[rec],n=rec.n,p=rec.p,q=rec.q,answer=rec.phi,answer_kind="Euler totient")
        return self.discoveries

    def non_coprime_roots(self, rec:RSARecord):
        """Ambiguous RSA when e has no inverse: enumerate bounded modular roots."""
        if sympy is None or not rec.p or not rec.q or rec.p==rec.q or not rec.e or rec.c is None or not rec.n or rec.p*rec.q!=rec.n:return
        p,q,e=rec.p,rec.q,rec.e
        if math.gcd(e,(p-1)*(q-1))==1:return
        if e>16 or (e!=2 and max(p.bit_length(),q.bit_length())>32):
            self.trace.append(f"{rec.name}: non-coprime roots skipped (bounded to e<=16, primes <=32 bits except squares)")
            return
        try:
            roots=[sympy.nthroot_mod(rec.c%r,e,r,all_roots=True) for r in (p,q)]
            if len(roots[0])*len(roots[1])>256:return
            for a,b in itertools.product(*roots):
                m,_=crt_equations([(int(a),p),(int(b),q)])
                if pow(m,e,rec.n)==rec.c%rec.n:
                    self.add("Non-coprime exponent: candidate (not unique)",[rec],message=m,n=rec.n,e=e,details="All enumerated roots are candidates; flag format may distinguish them")
        except Exception as err:
            self.errors.append(f"{rec.name}: modular roots unavailable: {err}")

# --- Optional teaching helpers for authorized local exercises -----------------
# These are not called by the offline CLI. An oracle is a supplied local function.
def textbook_blinding_recover(n:int,e:int,c:int,decrypt_oracle, r:int=2)->int:
    """Raw-RSA multiplicative property; oracle must return an integer plaintext."""
    if not 1<r<n or math.gcd(r,n)!=1:raise ValueError("r must be invertible")
    blinded=c*pow(r,e,n)%n
    if blinded==c%n:raise ValueError("Choose a different r")
    m=int(decrypt_oracle(blinded))*pow(r,-1,n)%n
    if pow(m,e,n)!=c%n:raise ValueError("Oracle answer failed re-encryption check")
    return m


def parity_oracle_recover(n:int,e:int,c:int,parity_oracle)->int:
    """Local exercise: oracle returns 0 for even, 1 for odd plaintext."""
    if n<=1 or n%2==0:raise ValueError("RSA modulus must be odd")
    low,high=Fraction(0),Fraction(n)
    current=c%n;multiplier=pow(2,e,n)
    for _ in range(n.bit_length()+2):
        current=current*multiplier%n
        bit=parity_oracle(current)
        if bit not in (0,1):raise ValueError("Oracle must return 0 or 1")
        mid=(low+high)/2
        if bit==0:high=mid
        else:low=mid
    for candidate in range(max(0,int(low)-1), min(n,int(high)+3)):
        if pow(candidate,e,n)==c%n:return candidate
    raise ValueError("No exact plaintext; oracle or parameters inconsistent")


def raw_signature_example(n:int,e:int,s:int)->tuple[int,int]:
    """Educational textbook RSA identity; NOT a valid PSS signature generator.
    For any chosen raw signature s, the matching representative is s**e mod n.
    """
    if not 0<=s<n:raise ValueError("signature outside modulus")
    return pow(s,e,n),s


# --- CLI / report -------------------------------------------------------------

def configure(profile: str, namespace: argparse.Namespace) -> Config:
    preset={
        "fast": dict(max_fermat=1000,max_root_k=250,max_rho=3000,pm1_bound=200,sympy_limit=100,sympy_max_bits=128),
        "balanced": dict(max_fermat=25000,max_root_k=2000,max_rho=20000,pm1_bound=2000,sympy_limit=2000,sympy_max_bits=160),
        "deep": dict(max_fermat=200000,max_root_k=30000,max_rho=250000,pm1_bound=15000,sympy_limit=20000,sympy_max_bits=220),
    }
    cfg=Config(profile=profile, **preset[profile], verbose=namespace.verbose)
    for key in ("max_fermat","max_root_k","max_rho","pm1_bound","sympy_limit","sympy_max_bits","broadcast_max_e","sympy_timeout"):
        val=getattr(namespace,key,None)
        if val is not None:
            setattr(cfg,key,val)
    return cfg


def parse_map(values:list[str]) -> dict[str,str]:
    mapping:dict[str,str]={}
    for pair in values:
        if "=" not in pair:
            raise ValueError(f"--map expects incoming_name=known_name, got {pair!r}")
        key,val=pair.split("=",1)
        key=key.strip().lower(); val=val.strip().lower()
        if val not in ALIASES:
            raise ValueError(f"Unknown canonical name {val!r}; use {list(ALIASES)}")
        mapping[key]=val
    return mapping


def collect_flag_candidates(solver: AutoSolver, flag_regex: re.Pattern[bytes]) -> list[dict[str, Any]]:
    """Collect submission values, preserving provenance and removing duplicates."""
    found: dict[tuple[str, str], dict[str, Any]] = {}
    def add(value: str, kind: str, res: Discovery):
        key = (kind, value)
        item = found.setdefault(key, {"value": value, "kind": kind, "sources": [], "methods": []})
        for source in res.sources:
            if source not in item["sources"]: item["sources"].append(source)
        if res.attack not in item["methods"]: item["methods"].append(res.attack)
    for res in solver.discoveries:
        if res.answer is not None:
            add(str(res.answer), "numeric answer", res)
        if res.message is None or res.attack in {"Supplied plaintext", "Known plaintext / RSA encryption"}:
            continue
        decoded = decoded_summary(res.message, flag_regex)
        for flag in decoded.get("flags", []):
            add(flag, "flag pattern", res)
        if not decoded.get("flags"):
            text = decoded.get("text")
            if text and all(ch.isprintable() for ch in text):
                add(text, "plaintext candidate", res)
            add(str(res.message), "numeric plaintext candidate", res)
    rank = {"flag pattern": 0, "numeric answer": 1, "plaintext candidate": 2, "numeric plaintext candidate": 3}
    return sorted(found.values(), key=lambda item: rank[item["kind"]])


def print_flag_summary(solver: AutoSolver, flag_regex: re.Pattern[bytes]) -> None:
    print("\n" + "=" * 76)
    print(" FLAG SUMMARY — POSSIBLE SUBMISSION VALUES")
    print("=" * 76)
    candidates = collect_flag_candidates(solver, flag_regex)
    if not candidates:
        print("No flag or answer candidate recovered. Check input and attack diagnostics.")
    for i, item in enumerate(candidates, 1):
        tag = "FLAG" if item["kind"] in {"flag pattern", "numeric answer"} else "FLAG CANDIDATE"
        print(f"[{i}] {tag}: {item['value']}")
        print(f"    Type: {item['kind']} | Method: {', '.join(item['methods'])}")
        print(f"    Source: {', '.join(item['sources'])}")
    if candidates:
        print(f"\n{len(candidates)} distinct candidate entries. Submission validity is not guaranteed.")


def print_report(solver: AutoSolver, elapsed:float, flag_regex:re.Pattern[bytes], verbose:bool):
    print("="*76)
    print(" RSA AUTO SOLVER — RESULTS")
    print("="*76)
    print(f" Records: {len(solver.records)}   Results: {len(solver.discoveries)}   Time: {elapsed:.3f}s")
    if verbose:
        print("\nINPUTS:")
        for rec in solver.records:
            print(f"  [{rec.name}] {rec.describe()}")
    messages=[r for r in solver.discoveries if r.message is not None and r.attack not in {"Supplied plaintext","Known plaintext / RSA encryption"}]
    answered=any(r.answer is not None for r in solver.discoveries)
    text_flags={f for r in messages for f in decoded_summary(r.message,flag_regex).get("flags",[])}
    unique_messages={r.message for r in messages}
    printed=set()
    if not solver.discoveries:
        print("\nNo result within the configured attack/compute limits.")
    for i,res in enumerate(solver.discoveries,1):
        print(f"\n[{i}] {res.attack}")
        print("    Input(s): "+", ".join(res.sources))
        if res.details and (verbose or "CRT" in res.attack):
            print("    Detail: "+short_num(res.details,400))
        for k in ("p","q","d"):
            v=getattr(res,k)
            if v is not None:
                print(f"    {k} = {short_num(v)}")
        if res.answer is not None:
            print(f"    Answer ({res.answer_kind}) = {res.answer}")
            print(f"    >>> FLAG: {res.answer}")
        if res.message is not None:
            b=bytes_from_int(res.message)
            decoded=decoded_summary(res.message,flag_regex)
            print(f"    M (integer) = {short_num(res.message)}")
            print(f"    M (hex)     = {short_num(decoded['hex'],220)}")
            if "text" in decoded:
                print(f"    M (UTF-8)   = {decoded['text']!r}")
            if "repr" in decoded:
                print(f"    M (bytes)   = {decoded['repr']}")
            if res in messages:
                if decoded.get("flags"):
                    for flag in decoded["flags"]:
                        print("    >>> FLAG: "+flag)
                elif not text_flags and res.message not in printed:
                    printed.add(res.message)
                    if len(unique_messages)==1 and "candidate" not in res.attack.lower():
                        print(f"    >>> FLAG: {res.message}")
                    else:
                        print(f"    >>> FLAG candidate (numeric): {res.message}")
    if verbose or (not messages and not answered):
        print("\nATTACK DIAGNOSTICS:")
        for item in dict.fromkeys(solver.trace):print("  - "+item)
    if solver.errors:
        print("\nWarnings:")
        for error in solver.errors:
            print("  - "+error)
    if not messages and not answered:
        print("\nNo plaintext found. This does not mean RSA is breakable or secure;")
        print("it means these offline techniques did not recover the message.")
    print("\nNOTE: Online padding oracles, full lattice attacks and physical")
    print("side channels are not solvable from a static n/e/c alone.")
    print_flag_summary(solver, flag_regex)


def self_test(verbose:bool = False) -> None:
    def run(data:Any, expected:int, attack:Optional[str]=None) -> None:
        records=parse_records(data,"test",{})
        cfg=Config(max_fermat=500,max_root_k=100,max_rho=1000,pm1_bound=100,sympy_max_bits=128)
        solver=AutoSolver(records,cfg)
        sols=solver.solve()
        matches=[r for r in sols if r.message==expected and (attack is None or attack in r.attack)]
        if not matches:
            raise AssertionError(f"Could not find {expected} in {data!r} -> {[(s.attack,s.message) for s in sols]}")
        if verbose:
            print("OK",matches[0].attack,"M=",expected)
    # Normal RSA key generation and decryption
    run({"p":17,"q":11,"e":7,"ciphertext":11},88,"private-key decryption")
    # Recover p,q given phi(n)
    run({"n":187,"phi":160,"e":7,"c":11},88)
    # A 1024-bit RSA modulus where direct cube-root suffices; never factor it.
    M=int.from_bytes(b"CNS{small_exponent}","big")
    big=(1<<1100)+98765
    run({"modulus":big,"exponent":3,"encrypted":M**3},M,"integer-root")
    # Håstad broadcast: three *pairwise coprime RSA moduli*.
    msg=40
    ns=[55,391,1189]
    run({"e":3,"n1":ns[0],"n2":ns[1],"n3":ns[2],
         "c1":pow(msg,3,ns[0]),"c2":pow(msg,3,ns[1]),"c3":pow(msg,3,ns[2])},msg,"broadcast")
    # Broadcast with JSON arrays
    run({"e":3,"n":ns,"c":[pow(msg,3,n) for n in ns]},msg,"broadcast")
    # Common modulus
    n=187
    run({"recipients":[{"n":n,"e":7,"c":pow(42,7,n)},
                       {"n":n,"e":11,"c":pow(42,11,n)}]},42,"Common modulus")
    # Franklin-Reiter: M2=M1+1, encrypted under same n and same e
    n=1019*1237
    x=451
    run({"n":n,"e":3,"relation_b":1,"c1":pow(x,3,n),"c2":pow(x+1,3,n)},
        x,"Franklin-Reiter")
    # Shared prime
    run({"keys":[{"n":11*17,"e":7,"c":pow(88,7,11*17)},
                 {"n":11*23,"e":7,"c":pow(88,7,11*23)}]},88,"private-key decryption")
    # Wiener
    p,q=10007,10009
    phi=(p-1)*(q-1)
    d=5
    assert math.gcd(d,phi)==1
    e=pow(d,-1,phi)
    n=p*q
    run({"n":n,"e":e,"c":pow(72,e,n)},72,"private-key decryption")
    # dp leakage
    p,q=1019,1237
    n=p*q
    e=65537
    phi=(p-1)*(q-1)
    assert math.gcd(e,phi)==1
    d=pow(e,-1,phi)
    run({"n":n,"e":e,"dp":d%(p-1),"c":pow(67,e,n)},67)
    # PEM nested parse field, aliases, hex
    run({"message_set":{"modulus":"0xbb","exponent":"7","ciphertext_hex":"0b"}},88)
    # Tuple public key, either (e,n) or (n,e) when exponent is recognizable
    run({"public_key":[7,187],"ciphertext":11},88)
    run({"public_key":[187,7],"ciphertext":11},88)
    print("All 13 self-tests passed.")


def additional_self_test(verbose:bool=False)->None:
    def check(data,want,label):
        cfg=Config(max_fermat=100,max_root_k=10,max_rho=100,pm1_bound=100,sympy_max_bits=64)
        so=AutoSolver(parse_records(data,"additional-test",{}),cfg)
        results=so.solve()
        assert any(x.message==want and label in x.attack for x in results),(label,results)
        if verbose:print("OK",label)
    # Base64/hex/raw ciphertexts and public key files can be combined.
    key64="MDwwDQYJKoZIhvcNAQEBBQADKwAwKAIhAOWLVV/yd1IXwtUAKc/H4u3pZtnlTNQcdF7WgTLBPdMhAgMBAAE="
    c64="WW7+7EoNi/zpilb1D14RHaK8/2jVgSufyTh39p+A+/8="
    count=0
    if CryptoRSA is not None or CryptoSerialization is not None:
        der=base64.b64decode(key64);craw=base64.b64decode(c64)
        for kname,kbytes in (("key.der",der),("key.b64",key64.encode()),("key.pem",("-----BEGIN PUBLIC KEY-----\n"+key64+"\n-----END PUBLIC KEY-----\n").encode())):
            for cname,cb in (("cipher.b64",c64.encode()),("cipher.hex",craw.hex().encode()),("cipher.bin",craw)):
                rr=combine_records(load_blob(kbytes,kname,{})+load_blob(cb,cname,{}))
                assert len(rr)==1 and rr[0].e==65537 and rr[0].n.bit_length()==256 and rr[0].c==int.from_bytes(craw,"big")
                count+=1
    else:print("SKIP key-format tests: no key library installed")
    rr=combine_records(load_blob(b"e=3\nraise RuntimeError('never execute')","task.py",{})+load_blob(b'{"n":99991,"c":125}',"out.json",{}))
    assert len(rr)==1 and rr[0].e==3 and rr[0].c==125
    count+=1
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w") as z:
        z.writestr("task.py","e=3")
        z.writestr("out.json",'{"n":99991,"c":125}')
    rr=combine_records(load_blob(buf.getvalue(),"task.zip",{}))
    assert len(rr)==1 and rr[0].e==3
    count+=1
    p,q=101,113;n=p*q;e=17;d=pow(e,-1,(p-1)*(q-1));m=4321;c=pow(m,e,n)
    signed=123;good=pow(signed,d,n);faulty=(good+p)%n
    check({"n":n,"e":e,"c":c,"signed_message":signed,"faulty_signature":faulty},m,"private-key decryption")
    check({"n":n,"e":e,"c":c,"prefix_int":m>>5,"unknown_bits":5},m,"Known prefix")
    check({"n":385,"e":7,"c":pow(42,7,385)},42,"private-key decryption")
    check({"factors":[5,7,11],"e":7,"c":pow(42,7,385)},42,"private-key decryption")
    count+=4
    if sympy is not None:
        check({"p":7,"q":13,"e":3,"c":pow(18,3,91)},18,"Non-coprime")
        count+=1
    for msg in (0,1,2,42,n-1):
        assert parity_oracle_recover(n,e,pow(msg,e,n),lambda x:pow(x,d,n)%2)==msg
    assert textbook_blinding_recover(n,e,pow(42,e,n),lambda x:pow(x,d,n))==42
    count+=2
    print(f"All {count} additional self-tests passed (available dependencies).")


def numeric_answer_self_test() -> None:
    cfg=Config(max_fermat=100,max_root_k=10,max_rho=100,pm1_bound=100,sympy_max_bits=64)
    def test(data, expected, kind):
        so=AutoSolver(parse_records(data,"numeric-test",{}),cfg)
        out=so.solve()
        assert any(r.answer==expected and r.answer_kind==kind for r in out),(kind,out)
    test({"base":101,"exponent":17,"modulus":22663},19906,"ciphertext")
    test({"m":12,"e":65537,"p":17,"q":23},301,"ciphertext")
    test({"p":17,"q":23},352,"Euler totient")
    test({"p":17,"q":23,"e":7},151,"private exponent")
    test({"n":187},11,"smaller prime factor")
    test({"n":187,"e":7,"d":23,"signed_message":42},pow(42,23,187),"signature")
    import contextlib
    for data, want in [({"p":17,"q":23,"e":7,"c":pow(42,7,391)},">>> FLAG: 42"),({"m":101,"e":17,"n":22663},">>> FLAG: 19906")]:
        so=AutoSolver(parse_records(data,"test",{}),cfg);so.solve()
        buf=io.StringIO()
        with contextlib.redirect_stdout(buf):print_report(so,0,FLAG_PATTERN,False)
        assert want in buf.getvalue(),buf.getvalue()
        assert ">>> FLAG: 101" not in buf.getvalue()
    print("All 8 numeric-answer self-tests passed.")
    so=AutoSolver(parse_records({"base":101,"exponent":17,"modulus":22663},"summary-test",{}),cfg);so.solve()
    assert [x["value"] for x in collect_flag_candidates(so,FLAG_PATTERN)]==["19906"]
    # Do not report supplied plaintext as a recovered answer.
    so.discoveries=[Discovery("Supplied plaintext",["input"],message=123)]
    assert not collect_flag_candidates(so,FLAG_PATTERN)
    m=int.from_bytes(b"crypto{test}","big")
    so.discoveries=[Discovery("test decrypt",["a"],message=m),Discovery("other decrypt",["b"],message=m),Discovery("ambiguous candidate",["c"],message=42)]
    candidates=collect_flag_candidates(so,FLAG_PATTERN)
    assert candidates[0]["value"]=="crypto{test}" and candidates[0]["sources"]==["a","b"]
    assert any(x["value"]=="42" for x in candidates)
    print("All 4 flag-summary checks passed.")


def main(argv:Optional[list[str]]=None) -> int:
    parser=argparse.ArgumentParser(
        description="RSA CTF auto solver: JSON, TXT, Python assignments, CSV, YAML, multiple recipients",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Examples",1)[1].split("Input formats",1)[0] if "Examples" in __doc__ else ""
    )
    parser.add_argument("files",nargs="*",help="Files/directories to parse; '-' means stdin")
    parser.add_argument("--data",help="Inline JSON object or assignment text")
    parser.add_argument("--ciphertext-file",help="Raw binary ciphertext file; use alongside key.pem or n/e/d")
    for name in ALIASES:
        parser.add_argument(f"--{name}",help=f"Override/add RSA variable {name}")
    parser.add_argument("--ciphertext-format",choices=("raw","hex","base64","decimal"),default="raw",help="Encoding of --ciphertext-file (default raw)")
    parser.add_argument("--max-unknown-bits",type=int,choices=range(0,23),metavar="0..22",help="Maximum bits to search with a known prefix (default 16)")
    parser.add_argument("--map",action="append",default=[],metavar="ORIGINAL=CANONICAL",
                        help="Teach the parser unknown names: --map something=n --map secret=c")
    parser.add_argument("--profile",choices=("fast","balanced","deep"),default="balanced",
                        help="How much bounded factorization/work to try (default: balanced)")
    parser.add_argument("--max-fermat",type=int,help="Fermat iterations per modulus")
    parser.add_argument("--max-root-k",type=int,help="Try c+k*n for k=1..this value")
    parser.add_argument("--max-rho",type=int,help="Bounded Pollard-rho steps")
    parser.add_argument("--pm1-bound",type=int,help="Pollard p-1 smoothness bound")
    parser.add_argument("--sympy-limit",type=int,help="Bounded SymPy factorint limit")
    parser.add_argument("--sympy-timeout",type=int,help="Hard time limit in seconds for each SymPy factorization (default 20)")
    parser.add_argument("--sympy-max-bits",type=int,help="Skip SymPy factorint above this bit length")
    parser.add_argument("--broadcast-max-e",type=int,help="Max public exponent considered for broadcast")
    parser.add_argument("--recursive",action="store_true",help="Read challenge files inside directories recursively")
    parser.add_argument("--flag-regex",default=r"(?:CNS|CTF|FLAG|HTB|PICOCTF|DUCTF|CRYPTO|RSA)\{[^}\r\n]{1,300}\}",
                        help="Flag regex in ASCII (bytes); default supports CNS{...}, flag{...}, ...")
    parser.add_argument("--save",help="Save all results to JSON")
    parser.add_argument("--verbose",action="store_true",help="Print input values and attack details")
    parser.add_argument("--self-test",action="store_true",help="Run built-in test cases")
    args=parser.parse_args(argv)
    if args.self_test:
        self_test(args.verbose)
        additional_self_test(args.verbose)
        numeric_answer_self_test()
        return 0
    try:
        user_map=parse_map(args.map)
        flag_regex=re.compile(args.flag_regex.encode(),flags=re.I)
    except Exception as err:
        parser.error(str(err))
    inputs=[]
    for supplied in args.files:
        path=Path(supplied)
        if supplied=="-":
            inputs.append(path)
        elif path.is_file():
            inputs.append(path)
        elif path.is_dir():
            if args.recursive:
                inputs.extend(sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in
                                     INPUT_SUFFIXES))
            else:
                inputs.extend(sorted(p for p in path.iterdir() if p.is_file() and p.suffix.lower() in
                                     INPUT_SUFFIXES))
        else:
            parser.error(f"File/directory not found: {supplied}")
    records:list[RSARecord]=[]
    for path in inputs:
        try:
            parsed=load_input(path,user_map)
            if not parsed:print(f"[warning] No fields recognized in {path}",file=sys.stderr)
            records.extend(parsed)
        except Exception as err:
            print(f"[warning] Could not parse {path}: {err}",file=sys.stderr)
    if args.data:
        try:
            obj=json.loads(args.data)
        except json.JSONDecodeError:
            obj=parse_assignments(args.data.replace(";","\n"))
        records.extend(parse_records(obj,"--data",user_map))
    if args.ciphertext_file:
        try:
            raw=Path(args.ciphertext_file).read_bytes()
            if args.ciphertext_format=="raw":ciphertext_number=int.from_bytes(raw,"big")
            elif args.ciphertext_format=="hex":ciphertext_number=int(re.sub(r"\s+","",raw.decode()),16)
            elif args.ciphertext_format=="decimal":ciphertext_number=int(raw.strip())
            else:ciphertext_number=int.from_bytes(base64.b64decode(re.sub(rb"\s+",b"",raw),validate=True),"big")
        except (OSError,ValueError) as err:
            parser.error(f"Cannot read --ciphertext-file: {err}")
        if records:
            for rec in records:
                if rec.c is None:
                    rec.c=ciphertext_number
        else:
            records.append(RSARecord(name=args.ciphertext_file,c=ciphertext_number))
    override={k:parse_value(getattr(args,k),k) for k in ALIASES}
    for k in ALIASES:
        if getattr(args,k) is not None and override[k] is None:parser.error(f"Invalid --{k} integer")
    override={k:v for k,v in override.items() if v is not None}
    if override:
        if records:
            # CLI variables are global fallbacks, rather than overwriting a file.
            for rec in records:
                for k,v in override.items():
                    if getattr(rec,k) is None:
                        setattr(rec,k,v)
        else:
            records.append(RSARecord(name="command line",**override))
    if not records:
        manifests=[]
        for path in inputs:
            if path.suffix.lower()==".json":
                try:
                    obj=json.loads(path.read_text(encoding="utf8"))
                    if isinstance(obj,dict) and (obj.get("challenge_files") or obj.get("host")):
                        manifests.append(obj)
                except (OSError,ValueError):pass
        if manifests:
            for obj in manifests:
                if obj.get("challenge_files"):print("Missing challenge data: supply local files: "+", ".join(obj["challenge_files"]),file=sys.stderr)
                if obj.get("host"):print("Interactive challenge: requires server-specific interaction; offline solver cannot produce a flag.",file=sys.stderr)
            print_flag_summary(AutoSolver([],configure(args.profile,args)),flag_regex)
            return 2
        parser.error("No RSA fields recognized. Supply JSON/TXT with n,e,c; or --map unknown_name=n.")
    records=combine_records(records)
    # Reject invalid records before math routines; keep other inputs usable.
    valid=[]
    for r in records:
        if (r.n is not None and r.n<=1) or (r.e is not None and r.e<=0) or (r.d is not None and r.d<=0) or (r.c is not None and r.c<0) or any(getattr(r,k) is not None and getattr(r,k)<=1 for k in ("p","q")) or any(getattr(r,k) is not None and getattr(r,k)<=0 for k in ("phi","lam")):
            print(f"[warning] Invalid RSA parameters in {r.name}; skipped",file=sys.stderr)
        else:valid.append(r)
    records=valid
    cfg=configure(args.profile,args)
    if cfg.sympy_timeout<=0 or any(getattr(cfg,k)<0 for k in ("max_fermat","max_root_k","max_rho","pm1_bound","sympy_limit","sympy_max_bits","broadcast_max_e")):
        parser.error("Compute limits must be nonnegative; --sympy-timeout must be positive")
    if args.max_unknown_bits is not None:cfg.max_unknown_bits=args.max_unknown_bits
    start=time.monotonic()
    solver=AutoSolver(records,cfg)
    for r in records:
        solver.errors.extend(f"{r.name}: {note}" for note in r.notes)
        if r.c is not None and (r.n is None or r.e is None):solver.errors.append(f"{r.name}: incomplete n/e/c; use --n/--e/--map")
    for r in records:
        if r.signed_message is not None and r.c is None and r.n is None:
            solver.errors.append(f"{r.name}: signature requires the local private key (n,d); include private.key or --n/--d")
    solver.solve()
    elapsed=time.monotonic()-start
    print_report(solver,elapsed,flag_regex,args.verbose)
    if args.save:
        output={"duration_seconds":round(elapsed,4),
                "inputs":[{k:(str(getattr(r,k)) if getattr(r,k) is not None else None)
                           for k in ALIASES} | {"name":r.name} for r in records],
                "discoveries":[x.as_dict() for x in solver.discoveries],
                "warnings":solver.errors,"attack_diagnostics":solver.trace,
                "flag_candidates":collect_flag_candidates(solver,flag_regex),
                "numeric_answers":[{"kind":x.answer_kind,"value":str(x.answer)} for x in solver.discoveries if x.answer is not None],
                "plaintext_candidates":[str(x.message) for x in solver.discoveries if x.message is not None and x.attack not in {"Supplied plaintext","Known plaintext / RSA encryption"}]}
        Path(args.save).write_text(json.dumps(output,ensure_ascii=False,indent=2),encoding="utf8")
        print(f"\nSaved results to {args.save}")
    return 0


if __name__=="__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nStopped by user",file=sys.stderr)
        raise SystemExit(130)
