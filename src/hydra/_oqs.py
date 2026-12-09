"""Load liboqs-python against the liboqs built into .venv/oqs and check Section 4.1 constants at import.

A mismatch between the spec's sizes and the library is a fatal configuration error (Section 4.1),
and missing context-string support must fail closed (Section 11.1).
"""

import os
from pathlib import Path

_local = Path(__file__).resolve().parents[2] / ".venv" / "oqs"
if "OQS_INSTALL_PATH" not in os.environ and _local.is_dir():
    os.environ["OQS_INSTALL_PATH"] = str(_local)

import oqs  # noqa: E402

from . import encoding as E  # noqa: E402

KEM_MLKEM = "ML-KEM-1024"
KEM_MCE = "Classic-McEliece-6688128"
SIG_MLDSA = "ML-DSA-87"
SIG_SLH = "SLH_DSA_PURE_SHAKE_256S"


def _check() -> None:
    kems, sigs = oqs.get_enabled_kem_mechanisms(), oqs.get_enabled_sig_mechanisms()
    missing = [a for a in (KEM_MLKEM, KEM_MCE) if a not in kems] + [a for a in (SIG_MLDSA, SIG_SLH) if a not in sigs]
    if missing:
        raise RuntimeError(f"liboqs build lacks required algorithms: {missing}")
    want_kem = {KEM_MLKEM: (E.MLKEM_EK_LEN, E.MLKEM_DK_LEN, E.MLKEM_CT_LEN, "FIPS203"),
                KEM_MCE: (E.MCE_PK_LEN, E.MCE_SK_LEN, E.MCE_CT_LEN, None)}
    for alg, (pk, sk, ct, ver) in want_kem.items():
        with oqs.KeyEncapsulation(alg) as k:
            d = k.details
            if (d["length_public_key"], d["length_secret_key"], d["length_ciphertext"], d["length_shared_secret"]) != (pk, sk, ct, E.SS_LEN):
                raise RuntimeError(f"{alg}: sizes differ from spec Section 4.1: {d}")
            if ver and d["version"] != ver:
                raise RuntimeError(f"{alg}: expected {ver}, got {d['version']}")
    want_sig = {SIG_MLDSA: (E.MLDSA_PK_LEN, E.MLDSA_SK_LEN, E.MLDSA_SIG_LEN, "FIPS204"),
                SIG_SLH: (E.SLH_PK_LEN, E.SLH_SK_LEN, E.SLH_SIG_LEN, "FIPS205")}
    for alg, (pk, sk, sg, ver) in want_sig.items():
        with oqs.Signature(alg) as s:
            d = s.details
            if (d["length_public_key"], d["length_secret_key"], d["length_signature"]) != (pk, sk, sg):
                raise RuntimeError(f"{alg}: sizes differ from spec Section 4.1: {d}")
            if d["version"] != ver or not d.get("sig_with_ctx_support"):
                raise RuntimeError(f"{alg}: need {ver} with context strings (fail closed, Section 11.1)")


_check()
