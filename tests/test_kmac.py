"""SP 800-185 encodings, cSHAKE256 and KMAC256 against the NIST sample vectors, plus Hydra KDF rules."""

import shutil
import subprocess

import pytest

from hydra.kmac import bytepad, cshake256, encode_string, kdf, kmac256, left_encode, raw_kmac, right_encode

X4 = bytes.fromhex("00010203")
X200 = bytes(range(200))
K32 = bytes(range(0x40, 0x60))

# NIST SP 800-185 sample files cSHAKE_samples.pdf and KMAC_samples.pdf (cSHAKE256 #3-#4, KMAC256 #4-#6).
CSHAKE256 = [
    (X4, b"", b"Email Signature",
     "D008828E2B80AC9D2218FFEE1D070C48B8E4C87BFF32C9699D5B6896EEE0EDD164020E2BE0560858D9C00C037E34A96937C561A74C412BB4C746469527281C8C"),
    (X200, b"", b"Email Signature",
     "07DC27B11E51FBAC75BC7B3C1D983E8B4B85FB1DEFAF218912AC86430273091727F42B17ED1DF63E8EC118F04B23633C1DFB1574C8FB55CB45DA8E25AFB092BB"),
]
KMAC256 = [
    (K32, X4, b"My Tagged Application",
     "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD"),
    (K32, X200, b"",
     "75358CF39E41494E949707927CEE0AF20A3FF553904C86B08F21CC414BCFD691589D27CF5E15369CBBFF8B9A4C2EB17800855D0235FF635DA82533EC6B759B69"),
    (K32, X200, b"My Tagged Application",
     "B58618F71F92E1D56C1B8C55DDD7CD188B97B4CA4D99831EB2699A837DA2E4D970FBACFDE50033AEA585F1A2708510C32D07880801BD182898FE476876FC8965"),
]


def test_encodings():
    assert left_encode(0) == b"\x01\x00"
    assert right_encode(0) == b"\x00\x01"
    assert left_encode(256) == b"\x02\x01\x00"
    assert right_encode(512) == b"\x02\x00\x02"
    assert encode_string(b"") == b"\x01\x00"
    assert encode_string(b"KMAC") == b"\x01\x20KMAC"
    assert bytepad(b"\xaa", 8) == b"\x01\x08\xaa" + bytes(5)
    assert len(bytepad(bytes(200), 136)) % 136 == 0


@pytest.mark.parametrize("x,n,s,exp", CSHAKE256)
def test_cshake256_nist(x, n, s, exp):
    assert cshake256(x, 512, n, s).hex().upper() == exp


def test_cshake256_empty_is_shake256():
    import hashlib
    assert cshake256(b"abc", 256) == hashlib.shake_256(b"abc").digest(32)


@pytest.mark.parametrize("k,x,s,exp", KMAC256)
def test_kmac256_nist(k, x, s, exp):
    assert kmac256(k, x, 512, s).hex().upper() == exp


OPENSSL = shutil.which("openssl", path="/opt/homebrew/opt/openssl@3/bin:/usr/local/opt/openssl@3/bin")


@pytest.mark.skipif(OPENSSL is None, reason="OpenSSL 3 CLI not found")
def test_kmac256_matches_openssl_independent_impl(tmp_path):
    """Cross-check against OpenSSL's independent KMAC256 for Hydra-shaped inputs (108-byte key, long X)."""
    key, data, custom = bytes(range(108)), bytes(range(256)) * 9, b"Hydra-v1 raw combiner"
    f = tmp_path / "x.bin"
    f.write_bytes(data)
    out = subprocess.run([OPENSSL, "mac", "-macopt", f"hexkey:{key.hex()}", "-macopt", f"hexcustom:{custom.hex()}",
                          "-macopt", "size:32", "-in", str(f), "KMAC256"], capture_output=True, text=True, check=True)
    assert out.stdout.strip().lower() == kmac256(key, data, 256, custom).hex()


def test_output_length_is_bound():
    a, b = kmac256(K32, X4, 256, b"s"), kmac256(K32, X4, 512, b"s")
    assert a != b[:32]


def test_kdf_rules():
    with pytest.raises(ValueError):
        kdf(bytes(31), "master", b"", 32)
    k = bytes(32)
    labels = ["master", "finished key R", "finished key I", "traffic I2R", "traffic R2I",
              "session id", "key", "iv", "update", "commit key"]
    outs = {kdf(k, lab, b"", 32) for lab in labels}
    assert len(outs) == len(labels)
    names = ["combiner", "finished R", "finished I", "commit", "hedge"]
    raws = {raw_kmac(k, b"\x00\x00\x00\x00", 256, n) for n in names}
    assert len(raws) == len(names) and not (raws & outs)
    # The KDF is exactly KMAC256 with S = "Hydra-v1 kdf " || label and X = lp(context).
    assert kdf(k, "iv", b"ctx", 12) == kmac256(k, b"\x00\x00\x00\x03ctx", 96, b"Hydra-v1 kdf iv")
