"""
Device attestation for the ZTNA client agent -- proves possession of a
device-bound private key via challenge-response signing, instead of just
self-reporting a posture score (see agent/device_posture.py, which this
module complements rather than replaces).

Two implementations, selected automatically:

  1. REAL (Windows, TPM-backed): creates an RSA-2048 key pair using the
     "Microsoft Platform Crypto Provider" Key Storage Provider, which
     generates and holds the private key INSIDE the machine's TPM 2.0 chip
     and marks it non-exportable at the CNG level. Signing happens by
     asking the TPM to sign, without the key material ever entering
     process memory in plaintext. This is done by shelling out to
     PowerShell / .NET's X509Certificate2 + RSACertificateExtensions APIs,
     since Python has no first-class TPM/CNG binding on Windows.

  2. FALLBACK (any OS, including this Linux/macOS dev environment): an
     ordinary RSA-2048 key pair generated with the `cryptography` library
     and stored as a local PEM file. This is NOT hardware-backed -- it is
     provided so the enrollment/challenge/signature protocol can be
     developed and tested end-to-end on any machine, and so the system
     degrades to *something* rather than refusing to run on non-Windows or
     non-TPM hardware. Every function that uses this path returns
     hardware_backed=False so callers (and the audit log) can tell the two
     apart -- this distinction is reported honestly, not hidden.

IMPORTANT (documented deliberately for the project report, see
docs/DEVICE_ATTESTATION.md): the Windows/TPM code path below has been
written against the documented .NET/CNG APIs and reviewed carefully, but
could not be executed against a real TPM during development (this project
was built in a Linux sandbox). It MUST be verified on a real Windows 10/11
machine with TPM 2.0 enabled before being cited as a working hardware
attestation result. The fallback path, and the full
enroll -> challenge -> sign -> verify -> policy-gate protocol around it,
HAS been fully tested end to end (see tests/test_ztna.py).
"""
import base64
import os
import platform
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend

FALLBACK_KEY_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "certs", "device_keys"
)
_DEVICE_ID_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "certs", "device_id.txt"
)

# Set ZTNA_ATTESTATION_DEBUG=1 to see the raw PowerShell output when the
# TPM path fails. Without this the failure is silent (it degrades to a
# software key), which made a real .NET API-compatibility bug very hard to
# diagnose -- see docs/DEVICE_ATTESTATION.md Section 4.
_DEBUG = os.environ.get("ZTNA_ATTESTATION_DEBUG", "") not in ("", "0", "false", "False")


def _debug(msg):
    if _DEBUG:
        print(f"[attestation:debug] {msg}")


def get_local_device_id() -> str:
    """Return this machine's persistent device identifier, creating one on
    first run. Deliberately independent of *which user* is logging in --
    the device identity (and its attestation key) belongs to the physical
    machine, matching how real device-bound attestation works: the same
    laptop keeps the same hardware identity across different user logins.
    Stored locally so repeated runs re-use the same enrolled key instead of
    generating (and re-enrolling) a new identity every time.
    """
    import uuid
    os.makedirs(os.path.dirname(_DEVICE_ID_FILE), exist_ok=True)
    if os.path.exists(_DEVICE_ID_FILE):
        with open(_DEVICE_ID_FILE, "r") as f:
            existing = f.read().strip()
            if existing:
                return existing
    device_id = f"{platform.node() or 'device'}-{uuid.uuid4().hex[:8]}"
    with open(_DEVICE_ID_FILE, "w") as f:
        f.write(device_id)
    return device_id


def _cert_subject(device_id: str) -> str:
    # Sanitize -- CNG/PowerShell subjects don't tolerate arbitrary characters.
    safe_id = "".join(c for c in device_id if c.isalnum() or c in "-_")
    return f"CN=PyZTNA-{safe_id}"


def _is_windows() -> bool:
    return platform.system() == "Windows"


def _run_powershell(script: str, timeout: int = 20):
    return subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, timeout=timeout,
    )


# ---------------------------------------------------------------------------
# Windows / TPM path
# ---------------------------------------------------------------------------

def _windows_ensure_and_export_public_key(device_id: str):
    """Create the TPM-backed cert if it doesn't exist, and return its public
    key as a standard SubjectPublicKeyInfo PEM string.

    IMPORTANT (.NET compatibility): an earlier version of this function
    called `RSA.ExportSubjectPublicKeyInfo()` inside PowerShell. That method
    only exists on .NET Core 3.0+ / .NET 5+ -- it is NOT present in .NET
    Framework 4.x, which is what Windows PowerShell 5.1 (the `powershell.exe`
    shipped with every Windows 10/11) runs on. The result was that the
    certificate was created successfully in the TPM, the export line then
    threw a MethodNotFound error, the script exited non-zero, and this
    function returned None -- silently degrading a perfectly good TPM to a
    software key on hardware that fully supported it.

    We now export the raw certificate bytes (`$cert.RawData`), which is
    available on every PowerShell version, and derive the public key on the
    Python side with the `cryptography` library instead. Returns None on any
    failure -- caller falls back to software mode.
    """
    subject = _cert_subject(device_id)
    # NOTE: no backtick line-continuations here either. Backticks are fragile
    # when a multi-line script is passed as a single -Command argument via
    # subprocess; each command is kept on one line instead.
    script = f'''
$ErrorActionPreference = "Stop"
try {{
    $subject = "{subject}"
    $cert = Get-ChildItem Cert:\\CurrentUser\\My | Where-Object {{ $_.Subject -eq $subject }} | Select-Object -First 1
    if (-not $cert) {{
        $cert = New-SelfSignedCertificate -Subject $subject -CertStoreLocation Cert:\\CurrentUser\\My -Provider "Microsoft Platform Crypto Provider" -KeyAlgorithm RSA -KeyLength 2048 -KeyUsage DigitalSignature -NotAfter (Get-Date).AddYears(10)
    }}
    Write-Output "CERT_B64:$([Convert]::ToBase64String($cert.RawData))"
}} catch {{
    Write-Output "ERROR:$($_.Exception.Message)"
    exit 1
}}
'''
    try:
        result = _run_powershell(script)
    except Exception as e:  # noqa: BLE001
        _debug(f"powershell invocation raised: {e}")
        return None

    if result.returncode != 0:
        _debug(f"powershell exited {result.returncode}; stdout={result.stdout!r} stderr={result.stderr!r}")
        return None

    line = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else ""
    if not line.startswith("CERT_B64:"):
        _debug(f"unexpected powershell output: {result.stdout!r}")
        return None

    try:
        from cryptography import x509
        cert_der = base64.b64decode(line[len("CERT_B64:"):])
        cert_obj = x509.load_der_x509_certificate(cert_der, default_backend())
        pem = cert_obj.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return pem.decode("ascii")
    except Exception as e:  # noqa: BLE001
        _debug(f"failed to parse certificate returned by powershell: {e}")
        return None


def _windows_sign(device_id: str, nonce: bytes):
    """Sign `nonce` using the TPM-backed private key. Returns raw signature
    bytes, or None on any failure (device not enrolled, provider error,
    TPM unavailable, etc.)."""
    subject = _cert_subject(device_id)
    nonce_b64 = base64.b64encode(nonce).decode("ascii")
    script = f'''
$ErrorActionPreference = "Stop"
try {{
    $subject = "{subject}"
    $cert = Get-ChildItem Cert:\\CurrentUser\\My | Where-Object {{ $_.Subject -eq $subject }} | Select-Object -First 1
    if (-not $cert) {{ throw "device key not enrolled" }}
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    $data = [Convert]::FromBase64String("{nonce_b64}")
    $sig = $rsa.SignData($data, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    Write-Output "SIG_B64:$([Convert]::ToBase64String($sig))"
}} catch {{
    Write-Output "ERROR:$($_.Exception.Message)"
    exit 1
}}
'''
    try:
        result = _run_powershell(script)
    except Exception as e:  # noqa: BLE001
        _debug(f"powershell invocation raised during signing: {e}")
        return None
    if result.returncode != 0:
        _debug(f"signing powershell exited {result.returncode}; stdout={result.stdout!r} stderr={result.stderr!r}")
        return None
    line = result.stdout.strip().splitlines()[-1] if result.stdout.strip() else ""
    if not line.startswith("SIG_B64:"):
        _debug(f"unexpected signing output: {result.stdout!r}")
        return None
    return base64.b64decode(line[len("SIG_B64:"):])


# ---------------------------------------------------------------------------
# Cross-platform software fallback (NOT hardware-backed -- see module docstring)
# ---------------------------------------------------------------------------

def _fallback_key_paths(device_id: str):
    os.makedirs(FALLBACK_KEY_DIR, exist_ok=True)
    safe_id = "".join(c for c in device_id if c.isalnum() or c in "-_")
    priv = os.path.join(FALLBACK_KEY_DIR, f"{safe_id}_private.pem")
    return priv


def _fallback_ensure_key(device_id: str):
    priv_path = _fallback_key_paths(device_id)
    if not os.path.exists(priv_path):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
        pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        with open(priv_path, "wb") as f:
            f.write(pem)
        try:
            os.chmod(priv_path, 0o600)  # best-effort; Windows ACLs differ, see docs
        except Exception:
            pass
    return priv_path


def _fallback_load_key(device_id: str):
    priv_path = _fallback_ensure_key(device_id)
    with open(priv_path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())


def _fallback_public_key_pem(device_id: str) -> str:
    key = _fallback_load_key(device_id)
    pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem.decode("ascii")


def _fallback_sign(device_id: str, nonce: bytes) -> bytes:
    key = _fallback_load_key(device_id)
    return key.sign(nonce, padding.PKCS1v15(), hashes.SHA256())


# ---------------------------------------------------------------------------
# Measured-boot PCR reading (device-trust revision)
# ---------------------------------------------------------------------------
#
# PCR values are written by firmware and the boot chain BEFORE this process
# exists, and user-mode code cannot rewrite them -- it can only read them.
# Reading them therefore produces a measurement of boot state that the agent
# itself cannot fake, which is exactly what the self-reported posture score
# needed: an independent axis. The values are then signed with the enrolled
# device key (build_pcr_quote below) and checked against the reference the
# IdP captured at enrollment (common/tpm_quote.py).
#
# Reading is done through the platform's own interfaces rather than a TSS
# library: raw TPM2_PCR_Read through the Windows TBS API via ctypes, and
# /sys/kernel/security/tpm0/pcrs on Linux. No new dependency. This is a
# measured-boot stand-in, NOT a full TPM2_Quote signed inside the TPM --
# see docs/DEVICE_ATTESTATION.md section 8 for the honest scope.
# ---------------------------------------------------------------------------

def _windows_read_pcrs():
    """Read PCRs 0-7 (SHA-256 bank) on Windows via the TBS API.

    Submits a raw TPM2_PCR_Read command (no sessions) through
    Tbsip_Submit_Command and parses the TPML_DIGEST response with stdlib
    struct. Returns a list of 8 lowercase hex digests, or None on any
    failure -- no TPM, TBS unavailable, restricted access, unexpected
    response shape. The caller treats None as "boot integrity unavailable",
    never as a crash.
    """
    import ctypes
    import struct

    try:
        tbs = ctypes.WinDLL("tbs.dll")
    except OSError:
        return None

    # TBS_CONTEXT_PARAMS2 (32 bytes, zeroed): version 2, requestRaw + includeTpm20.
    # requestRaw stops TBS from rewriting the command for TPM 1.2 compatibility;
    # includeTpm20 asks for a TPM 2.0 context explicitly.
    params = ctypes.create_string_buffer(32)
    ctypes.c_uint32.from_buffer(params, 0).value = 2  # TBS_CONTEXT_VERSION_TWO
    ctypes.c_uint32.from_buffer(params, 4).value = 1 | 4  # requestRaw | includeTpm20

    tbs.Tbsi_Context_Create.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t)]
    tbs.Tbsi_Context_Create.restype = ctypes.c_uint32
    tbs.Tbsip_Context_Close.argtypes = [ctypes.c_size_t]
    tbs.Tbsip_Context_Close.restype = ctypes.c_uint32

    context = ctypes.c_size_t(0)
    if tbs.Tbsi_Context_Create(ctypes.cast(params, ctypes.c_void_p),
                               ctypes.byref(context)) != 0:
        return None

    try:
        # TPM2_PCR_Read, no sessions:
        #   header: tag TPM_ST_NO_SESSIONS (0x8001), commandSize, cc 0x0000017E
        #   body:   TPML_PCR_SELECTION { count=1 (UINT32), hash=TPM_ALG_SHA256
        #                                (0x000B), sizeofSelect=3,
        #                                pcrSelect=0xFF 0x00 0x00 }
        command = struct.pack(">HIIIH4B", 0x8001, 20, 0x0000017E,
                              1, 0x000B, 3, 0xFF, 0x00, 0x00)

        tbs.Tbsip_Submit_Command.argtypes = [
            ctypes.c_size_t,            # TBS_HCONTEXT
            ctypes.c_uint32,            # locality (0 = default)
            ctypes.c_uint32,            # priority (100 = normal)
            ctypes.c_void_p,            # command buffer
            ctypes.c_uint32,            # command length
            ctypes.c_void_p,            # response buffer
            ctypes.POINTER(ctypes.c_uint32),  # response length, in/out
        ]
        tbs.Tbsip_Submit_Command.restype = ctypes.c_uint32

        cmd_buf = ctypes.create_string_buffer(command)
        resp_len = ctypes.c_uint32(1024)
        resp_buf = ctypes.create_string_buffer(1024)
        rc = tbs.Tbsip_Submit_Command(
            context, 0, 100,
            ctypes.cast(cmd_buf, ctypes.c_void_p), len(command),
            ctypes.cast(resp_buf, ctypes.c_void_p), ctypes.byref(resp_len),
        )
        if rc != 0:
            return None

        # Parse the response (big-endian throughout):
        #   TPM_ST(2) size(4) responseCode(4)              -> offset 10
        #   pcrUpdateCounter(4)                            -> offset 14
        #   TPML_PCR_SELECTION: count(4) hash(2) sizeofSelect(1) select[..]
        #   TPML_DIGEST: count(4), then per digest size(2) + bytes
        raw = resp_buf.raw[: resp_len.value]
        try:
            _, _, resp_code = struct.unpack_from(">HII", raw, 0)
            if resp_code != 0:
                return None
            offset = 10 + 4  # header + pcrUpdateCounter
            sel_count = struct.unpack_from(">I", raw, offset)[0]
            offset += 4
            if sel_count != 1:
                return None
            offset += 2  # hash algorithm (unused -- we selected SHA-256)
            size_select = struct.unpack_from(">B", raw, offset)[0]
            offset += 1 + size_select
            digest_count = struct.unpack_from(">I", raw, offset)[0]
            offset += 4
            if digest_count != 8:
                return None
            pcrs = []
            for _ in range(digest_count):
                dsize = struct.unpack_from(">H", raw, offset)[0]
                offset += 2
                if dsize != 32:
                    return None
                pcrs.append(raw[offset:offset + dsize].hex())
                offset += dsize
            return pcrs
        except (struct.error, IndexError):
            return None
    finally:
        tbs.Tbsip_Context_Close(context)


def _linux_read_pcrs():
    """Read PCRs 0-7 on Linux from the kernel's TPM sysfs interface.

    /sys/kernel/security/tpm0/pcrs lists both banks (sha1 then sha256);
    entries are taken last-wins per PCR index, so the SHA-256 bank (listed
    second) is the one that survives. Returns None when the file is absent
    (no TPM, no kernel driver, restricted /sys mount) or incomplete.
    """
    path = "/sys/kernel/security/tpm0/pcrs"
    if not os.path.exists(path):
        return None
    try:
        with open(path, "r") as f:
            lines = f.readlines()
    except OSError:
        return None

    values = {}
    for line in lines:
        if not line.startswith("PCR-"):
            continue
        num_str, _, hexval = line.partition(":")
        try:
            idx = int(num_str.replace("PCR-", "").strip())
        except ValueError:
            continue
        values[idx] = hexval.replace(" ", "").strip().lower()

    if not all(i in values for i in range(8)):
        return None
    return [values[i] for i in range(8)]


def read_pcrs():
    """Read TPM PCRs 0-7 (SHA-256 bank) on platforms that expose them.

    Returns a list of 8 lowercase hex digests, or None when the platform
    has no usable TPM (VM/CI without vTPM, macOS, restricted access). The
    warning is deliberate: a security signal that silently vanishes is
    worse than none -- see the TPM export bug in docs/CHANGELOG.md.
    """
    system = platform.system()
    if system == "Windows":
        pcrs = _windows_read_pcrs()
    elif system == "Linux":
        pcrs = _linux_read_pcrs()
    else:
        pcrs = None

    if pcrs is None:
        print("[attestation] WARNING: could not read TPM PCRs (no TPM, or "
              "platform does not expose them) -- boot-integrity attestation "
              "unavailable; continuing")
    return pcrs


def build_pcr_quote(device_id: str, nonce_b64: str, hardware_backed: bool):
    """Build the measured-boot quote for this login: this machine's PCRs
    0-7 plus the given nonce and a timestamp, signed with the enrolled
    device key. Returns the envelope dict, or None when PCRs are
    unreadable -- the caller proceeds without a quote and policy decides
    what that means (require_boot_integrity in pdp/policies.json).
    """
    from common.tpm_quote import canonical_quote_payload

    pcrs = read_pcrs()
    if pcrs is None:
        return None

    timestamp = int(time.time())
    payload = canonical_quote_payload(pcrs, nonce_b64, timestamp)
    try:
        signature_b64 = base64.b64encode(
            sign_bytes(device_id, payload, hardware_backed)
        ).decode("ascii")
    except Exception as e:  # noqa: BLE001 - never let a quote failure block login
        print(f"[attestation] WARNING: could not sign PCR quote ({e}) -- "
              "boot-integrity attestation unavailable; continuing")
        return None
    return {"pcrs": pcrs, "nonce": nonce_b64,
            "timestamp": timestamp, "signature": signature_b64}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def ensure_enrolled(device_id: str) -> dict:
    """Idempotent: create the device's attestation key if it doesn't exist
    yet, trying the TPM-backed path first on Windows. Always returns a
    usable public key -- falls back to software mode rather than failing,
    but reports which mode was actually used."""
    if _is_windows() and shutil.which("powershell"):
        pem = _windows_ensure_and_export_public_key(device_id)
        if pem:
            return {"public_key_pem": pem, "hardware_backed": True, "mode": "tpm"}
        print("[attestation] WARNING: TPM-backed key unavailable "
              "(no TPM, provider missing, or PowerShell error) -- "
              "falling back to a SOFTWARE key. This device will not "
              "satisfy resources that specifically audit for hardware "
              "attestation strength; see docs/DEVICE_ATTESTATION.md.")

    pem = _fallback_public_key_pem(device_id)
    return {"public_key_pem": pem, "hardware_backed": False, "mode": "software_fallback"}


def sign_nonce(device_id: str, nonce_b64: str, hardware_backed: bool) -> str:
    """Sign the base64-encoded nonce and return a base64-encoded signature.
    `hardware_backed` should be whatever ensure_enrolled() reported, so
    signing uses the SAME key material that was actually enrolled."""
    nonce = base64.b64decode(nonce_b64)
    return base64.b64encode(sign_bytes(device_id, nonce, hardware_backed)).decode("ascii")


def sign_bytes(device_id: str, message: bytes, hardware_backed: bool) -> bytes:
    """Sign arbitrary bytes with the device key.

    Split out from sign_nonce() so token-binding proofs
    (common/token_binding.py) sign a structured payload rather than a
    server-issued nonce, while provably using the identical key and
    algorithm. Two separate signing implementations would eventually drift
    and fail as an unexplained "invalid signature".
    """
    if hardware_backed:
        sig = _windows_sign(device_id, message)
        if sig is not None:
            return sig
        raise RuntimeError("TPM signing failed after successful TPM enrollment; "
                            "re-run enrollment or check TPM/provider status")
    return _fallback_sign(device_id, message)


if __name__ == "__main__":
    info = ensure_enrolled("cli-test-device")
    print("enrolled:", info)
