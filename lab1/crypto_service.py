import shutil
import tempfile
import uuid
from pathlib import Path
from fastapi import HTTPException
from models import KeyGenRequest, KeyGenResponse, SignRequest, SignResponse, VerifyRequest, VerifyResponse, SignerInfo
from utils import run, OPENSSL_BIN, b64decode_to_file, file_to_b64, key_paths

def generate_keys_service(req: KeyGenRequest) -> KeyGenResponse:
    key_id = f"k_{uuid.uuid4().hex[:8]}"
    paths = key_paths(key_id)

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        priv = td / "priv.pem"
        pub = td / "pub.pem"
        csr = td / "req.csr"
        cert = td / "cert.pem"

        if req.algo == "RSA":
            run([OPENSSL_BIN, "genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{req.keySize}", "-out", str(priv)])
        elif req.algo == "ECDSA":
            run([OPENSSL_BIN, "genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{req.curve}", "-out", str(priv)])
        elif req.algo == "Ed25519":
            run([OPENSSL_BIN, "genpkey", "-algorithm", "ED25519", "-out", str(priv)])

        run([OPENSSL_BIN, "pkey", "-in", str(priv), "-pubout", "-out", str(pub)])

        subj = "/" + req.subject.replace(",", "/").replace(" ", "")
        run([OPENSSL_BIN, "req", "-new", "-subj", subj, "-key", str(priv), "-out", str(csr)])
        run([OPENSSL_BIN, "x509", "-req", "-in", str(csr), "-signkey", str(priv), "-days", "365", "-out", str(cert)])

        shutil.copy2(priv, paths["priv_pem"])
        shutil.copy2(pub, paths["pub_pem"])
        shutil.copy2(cert, paths["cert_pem"])

        run([
            OPENSSL_BIN, "pkcs12", "-export",
            "-inkey", str(paths["priv_pem"]),
            "-in", str(paths["cert_pem"]),
            "-name", req.label,
            "-out", str(paths["p12"]),
            "-passout", f"pass:{req.pkcs12_password}"
        ])

    return KeyGenResponse(
        keyId=key_id,
        certId=key_id,
        publicKeyPem=paths["pub_pem"].read_text(),
        certificatePem=paths["cert_pem"].read_text() if req.exportCert else None,
    )

def sign_service(req: SignRequest) -> SignResponse:
    paths = key_paths(req.keyId)
    if not paths["priv_pem"].exists() or not paths["cert_pem"].exists():
        raise HTTPException(404, f"keyId {req.keyId} not found")

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        content_file = td / "content.bin"
        cms_out = td / "signature.p7s"

        b64decode_to_file(req.content, content_file)

        cmd = [
            OPENSSL_BIN, "cms", "-sign",
            "-binary",
            "-in", str(content_file),
            "-signer", str(paths["cert_pem"]),
            "-inkey", str(paths["priv_pem"]),
            "-outform", "DER",
            "-out", str(cms_out),
            "-md", req.hashAlg.lower()
        ]

        if req.signMode == "attached":
            cmd.append("-nodetach")
        else:
            cmd.append("-detached")

        run(cmd)
        return SignResponse(
            cms=file_to_b64(cms_out),
            signMode=req.signMode,
        )

def verify_service(req: VerifyRequest) -> VerifyResponse:
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        cms_in = td / "sig.p7s"
        data_in = td / "data.bin"
        out_content = td / "out.bin"

        b64decode_to_file(req.cms, cms_in)

        verify_cmd = [
            OPENSSL_BIN, "cms", "-verify", "-binary",
            "-inform", "DER", "-in", str(cms_in), "-out", str(out_content),
            "-noverify", "-no_attr_verify"
        ]

        if req.detachedContent:
            b64decode_to_file(req.detachedContent, data_in)
            verify_cmd += ["-content", str(data_in)]

        warnings = []
        try:
            run(verify_cmd)
            is_valid = True
        except Exception as e:
            is_valid = False
            warnings.append(str(e))

        signers = []
        try:
            txt = run([OPENSSL_BIN, "cms", "-cmsout", "-inform", "DER", "-in", str(cms_in), "-print"]).decode(errors="ignore")
            subj = None
            alg = None
            for line in txt.splitlines():
                l = line.strip()
                if "issuerAndSerialNumber" in l and "CN=" in l:
                    subj = l.split("CN=")[-1].split(",")[0].strip()
                if "digestAlgorithm" in l and "(" in l:
                    alg = l.split("(")[-1].rstrip(")")
            signers.append(SignerInfo(subject=subj or "Unknown", serialNumber="N/A", alg=alg or "sha256", time=None))
        except:
            pass

        return VerifyResponse(isValid=is_valid, signers=signers, warnings=warnings)
