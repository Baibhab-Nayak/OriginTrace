"""Demonstration of upload safety and authenticated record/version endpoints."""

import io
import os
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate


def _png_bytes(color: tuple[int, int, int], size: tuple[int, int]) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color=color).save(buf, format="PNG")
    return buf.getvalue()


def main() -> int:
    """Run the OriginTrace records API demonstration."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
        tmp_root = Path(tmp_dir)
        req_tmp = tmp_root / "uploads_tmp"
        req_tmp.mkdir()
        old_tempdir = tempfile.tempdir
        old_key_env = os.environ.get("SIGNING_KEY_PATH")
        old_max_env = os.environ.get("MAX_UPLOAD_MB")

        try:
            tempfile.tempdir = str(req_tmp)
            key_path = tmp_root / "signing_key.pem"
            write_private_key_file(key_path, generate_private_key())
            os.environ["SIGNING_KEY_PATH"] = str(key_path)
            os.environ["MAX_UPLOAD_MB"] = "1"

            db_url = f"sqlite:///{(tmp_root / 'records_demo.db').as_posix()}"
            migrate.upgrade_to_head(db_url)
            app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))

            with TestClient(app) as client:
                client.post(
                    "/auth/register",
                    json={"email": "a@example.com", "password": "Demo-Pass-123"},
                )
                client.post(
                    "/auth/register",
                    json={"email": "b@example.com", "password": "Demo-Pass-123"},
                )
                tok_a = client.post(
                    "/auth/login",
                    json={"email": "a@example.com", "password": "Demo-Pass-123"},
                ).json()["access_token"]
                tok_b = client.post(
                    "/auth/login",
                    json={"email": "b@example.com", "password": "Demo-Pass-123"},
                ).json()["access_token"]
                hdr_a = {"Authorization": f"Bearer {tok_a}"}
                hdr_b = {"Authorization": f"Bearer {tok_b}"}

                v1_bytes = _png_bytes((10, 20, 30), (32, 32))
                v2_bytes = _png_bytes((40, 50, 60), (24, 24))
                v3_bytes = _png_bytes((70, 80, 90), (16, 16))

                r1 = client.post(
                    "/records",
                    headers=hdr_a,
                    files={"file": ("v1.png", v1_bytes, "image/png")},
                    data={"registered_by": "demo-user"},
                )
                id1 = r1.json()["record_id"]
                print(f"Register -> {r1.status_code} record {id1[:8]}")

                r2 = client.post(
                    f"/records/{id1}/versions",
                    headers=hdr_a,
                    files={"file": ("v2.png", v2_bytes, "image/png")},
                    data={"registered_by": "demo-user", "relationship": "edit"},
                )
                id2 = r2.json()["record_id"]
                print(f"Register edit (V2) -> {r2.status_code}")

                r3 = client.post(
                    f"/records/{id2}/versions",
                    headers=hdr_a,
                    files={"file": ("v3.png", v3_bytes, "image/png")},
                    data={"registered_by": "demo-user", "relationship": "crop"},
                )
                id3 = r3.json()["record_id"]
                print(f"Register crop (V3) -> {r3.status_code}")

                hist = client.get(f"/records/{id3}/history", headers=hdr_a).json()
                print(
                    f"History -> length {hist['length']}, "
                    f"intact {hist['chain_valid']}"
                )

                me = client.get("/me/records", headers=hdr_a).json()
                rels = ", ".join(it["relationship"] for it in me["items"])
                print(f"My records -> {me['total']} (newest first: {rels})")

                other = client.get(f"/records/{id1}", headers=hdr_b)
                print(f"Another user reading V1 -> {other.status_code}")

                dup = client.post(
                    "/records",
                    headers=hdr_a,
                    files={"file": ("v1.png", v1_bytes, "image/png")},
                    data={"registered_by": "demo-user"},
                )
                print(f"Same file again -> {dup.status_code}")

                txt = client.post(
                    "/records",
                    headers=hdr_a,
                    files={"file": ("fake.png", b"not an image", "image/png")},
                    data={"registered_by": "demo-user"},
                )
                print(f"Text file as image -> {txt.status_code}")

                big = client.post(
                    "/records",
                    headers=hdr_a,
                    files={"file": ("big.png", b"\x00" * (1536 * 1024), "image/png")},
                    data={"registered_by": "demo-user"},
                )
                print(f"Oversized upload -> {big.status_code}")

                no_tok = client.get("/me/records")
                print(f"No token -> {no_tok.status_code}")

                left = len(list(req_tmp.iterdir()))
                print(f"Temp files left behind -> {left}")
        finally:
            tempfile.tempdir = old_tempdir
            if old_key_env is None:
                os.environ.pop("SIGNING_KEY_PATH", None)
            else:
                os.environ["SIGNING_KEY_PATH"] = old_key_env
            if old_max_env is None:
                os.environ.pop("MAX_UPLOAD_MB", None)
            else:
                os.environ["MAX_UPLOAD_MB"] = old_max_env

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
