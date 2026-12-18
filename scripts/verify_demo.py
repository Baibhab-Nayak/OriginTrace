"""Demonstration of public verification, key lookup, and rate limiting."""

import copy
import io
import json
import os
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter
from origintrace.core.hashing import sha256_bytes
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate


def _png_bytes(color: tuple[int, int, int], size: tuple[int, int]) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color=color).save(buf, format="PNG")
    return buf.getvalue()


def main() -> int:
    """Run the public verification and rate-limiting demonstration."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
        tmp_root = Path(tmp_dir)
        old_key_env = os.environ.get("SIGNING_KEY_PATH")
        old_pub_reg = os.environ.get("ORIGINTRACE_PUBLIC_REGISTRANT")

        try:
            key_path = tmp_root / "signing_key.pem"
            write_private_key_file(key_path, generate_private_key())
            os.environ["SIGNING_KEY_PATH"] = str(key_path)

            db_url = f"sqlite:///{(tmp_root / 'verify_demo.db').as_posix()}"
            migrate.upgrade_to_head(db_url)
            app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))

            img = _png_bytes((10, 20, 30), (32, 32))
            other_img = _png_bytes((99, 88, 77), (20, 20))

            with TestClient(app) as client:
                client.post(
                    "/auth/register",
                    json={"email": "demo@example.com", "password": "Demo-Pass-123"},
                )
                tok = client.post(
                    "/auth/login",
                    json={"email": "demo@example.com", "password": "Demo-Pass-123"},
                ).json()["access_token"]
                hdr = {"Authorization": f"Bearer {tok}"}

                reg = client.post(
                    "/records",
                    headers=hdr,
                    files={"file": ("orig.png", img, "image/png")},
                    data={"registered_by": "demo-user"},
                ).json()

                res_orig = client.post(
                    "/verify", files={"file": ("orig.png", img, "image/png")}
                ).json()
                print(
                    "Public verify (original file, no login) -> "
                    f"{res_orig['outcome']}"
                )

                res_hash = client.post(
                    "/verify/hash", json={"file_sha256": sha256_bytes(img)}
                ).json()
                print(
                    "Verify by fingerprint only (browser-side hashing) -> "
                    f"{res_hash['outcome']}"
                )

                res_changed = client.post(
                    "/verify",
                    files={"file": ("chg.png", img + b"\x00", "image/png")},
                ).json()
                print(f"Changed file (one byte) -> {res_changed['outcome']}")

                res_unreg = client.post(
                    "/verify",
                    files={"file": ("other.png", other_img, "image/png")},
                ).json()
                print(f"Unregistered image -> {res_unreg['outcome']}")

                env = reg["envelope"]
                res_rec = client.post(
                    "/verify/record",
                    files={"file": ("orig.png", img, "image/png")},
                    data={"record": json.dumps(env)},
                ).json()
                print(f"Verify with downloaded record -> {res_rec['outcome']}")

                tamp_env = copy.deepcopy(env)
                tamp_env["record"]["registered_by"] = "mallory"
                res_tamp = client.post(
                    "/verify/record",
                    files={"file": ("orig.png", img, "image/png")},
                    data={"record": json.dumps(tamp_env)},
                ).json()
                print(f"Record tampered -> {res_tamp['outcome']}")

                key_info = client.get(f"/keys/{reg['key_id']}").json()
                print(
                    f"Public key fetched -> key {key_info['key_id']} "
                    f"{key_info['algorithm']} {key_info['status']}"
                )

                bad_key = client.get("/keys/0000000000000000")
                print(f"Wrong key id -> {bad_key.status_code}")

            # Rate limit on /verify
            now = 500.0
            rl_verify = RateLimiter(
                rules={
                    "login_ip": (10, 300),
                    "login_email_failures": (5, 900),
                    "register_ip": (5, 3600),
                    "verify_ip": (3, 60),
                    "records_user": (60, 3600),
                },
                clock=lambda: now,
            )
            with TestClient(create_app(db_url, rate_limiter=rl_verify)) as rl_client:
                for _ in range(3):
                    rl_client.post(
                        "/verify/hash", json={"file_sha256": sha256_bytes(img)}
                    )
                r429 = rl_client.post(
                    "/verify/hash", json={"file_sha256": sha256_bytes(img)}
                )
                has_retry = "Retry-After" in r429.headers
                print(
                    f"Rate limit on /verify -> {r429.status_code} after 3 "
                    f"requests (Retry-After present: {has_retry})"
                )

            # Login lockout after failed attempts
            rl_login = RateLimiter(
                rules={
                    "login_ip": (20, 300),
                    "login_email_failures": (3, 900),
                    "register_ip": (5, 3600),
                    "verify_ip": (60, 60),
                    "records_user": (60, 3600),
                },
                clock=lambda: now,
            )
            with TestClient(create_app(db_url, rate_limiter=rl_login)) as login_client:
                for _ in range(3):
                    login_client.post(
                        "/auth/login",
                        json={
                            "email": "demo@example.com",
                            "password": "Wrong-Pass-123",
                        },
                    )
                locked = login_client.post(
                    "/auth/login",
                    json={"email": "demo@example.com", "password": "Demo-Pass-123"},
                )
                print(f"Login lockout after failed attempts -> {locked.status_code}")

            # Hidden registrant mode
            os.environ["ORIGINTRACE_PUBLIC_REGISTRANT"] = "hide"
            with TestClient(
                create_app(db_url, rate_limiter=RateLimiter(enabled=False))
            ) as hide_client:
                res_hide = hide_client.post(
                    "/verify/hash", json={"file_sha256": sha256_bytes(img)}
                ).json()
                hidden = res_hide["matches"][0]["registered_by"] is None
                print(f"Hidden registrant mode -> registered_by hidden: {hidden}")
        finally:
            if old_key_env is None:
                os.environ.pop("SIGNING_KEY_PATH", None)
            else:
                os.environ["SIGNING_KEY_PATH"] = old_key_env
            if old_pub_reg is None:
                os.environ.pop("ORIGINTRACE_PUBLIC_REGISTRANT", None)
            else:
                os.environ["ORIGINTRACE_PUBLIC_REGISTRANT"] = old_pub_reg

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
