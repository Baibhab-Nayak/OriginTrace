"""Full end-to-end backend hardening and cross-verifier demonstration."""

import concurrent.futures
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter
from origintrace.core.signing import generate_private_key, write_private_key_file
from origintrace.db import migrate

INDEPENDENT_SCRIPT = (
    Path(__file__).resolve().parent.parent
    / "docs"
    / "examples"
    / "verify_independent.py"
)


def _png_bytes(color: tuple[int, int, int], size: tuple[int, int]) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color=color).save(buf, format="PNG")
    return buf.getvalue()


def main() -> int:
    """Run the end-to-end OriginTrace demonstration."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
        tmp_root = Path(tmp_dir)
        old_key_env = os.environ.get("SIGNING_KEY_PATH")
        try:
            key_path = tmp_root / "signing_key.pem"
            write_private_key_file(key_path, generate_private_key())
            os.environ["SIGNING_KEY_PATH"] = str(key_path)

            db_url = f"sqlite:///{(tmp_root / 'e2e_demo.db').as_posix()}"
            migrate.upgrade_to_head(db_url)
            app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))

            img = _png_bytes((10, 20, 30), (32, 32))
            race_img = _png_bytes((40, 50, 60), (24, 24))
            inj_img = _png_bytes((70, 80, 90), (20, 20))
            inj_text = "'; DROP TABLE users;-- <script>alert(1)</script>"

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
                    files={"file": ("photo.png", img, "image/png")},
                    data={"registered_by": "demo-user"},
                ).json()
                rec_id = reg["record_id"]
                print(f"Registered through API -> record {rec_id[:8]}")

                pub_res = client.post(
                    "/verify", files={"file": ("photo.png", img, "image/png")}
                ).json()
                print(f"Public verification -> {pub_res['outcome']}")

                key_data = client.get(f"/keys/{reg['key_id']}").json()
                img_file = tmp_root / "photo.png"
                rec_file = tmp_root / "photo.origintrace.json"
                pub_file = tmp_root / "server.pub.pem"
                img_file.write_bytes(img)
                rec_file.write_text(
                    json.dumps(reg["envelope"], indent=2), encoding="utf-8"
                )
                pub_file.write_text(key_data["public_key_pem"], encoding="utf-8")

                ind = subprocess.run(
                    [
                        sys.executable,
                        str(INDEPENDENT_SCRIPT),
                        str(img_file),
                        str(rec_file),
                        str(pub_file),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                ind_outcome = ind.stdout.splitlines()[0].split(": ", 1)[1]
                print(f"Independent verifier (no OriginTrace code) -> {ind_outcome}")

                cli_p = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "origintrace",
                        "verify",
                        str(img_file),
                        str(rec_file),
                        "--public-key",
                        str(pub_file),
                        "--json",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                cli_outcome = json.loads(cli_p.stdout)["outcome"]
                print(
                    "OriginTrace CLI with the public key from the API -> "
                    f"{cli_outcome}"
                )

                def _race(_i: int) -> int:
                    with TestClient(app) as tc:
                        return tc.post(
                            "/records",
                            headers=hdr,
                            files={"file": ("race.png", race_img, "image/png")},
                            data={"registered_by": "demo-user"},
                        ).status_code

                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                    statuses = list(pool.map(_race, range(6)))
                created = statuses.count(201)
                rejected = statuses.count(409)
                errors = sum(1 for s in statuses if s >= 500)
                print(
                    f"Concurrent duplicate registrations -> {created} created, "
                    f"{rejected} rejected, {errors} errors"
                )

                bomb_buf = io.BytesIO()
                Image.new("1", (20000, 10000), color=0).save(
                    bomb_buf, format="PNG"
                )
                bomb_res = client.post(
                    "/records",
                    headers=hdr,
                    files={"file": ("bomb.png", bomb_buf.getvalue(), "image/png")},
                    data={"registered_by": "demo-user"},
                )
                print(f"Decompression-bomb image -> {bomb_res.status_code}")

                inj_res = client.post(
                    "/records",
                    headers=hdr,
                    files={"file": ("inj.png", inj_img, "image/png")},
                    data={"registered_by": inj_text, "note": inj_text},
                )
                literal_ok = (
                    inj_res.status_code == 201
                    and inj_res.json()["envelope"]["record"]["registered_by"]
                    == inj_text
                )
                print(f"Injection text stored literally -> {literal_ok}")

            now = 100.0
            rl = RateLimiter(
                rules={
                    "login_ip": (2, 300),
                    "login_email_failures": (20, 900),
                    "register_ip": (5, 3600),
                    "verify_ip": (60, 60),
                    "records_user": (60, 3600),
                },
                clock=lambda: now,
            )
            with TestClient(create_app(db_url, rate_limiter=rl)) as rl_client:
                for i in range(2):
                    rl_client.post(
                        "/auth/login",
                        headers={"X-Forwarded-For": f"198.51.100.{i + 1}"},
                        json={"email": "nobody@ex.com", "password": "Wrong-Pass-123"},
                    )
                r429 = rl_client.post(
                    "/auth/login",
                    headers={"X-Forwarded-For": "198.51.100.99"},
                    json={"email": "nobody@ex.com", "password": "Wrong-Pass-123"},
                )
                print(
                    "Forged X-Forwarded-For ignored by rate limit -> "
                    f"{r429.status_code}"
                )

            with TestClient(
                create_app(db_url, rate_limiter=RateLimiter(enabled=False))
            ) as restarted:
                res_restart = restarted.post(
                    "/verify", files={"file": ("photo.png", img, "image/png")}
                ).json()
                print(
                    "Server restarted (new app, same database) -> "
                    f"{res_restart['outcome']}"
                )
        finally:
            if old_key_env is None:
                os.environ.pop("SIGNING_KEY_PATH", None)
            else:
                os.environ["SIGNING_KEY_PATH"] = old_key_env

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
