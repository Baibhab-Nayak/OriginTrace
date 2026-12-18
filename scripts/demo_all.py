"""End-to-end OriginTrace demonstration script using an isolated temp directory."""

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter
from origintrace.db import migrate

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "origintrace", *args],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _run_script(
    script: Path, args: list[str], env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run OriginTrace end-to-end demo.")
    parser.add_argument("image", nargs="?", help="Optional image file to use.")
    args = parser.parse_args(argv)

    passed = 0

    def _step(name: str, ok: bool) -> bool:
        nonlocal passed
        if ok:
            passed += 1
            print(f"[ok] {name}")
            return True
        print(f"[FAILED] {name}")
        return False

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
        tmp = Path(tmp_dir)
        key_path = tmp / "keys" / "signing_key.pem"
        pub_path = key_path.with_suffix(".pub.pem")
        db_path = tmp / "origintrace.db"
        db_url = f"sqlite:///{db_path.as_posix()}"

        env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "TEMP": str(tmp),
            "TMP": str(tmp),
            "PYTHONPATH": str(_REPO_ROOT / "src"),
            "SIGNING_KEY_PATH": str(key_path),
            "DATABASE_URL": db_url,
            "ORIGINTRACE_RATE_LIMIT": "false",
        }

        img1 = tmp / "orig.png"
        if args.image:
            shutil.copy2(Path(args.image), img1)
        else:
            Image.new("RGB", (256, 256), color=(24, 96, 128)).save(img1, format="PNG")

        img2 = tmp / "edit.png"
        Image.new("RGB", (256, 256), color=(50, 120, 140)).save(img2, format="PNG")
        img3 = tmp / "crop.png"
        Image.new("RGB", (128, 128), color=(50, 120, 140)).save(img3, format="PNG")

        # 1. keygen
        if not _step("keygen", _run_cli(["keygen"], env).returncode == 0):
            return 1

        # 2. register original
        r1 = tmp / "orig.origintrace.json"
        if not _step(
            "register original",
            _run_cli(
                ["register", str(img1), "--by", "DemoUser", "--out", str(r1)], env
            ).returncode
            == 0,
        ):
            return 1

        # 3. verify exact (0), 1-byte altered (1), tampered record (2)
        altered = tmp / "altered.png"
        altered.write_bytes(img1.read_bytes() + b"\x00")
        tampered_rec = tmp / "tampered.origintrace.json"
        env_data = json.loads(r1.read_text(encoding="utf-8"))
        env_data["record"]["registered_by"] = "Mallory"
        tampered_rec.write_text(json.dumps(env_data), encoding="utf-8")

        v_ok = (
            _run_cli(["verify", str(img1), str(r1)], env).returncode == 0
            and _run_cli(["verify", str(altered), str(r1)], env).returncode == 1
            and _run_cli(["verify", str(img1), str(tampered_rec)], env).returncode == 2
        )
        if not _step("verify exact / altered / tampered", v_ok):
            return 1

        # 4. edit and crop with --parent; chain (0) and missing middle (2)
        r2 = tmp / "edit.origintrace.json"
        r3 = tmp / "crop.origintrace.json"
        c_ok = (
            _run_cli(
                [
                    "register",
                    str(img2),
                    "--by",
                    "DemoUser",
                    "--parent",
                    str(r1),
                    "--relationship",
                    "edit",
                    "--out",
                    str(r2),
                ],
                env,
            ).returncode
            == 0
            and _run_cli(
                [
                    "register",
                    str(img3),
                    "--by",
                    "DemoUser",
                    "--parent",
                    str(r2),
                    "--relationship",
                    "crop",
                    "--out",
                    str(r3),
                ],
                env,
            ).returncode
            == 0
            and _run_cli(["chain", str(r1), str(r2), str(r3)], env).returncode == 0
            and _run_cli(["chain", str(r1), str(r3)], env).returncode == 2
        )
        if not _step("version chain and missing-link check", c_ok):
            return 1

        # 5. independent verifiers agree with CLI
        ind_file = _REPO_ROOT / "docs" / "examples" / "verify_independent.py"
        ind_chain = _REPO_ROOT / "docs" / "examples" / "verify_chain_independent.py"
        i_ok = (
            _run_script(ind_file, [str(img1), str(r1), str(pub_path)], env).returncode
            == 0
            and _run_script(
                ind_file, [str(altered), str(r1), str(pub_path)], env
            ).returncode
            == 1
            and _run_script(
                ind_file, [str(img1), str(tampered_rec), str(pub_path)], env
            ).returncode
            == 2
            and _run_script(
                ind_chain,
                ["--key", str(pub_path), str(r1), str(r2), str(r3)],
                env,
            ).returncode
            == 0
            and _run_script(
                ind_chain, ["--key", str(pub_path), str(r1), str(r3)], env
            ).returncode
            == 2
        )
        if not _step("independent verifiers agree", i_ok):
            return 1

        # 6. API flow
        os.environ["SIGNING_KEY_PATH"] = str(key_path)
        os.environ["DATABASE_URL"] = db_url
        migrate.upgrade_to_head(db_url)
        app = create_app(db_url, rate_limiter=RateLimiter(enabled=False))
        api_ok = False
        with TestClient(app) as client:
            reg = client.post(
                "/auth/register",
                json={"email": "demo@example.com", "password": "DemoPassword123!"},
            )
            tok = client.post(
                "/auth/login",
                json={"email": "demo@example.com", "password": "DemoPassword123!"},
            ).json()["access_token"]
            with img1.open("rb") as fh:
                up = client.post(
                    "/records",
                    headers={"Authorization": f"Bearer {tok}"},
                    files={"file": ("orig.png", fh, "image/png")},
                    data={"registered_by": "DemoUser"},
                )
            with img1.open("rb") as fh:
                ver = client.post(
                    "/verify", files={"file": ("orig.png", fh, "image/png")}
                )
            keys = client.get("/keys")
            api_ok = (
                reg.status_code == 201
                and up.status_code == 201
                and ver.status_code == 200
                and ver.json()["outcome"] == "exact_match"
                and keys.status_code == 200
                and len(keys.json()["keys"]) == 1
            )
        if not _step("API register, verify, and list keys", api_ok):
            return 1

        # 7. audit clean, then tamper copy -> finding
        db_copy = tmp / "tampered.db"
        shutil.copy2(db_path, db_copy)
        conn = sqlite3.connect(str(db_copy))
        conn.execute("UPDATE records SET signature = 'AAAA'")
        conn.commit()
        conn.close()
        tamper_env = {**env, "DATABASE_URL": f"sqlite:///{db_copy.as_posix()}"}
        a_ok = (
            _run_cli(["audit"], env).returncode == 0
            and _run_cli(["audit"], tamper_env).returncode == 2
        )
        if not _step("audit clean and tampered copy", a_ok):
            return 1

        # 8. backup passes restore-check; 1-byte flip fails restore-check
        bdir = tmp / "backup"
        b_ok = (
            _run_cli(["backup", "--out", str(bdir)], env).returncode == 0
            and _run_cli(["restore-check", str(bdir)], env).returncode == 0
        )
        raw_b = bytearray((bdir / "origintrace.db").read_bytes())
        raw_b[-1] ^= 0xFF
        (bdir / "origintrace.db").write_bytes(bytes(raw_b))
        b_ok = b_ok and (_run_cli(["restore-check", str(bdir)], env).returncode == 2)
        if not _step("backup and restore-check", b_ok):
            return 1

    print(f"Demo complete: {passed} steps passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
