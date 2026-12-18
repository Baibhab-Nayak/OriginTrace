"""Interactive demonstration of the OriginTrace API and auth lifecycle."""

import argparse
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from origintrace.api.main import create_app
from origintrace.db import migrate


def main() -> int:
    """Run the OriginTrace API demonstration against a temporary database."""
    parser = argparse.ArgumentParser(
        description="Demonstrate OriginTrace API health and auth endpoints."
    )
    parser.parse_args()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
        db_file = Path(tmp_dir) / "api_demo.db"
        db_url = f"sqlite:///{db_file.as_posix()}"
        migrate.upgrade_to_head(db_url)
        app = create_app(db_url)

        with TestClient(app) as client:
            health = client.get("/health")
            print(f"Health -> {health.status_code} {health.json()['status']}")

            email = "demo@example.com"
            password = "Demo-Password-123"
            reg = client.post(
                "/auth/register", json={"email": email, "password": password}
            )
            print(f"Register -> {reg.status_code}")

            dup = client.post(
                "/auth/register", json={"email": email, "password": password}
            )
            print(f"Duplicate register -> {dup.status_code}")

            short_pw = "short"
            short = client.post(
                "/auth/register", json={"email": email, "password": short_pw}
            )
            echoed = short_pw in short.text
            echo_note = "password echoed" if echoed else "password not echoed"
            print(f"Short password -> {short.status_code} ({echo_note})")

            bad_pw = client.post(
                "/auth/login",
                json={"email": email, "password": "Wrong-Password-123"},
            )
            print(f"Login wrong password -> {bad_pw.status_code}")

            bad_email = client.post(
                "/auth/login",
                json={"email": "nobody@example.com", "password": password},
            )
            same_msg = (
                bad_pw.json()["error"]["message"]
                == bad_email.json()["error"]["message"]
            )
            print(
                f"Login unknown email -> {bad_email.status_code} "
                f"(same message: {same_msg})"
            )

            login = client.post(
                "/auth/login", json={"email": email, "password": password}
            )
            token = login.json()["access_token"]
            is_hashed = token.encode("utf-8") not in db_file.read_bytes()
            hash_status = "stored as hash only" if is_hashed else "NOT hashed"
            print(
                f"Login -> {login.status_code} (token received, {hash_status})"
            )

            headers = {"Authorization": f"Bearer {token}"}
            me = client.get("/auth/me", headers=headers)
            print(f"Me -> {me.status_code} {me.json()['email']}")

            me_unauth = client.get("/auth/me")
            print(f"Me without token -> {me_unauth.status_code}")

            logout = client.post("/auth/logout", headers=headers)
            print(f"Logout -> {logout.status_code}")

            me_after = client.get("/auth/me", headers=headers)
            print(f"Me after logout -> {me_after.status_code}")

            print(f"Schema version -> {migrate.current_revision(db_url)}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
