"""Tests for RateLimiter, client_ip, and API rate limiting / login throttling."""

import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from origintrace import security
from origintrace.api.errors import ApiError
from origintrace.api.main import create_app
from origintrace.api.ratelimit import RateLimiter, client_ip


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class _FakeClient:
    def __init__(self, host: str) -> None:
        self.host = host


class _FakeRequest:
    def __init__(self, host: str | None, headers: dict[str, str] | None = None) -> None:
        self.client = _FakeClient(host) if host is not None else None
        self.headers = headers or {}


def test_rate_limiter_window_retry_after_consume_hit_reset_and_bounds() -> None:
    """Verify sliding window, Retry-After, consume/hit/reset, and max_keys."""
    clock = _FakeClock(100.0)
    limiter = RateLimiter(rules={"a": (2, 10), "b": (1, 10)}, clock=clock, max_keys=3)

    limiter.check("a", "k1")
    clock.now += 2.0
    limiter.check("a", "k1")

    with pytest.raises(ApiError) as exc_info:
        limiter.check("a", "k1")
    assert exc_info.value.status_code == 429
    assert exc_info.value.code == "rate_limited"
    assert int(exc_info.value.headers["Retry-After"]) == 8

    # Separate key and separate bucket are independent
    limiter.check("a", "k2")
    limiter.check("b", "k1")

    # Advance past oldest event (100 + 10 = 110)
    clock.now = 110.0
    limiter.check("a", "k1", consume=False)
    limiter.check("a", "k1")

    limiter.reset("a", "k1")
    limiter.hit("a", "k1")
    limiter.check("a", "k1")

    with pytest.raises(KeyError):
        limiter.check("unknown", "k1")

    disabled = RateLimiter(rules={"a": (1, 10)}, enabled=False, clock=clock)
    disabled.check("a", "k1")
    disabled.check("a", "k1")

    # Memory bound eviction
    for idx in range(10):
        limiter.check("b", f"evict-{idx}")
    assert len(limiter._store) <= 3


def test_rate_limiter_thread_safety() -> None:
    """Verify 8 threads x 20 checks against (50, 60) yields 50 successes."""
    limiter = RateLimiter(rules={"t": (50, 60)})
    successes = 0
    lock = threading.Lock()

    def _worker() -> None:
        nonlocal successes
        local_ok = 0
        for _ in range(20):
            try:
                limiter.check("t", "shared")
                local_ok += 1
            except ApiError:
                pass
        with lock:
            successes += local_ok

    threads = [threading.Thread(target=_worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert successes == 50


def test_client_ip_resolution() -> None:
    """Verify socket fallback and validated X-Forwarded-For handling."""
    req = _FakeRequest("10.0.0.1", {"X-Forwarded-For": "203.0.113.5, 10.0.0.2"})
    assert client_ip(req, trust_forwarded_for=False) == "10.0.0.1"
    assert client_ip(req, trust_forwarded_for=True) == "203.0.113.5"

    bad_xff = _FakeRequest("10.0.0.1", {"X-Forwarded-For": "not-an-ip"})
    assert client_ip(bad_xff, trust_forwarded_for=True) == "10.0.0.1"
    empty_xff = _FakeRequest("10.0.0.1", {"X-Forwarded-For": ""})
    assert client_ip(empty_xff, trust_forwarded_for=True) == "10.0.0.1"


def test_api_rate_limits_and_login_throttling(
    db_url: str, signing_key_path: Path, make_png
) -> None:
    """Verify API 429 responses, login email throttling, and per-user limits."""
    _ = signing_key_path
    clock = _FakeClock(1000.0)
    strict_rules = {
        "login_ip": (10, 300),
        "login_email_failures": (5, 900),
        "register_ip": (2, 3600),
        "verify_ip": (2, 60),
        "records_user": (1, 3600),
    }
    limiter = RateLimiter(rules=strict_rules, clock=clock)
    app = create_app(db_url, rate_limiter=limiter)

    with TestClient(app) as client:
        # /verify/hash limit
        h = "a" * 64
        assert client.post("/verify/hash", json={"file_sha256": h}).status_code == 200
        assert client.post("/verify/hash", json={"file_sha256": h}).status_code == 200
        r429 = client.post("/verify/hash", json={"file_sha256": h})
        assert r429.status_code == 429
        assert "Retry-After" in r429.headers
        assert r429.headers["X-Content-Type-Options"] == "nosniff"
        assert r429.json()["error"]["code"] == "rate_limited"

        # Register limit (2)
        pw = "Strong-Pass-123"
        assert (
            client.post(
                "/auth/register", json={"email": "a@ex.com", "password": pw}
            ).status_code
            == 201
        )
        assert (
            client.post(
                "/auth/register", json={"email": "b@ex.com", "password": pw}
            ).status_code
            == 201
        )
        assert (
            client.post(
                "/auth/register", json={"email": "c@ex.com", "password": pw}
            ).status_code
            == 429
        )

        # Per-user records_user limit (1)
        tok_a = client.post(
            "/auth/login", json={"email": "a@ex.com", "password": pw}
        ).json()["access_token"]
        tok_b = client.post(
            "/auth/login", json={"email": "b@ex.com", "password": pw}
        ).json()["access_token"]
        png_bytes = make_png((1, 2, 3), (16, 16))
        assert (
            client.post(
                "/records",
                headers={"Authorization": f"Bearer {tok_a}"},
                files={"file": ("a.png", png_bytes, "image/png")},
                data={"registered_by": "a"},
            ).status_code
            == 201
        )
        assert (
            client.post(
                "/records",
                headers={"Authorization": f"Bearer {tok_a}"},
                files={"file": ("a2.png", make_png((4, 5, 6), (16, 16)), "image/png")},
                data={"registered_by": "a"},
            ).status_code
            == 429
        )
        assert (
            client.post(
                "/records",
                headers={"Authorization": f"Bearer {tok_b}"},
                files={"file": ("b.png", png_bytes, "image/png")},
                data={"registered_by": "b"},
            ).status_code
            == 201
        )

        # Email failure throttling (5 failures -> 6th is 429 even with correct pw)
        for _ in range(5):
            assert (
                client.post(
                    "/auth/login",
                    json={"email": "a@ex.com", "password": "Wrong-Password-123"},
                ).status_code
                == 401
            )
        locked = client.post("/auth/login", json={"email": "a@ex.com", "password": pw})
        assert locked.status_code == 429

        # Reset per-IP login window (300s) before testing unknown-email throttling
        clock.now += 301.0

        # Unknown email also throttles identically
        for _ in range(5):
            r_unk = client.post(
                "/auth/login",
                json={"email": "nobody@ex.com", "password": "Wrong-Password-123"},
            )
            assert r_unk.status_code == 401
        locked_unk = client.post(
            "/auth/login",
            json={"email": "nobody@ex.com", "password": "Wrong-Password-123"},
        )
        assert locked_unk.status_code == 429
        assert locked_unk.json() == locked.json()

        # Email text never appears in limiter's store keys
        store_keys = " ".join(k for _b, k in limiter._store)
        assert "a@ex.com" not in store_keys
        assert "nobody@ex.com" not in store_keys

        # Advance window & verify login_ip (10)
        clock.now += 1000.0
        assert (
            client.post(
                "/auth/login", json={"email": "b@ex.com", "password": pw}
            ).status_code
            == 200
        )
        for _ in range(9):
            client.post("/auth/login", json={"email": "b@ex.com", "password": pw})
        assert (
            client.post(
                "/auth/login", json={"email": "b@ex.com", "password": pw}
            ).status_code
            == 429
        )
        _ = security.SCRYPT_N
