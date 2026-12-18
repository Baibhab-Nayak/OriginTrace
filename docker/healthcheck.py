"""Container healthcheck script probing /api/health."""

import json
import sys
import urllib.error
import urllib.request


def main() -> int:
    try:
        with urllib.request.urlopen(
            "http://127.0.0.1:8000/api/health", timeout=3
        ) as resp:
            if resp.status != 200:
                return 1
            data = json.loads(resp.read().decode("utf-8"))
            return 0 if data.get("status") == "ok" else 1
    except (urllib.error.URLError, OSError, ValueError):
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
