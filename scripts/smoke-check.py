#!/usr/bin/env python3
"""Verify that the CVE API can fetch, persist, search, and report sync status."""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request


BASE_URL = os.environ.get(
    "CVE_API_BASE_URL",
    "http://127.0.0.1:8080/api/v1/cves",
).rstrip("/")
CVE_ID = "CVE-2021-44228"
TIMEOUT_SECONDS = 30


def get_json(path):
    request = urllib.request.Request(
        BASE_URL + path,
        headers={"Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            data = json.loads(response.read())
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"HTTP {error.code} from {request.full_url}") from error
    except urllib.error.URLError as error:
        raise RuntimeError(f"Cannot reach {request.full_url}: {error.reason}") from error
    except json.JSONDecodeError as error:
        raise RuntimeError(f"Invalid JSON from {request.full_url}") from error

    if not isinstance(data, dict):
        raise RuntimeError(f"Expected a JSON object from {request.full_url}")
    return data


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    record = get_json("/" + CVE_ID)
    require(record.get("id") == CVE_ID, "The CVE endpoint returned the wrong ID")
    for field in ("title", "summary", "severity"):
        require(
            isinstance(record.get(field), str) and record[field].strip(),
            f"The CVE response is missing a non-empty '{field}'",
        )
    print(f"PASS: fetched {CVE_ID} with title, summary, and severity")

    query = urllib.parse.urlencode(
        {"page": 0, "size": 10, "query": CVE_ID}
    )
    page = get_json("?" + query)
    records = page.get("records")
    require(isinstance(records, list), "The page response has no records list")
    require(
        any(isinstance(item, dict) and item.get("id") == CVE_ID for item in records),
        f"{CVE_ID} was not found in the saved CVE search results",
    )
    print(f"PASS: found {CVE_ID} in the paginated search results")

    sync_status = get_json("/sync/status")
    required_status_fields = (
        "running",
        "lastSuccessfulSyncAt",
        "lastError",
        "lastSyncRecordCount",
    )
    require(
        all(field in sync_status for field in required_status_fields),
        "The sync status response is missing expected fields",
    )
    require(
        isinstance(sync_status["running"], bool),
        "The sync status 'running' field is not a boolean",
    )
    print("PASS: sync status endpoint returned the expected fields")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, urllib.error.URLError) as error:
        print(f"Smoke check failed: {error}", file=sys.stderr)
        sys.exit(1)
