#!/usr/bin/env python3

import argparse
import getpass
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional


MIN_PASSWORD_LENGTH = 12


class CliError(Exception):
    pass


def api_request(
    base_url: str,
    path: str,
    method: str = "GET",
    token: Optional[str] = None,
    body: Optional[Dict[str, str]] = None,
) -> Any:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")

    request = urllib.request.Request(
        base_url + path,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            response_body = response.read()
    except urllib.error.HTTPError as error:
        response_body = error.read().decode("utf-8", errors="replace")
        try:
            message = json.loads(response_body).get("message", response_body)
        except (json.JSONDecodeError, AttributeError):
            message = response_body or error.reason
        raise CliError("HTTP {}: {}".format(error.code, message)) from None
    except urllib.error.URLError as error:
        raise CliError("Could not connect to {}: {}".format(base_url, error.reason)) from None

    if not response_body:
        return None
    try:
        return json.loads(response_body)
    except json.JSONDecodeError:
        raise CliError("Backend returned invalid JSON") from None


def read_password() -> str:
    password = getpass.getpass("New password (at least 12 characters): ")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise CliError("Password must contain at least 12 characters")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        raise CliError("Passwords do not match")
    return password


def authenticate(base_url: str) -> str:
    username = input("Admin username: ").strip()
    password = getpass.getpass("Admin password: ")
    response = api_request(
        base_url,
        "/api/v1/auth/login",
        method="POST",
        body={"username": username, "password": password},
    )
    token = response.get("accessToken")
    if not token:
        raise CliError("Login response did not contain an access token")

    current_user = api_request(base_url, "/api/v1/auth/me", token=token)
    if "ADMIN" not in current_user.get("roles", []):
        raise CliError("This operation requires an ADMIN account")
    return token


def add_arguments() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Manage CVE backend users through its authenticated API."
    )
    parser.add_argument(
        "--url",
        default=os.environ.get("CVE_BACKEND_URL", "http://localhost:8080"),
        help="Backend base URL (default: %(default)s)",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="List users")

    create = commands.add_parser("create", help="Create a user")
    create.add_argument("username")
    create.add_argument("role", choices=("USER", "ADMIN"))

    replace = commands.add_parser("replace", help="Create or replace a user's password and role")
    replace.add_argument("username")
    replace.add_argument("role", choices=("USER", "ADMIN"))

    set_role = commands.add_parser("set-role", help="Change a user's role")
    set_role.add_argument("username")
    set_role.add_argument("role", choices=("USER", "ADMIN"))

    set_password = commands.add_parser("set-password", help="Change a user's password")
    set_password.add_argument("username")

    delete = commands.add_parser("delete", help="Delete a user and revoke their access")
    delete.add_argument("username")
    return parser


def run(args: argparse.Namespace) -> None:
    base_url = args.url.rstrip("/")
    parsed_url = urllib.parse.urlsplit(base_url)
    if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
        raise CliError("Backend URL must start with http:// or https://")

    token = authenticate(base_url)
    if args.command == "list":
        users = api_request(base_url, "/api/v1/admin/users", token=token)
        if not users:
            print("No users found")
            return
        for user in users:
            print(
                "{} enabled={} roles={}".format(
                    user["username"],
                    user["enabled"],
                    ",".join(user["roles"]),
                )
            )
        return

    username_path = urllib.parse.quote(args.username, safe="")
    if args.command == "create":
        password = read_password()
        user = api_request(
            base_url,
            "/api/v1/admin/users",
            method="POST",
            token=token,
            body={"username": args.username, "password": password, "role": args.role},
        )
        print("Created {} with role {}".format(user["username"], args.role))
        return

    if args.command == "replace":
        password = read_password()
        user = api_request(
            base_url,
            "/api/v1/admin/users/" + username_path,
            method="PUT",
            token=token,
            body={"password": password, "role": args.role},
        )
        print("Saved {} with role {}".format(user["username"], args.role))
        return

    if args.command == "set-role":
        api_request(
            base_url,
            "/api/v1/admin/users/{}/role".format(username_path),
            method="PATCH",
            token=token,
            body={"role": args.role},
        )
        print("Updated role for {}".format(args.username))
        return

    if args.command == "set-password":
        password = read_password()
        api_request(
            base_url,
            "/api/v1/admin/users/{}/password".format(username_path),
            method="PATCH",
            token=token,
            body={"password": password},
        )
        print("Updated password for {}".format(args.username))
        return

    confirmation = input("Delete user {}? [y/N]: ".format(args.username))
    if confirmation.lower() != "y":
        print("Cancelled")
        return
    api_request(
        base_url,
        "/api/v1/admin/users/" + username_path,
        method="DELETE",
        token=token,
    )
    print("Deleted {}".format(args.username))


def main() -> int:
    parser = add_arguments()
    args = parser.parse_args()
    try:
        run(args)
    except CliError as error:
        print("Error: {}".format(error), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled", file=sys.stderr)
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
