"""Account administration from the command line.

Used when self-registration is disabled (IIOT_ALLOW_REGISTRATION=false):

    python -m backend.manage create-user analyst
    python -m backend.manage set-password analyst
    python -m backend.manage list-users

Passwords are read with a hidden prompt (never from the command line, where
they would be kept in the shell history) and stored as salted hashes, exactly
like the registration page does.
"""

import argparse
import getpass
import sys

from werkzeug.security import generate_password_hash

from backend.config import Settings
from backend.database import db
from backend.routes.auth import MINIMUM_PASSWORD, USERNAME_PATTERN


def read_password():
    password = getpass.getpass("Password: ")
    if len(password) < MINIMUM_PASSWORD:
        raise ValueError(f"Password must contain at least {MINIMUM_PASSWORD} characters.")
    if getpass.getpass("Repeat password: ") != password:
        raise ValueError("The passwords do not match.")
    return password


def main(argv=None):
    parser = argparse.ArgumentParser(description="Manage dashboard accounts.")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create-user", help="create an account")
    create.add_argument("username")
    reset = commands.add_parser("set-password", help="change an account's password")
    reset.add_argument("username")
    commands.add_parser("list-users", help="list accounts")
    arguments = parser.parse_args(argv)

    settings = Settings()
    db.init_db(settings.database_path)
    try:
        if arguments.command == "list-users":
            for user in db.list_users(settings.database_path):
                print(f"{user['id']:>4}  {user['username']:<32}  created {user['created_at']}")
            return 0
        if not USERNAME_PATTERN.fullmatch(arguments.username):
            raise ValueError("Username must be 3-32 letters, numbers or underscores.")
        password_hash = generate_password_hash(read_password())
        if arguments.command == "create-user":
            db.create_user(settings.database_path, arguments.username, password_hash)
            print(f"Created user {arguments.username!r}.")
        else:
            db.set_password(settings.database_path, arguments.username, password_hash)
            print(f"Password changed for {arguments.username!r}.")
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
