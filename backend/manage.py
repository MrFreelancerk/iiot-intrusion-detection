"""Account and data administration from the command line.

Used when self-registration is disabled (IIOT_ALLOW_REGISTRATION=false):

    python -m backend.manage create-user analyst
    python -m backend.manage set-password analyst
    python -m backend.manage list-users

Passwords are read with a hidden prompt (never from the command line, where
they would be kept in the shell history) and stored as salted hashes, exactly
like the registration page does.

Records that earlier captures judged while learning normal traffic were stored
without a mark. This finds them, and with --apply marks them so the dashboard
leaves them out (a backup of the database is written first; --undo reverses it):

    python -m backend.manage learning-periods
    python -m backend.manage learning-periods --apply
    python -m backend.manage learning-periods --undo
"""

import argparse
import getpass
import sys
from datetime import datetime, timezone

from werkzeug.security import generate_password_hash

from backend.config import DISPLAY_TIMEZONE, Settings
from backend.database import db
from backend.routes.auth import MINIMUM_PASSWORD, USERNAME_PATTERN


def read_password():
    password = getpass.getpass("Password: ")
    if len(password) < MINIMUM_PASSWORD:
        raise ValueError(f"Password must contain at least {MINIMUM_PASSWORD} characters.")
    if getpass.getpass("Repeat password: ") != password:
        raise ValueError("The passwords do not match.")
    return password


def _clock(text):
    return datetime.fromisoformat(text).astimezone(DISPLAY_TIMEZONE).strftime("%d %b %Y %H:%M:%S")


def learning_periods(settings, apply=False, undo=False):
    """Report, mark or unmark the learning periods of earlier captures."""
    path = settings.database_path
    if apply or undo:
        stamp = datetime.now(timezone.utc).astimezone(DISPLAY_TIMEZONE).strftime("%Y%m%d-%H%M%S")
        backup = db.backup_database(path, path.with_name(f"{path.stem}.backup-{stamp}{path.suffix}"))
        print(f"Backup written to {backup}")
    if undo:
        print(f"Unmarked {db.unmark_inferred_learning(path)} batches; they count as ordinary records again.")
        return 0
    found = db.find_learning_periods(path)
    print(f"Learning periods found from the limits they produced ({db.LEGACY_LEARNING_SECONDS} s each, IST):")
    for period in found["periods"]:
        print(f"  {_clock(period['start'])} to {_clock(period['end'])[-8:]}  {period['origin'] or 'unknown':9}"
              f"  {period['records']:6} records, {period['attacks']:6} called attacks,"
              f" {period['unmarked_batches']:6} batches not yet marked")
    for period in found["skipped"]:
        print(f"  skipped: ended {_clock(period['end'])} ({period['reason']})")
    if not found["periods"]:
        print("  none")
    if apply:
        marked = db.mark_learning_periods(path, found["periods"])
        print(f"Marked {marked} batches as judged while learning. The dashboard leaves them out.")
    elif any(period["unmarked_batches"] for period in found["periods"]):
        print("Nothing was changed. Run again with --apply to mark them.")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Manage dashboard accounts and stored records.")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create-user", help="create an account")
    create.add_argument("username")
    reset = commands.add_parser("set-password", help="change an account's password")
    reset.add_argument("username")
    commands.add_parser("list-users", help="list accounts")
    periods = commands.add_parser(
        "learning-periods", help="find records of earlier captures judged while learning normal traffic")
    action = periods.add_mutually_exclusive_group()
    action.add_argument("--apply", action="store_true", help="mark them (a backup is written first)")
    action.add_argument("--undo", action="store_true", help="remove the marks this command set")
    arguments = parser.parse_args(argv)

    settings = Settings()
    db.init_db(settings.database_path)
    try:
        if arguments.command == "learning-periods":
            return learning_periods(settings, apply=arguments.apply, undo=arguments.undo)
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
