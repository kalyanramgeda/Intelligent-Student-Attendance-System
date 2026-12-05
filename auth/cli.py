"""Command-line tools for whoever runs the server.

    flask --app app create-admin USERNAME     create an administrator (e.g. the first one)
    flask --app app reset-password USERNAME   set a new password if one has been forgotten

There are no default accounts or passwords: the first administrator is created here.
"""

import click

from . import accounts, db, passwords, sessions


def _prompt_for_password(username):
    while True:
        password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
        problems = passwords.password_problems(password, username)
        if not problems:
            return password
        for problem in problems:
            click.echo(f"  - {problem}", err=True)


def register(app):
    @app.cli.command("create-admin")
    @click.argument("username")
    def create_admin(username):
        """Create an administrator account."""
        username = accounts.normalize_username(username)
        problem = accounts.username_problem(username)
        if problem:
            raise click.ClickException(problem)
        if accounts.find_user(username):
            raise click.ClickException(
                f"User {username!r} already exists. Use reset-password to change its password."
            )

        password = _prompt_for_password(username)
        accounts.create_user(username, password, "admin", must_change_password=False)
        db.audit("user_created", target=username, detail="role=admin, from the command line")
        click.echo(f"Administrator {username!r} created. Start the app and sign in at /login.")

    @app.cli.command("reset-password")
    @click.argument("username")
    def reset_password(username):
        """Set a new password for an account, unlock it and sign it out everywhere."""
        username = accounts.normalize_username(username)
        user = accounts.find_user(username)
        if user is None:
            raise click.ClickException(f"There is no user called {username!r}.")

        password = _prompt_for_password(username)
        accounts.set_password(user["id"], password, must_change_password=False)
        sessions.revoke_user_sessions(user["id"])
        db.audit("password_reset", target=username, detail="from the command line")
        click.echo(f"Password for {username!r} changed; the account is unlocked "
                   "and signed out everywhere.")
