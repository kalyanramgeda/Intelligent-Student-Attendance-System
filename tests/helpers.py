"""Small helpers shared by the test modules."""

PASSWORD = "correct horse battery staple"
NEW_PASSWORD = "maple river lantern 42"

# What a browser sends when navigating; fetch() calls send */* and get JSON errors instead.
HTML = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}


def csrf_token(client):
    with client.session_transaction() as session:
        return session.get("csrf_token")


def login(client, username, password=PASSWORD, next_url=None):
    client.get("/login", headers=HTML)  # puts a CSRF token in the session, like a browser
    form = {"username": username, "password": password, "csrf_token": csrf_token(client)}
    if next_url is not None:
        form["next"] = next_url
    return client.post("/login", data=form, headers=HTML)


def logout(client):
    return client.post("/logout", data={"csrf_token": csrf_token(client)}, headers=HTML)


def change_password(client, current, new, confirm=None):
    return client.post(
        "/account/password",
        data={
            "csrf_token": csrf_token(client),
            "current_password": current,
            "new_password": new,
            "confirm_password": new if confirm is None else confirm,
        },
        headers=HTML,
    )
