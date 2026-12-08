def login(user, request):
    if user.password == request.POST["password"]:  # expect-finding: py.plaintext-password-compare covers: model attribute
        return True
    return request.POST["pwd"] == user.pwd  # expect-finding: py.plaintext-password-compare


def login_row(row, pw):
    return row["password"] == pw  # expect-finding: py.plaintext-password-compare covers: DB row / dict


# Hardened.
def login_safe(user, request, check_password):
    return check_password(request.POST["password"], user.password_hash)


# Review: null checks and other operators are not password compares.
def guards(user, pw, bl):
    return user.password is None or user.password != pw or user.password in bl
