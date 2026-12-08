def create(request, User):
    return User.objects.create(**request.POST)  # expect-finding: py.mass-assignment covers: Django ORM


def create2(request, Profile):
    return Profile(**request.data)  # expect-finding: py.mass-assignment


def create3(request, Account):
    return Account(**request.json)  # expect-finding: py.mass-assignment covers: SQLAlchemy


class ProfileForm:
    class Meta:
        fields = "__all__"  # expect-finding: py.mass-assignment covers: Django ModelForm


# Hardened: explicit fields.
def create_safe(request, User):
    return User.objects.create(name=request.POST["name"])


class SafeForm:
    class Meta:
        fields = ["name", "email"]
