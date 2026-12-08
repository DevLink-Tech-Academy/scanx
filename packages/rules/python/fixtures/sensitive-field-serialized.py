# Plan 12 Task 9: a pydantic response model carrying a secret.
from pydantic import BaseModel


class UserOut(BaseModel):
    id: int
    username: str
    hashed_password: str  # expect-finding: py.sensitive-field-serialized covers: pydantic


# Input models carry the password legitimately.
class UserCreate(BaseModel):
    username: str
    password: str


# Depth phase 3: a marshmallow schema dumping a secret.
from marshmallow import Schema, fields


class AccountSchema(Schema):
    email = fields.Email()
    password = fields.Str()  # expect-finding: py.sensitive-field-serialized covers: marshmallow


# Hardened: load_only, an ordinary field named like a secret, a Meta load_only.
class AccountSafeSchema(Schema):
    email = fields.Email()
    password = fields.Str(load_only=True, required=True)
    password_policy = fields.Str()


class AccountMetaSchema(Schema):
    password = fields.Str()

    class Meta:
        load_only = ("password",)


# Depth phase 3: a DRF ModelSerializer listing a password field.
from rest_framework import serializers


class AccountSerializer(serializers.ModelSerializer):
    class Meta:
        model = Account
        fields = ["id", "email", "password"]  # expect-finding: py.sensitive-field-serialized covers: Django REST framework


# Hardened: write_only through extra_kwargs, a declared write_only field, no secret listed.
class AccountWriteSerializer(serializers.ModelSerializer):
    class Meta:
        model = Account
        fields = ("id", "email", "password")
        extra_kwargs = {"password": {"write_only": True}}


class AccountDeclaredSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True)

    class Meta:
        model = Account
        fields = ["id", "email", "password"]


class AccountPublicSerializer(serializers.ModelSerializer):
    class Meta:
        model = Account
        fields = ["id", "email", "password_changed_at"]
