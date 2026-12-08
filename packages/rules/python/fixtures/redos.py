import re

EMAIL = re.compile(r"^([a-zA-Z0-9]+)*@example\.com$")  # expect-finding: py.redos covers: re


def words(s):
    return re.match("(\\w+\\s?)+$", s)  # expect-finding: py.redos


# Hardened.
SAFE = re.compile(r"^[a-zA-Z0-9]+@example\.com$")

# Depth phase 1: the third-party regex module.
import regex

NAME = regex.compile(r"^(\w+\s?)*$")  # expect-finding: py.redos covers: regex


def tokens(s):
    return regex.match("(a+)+b", s)  # expect-finding: py.redos covers: regex


# Hardened: no nested quantifier; possessive quantifier.
REGEX_SAFE = regex.compile(r"^\w+(\s\w+)?$")
REGEX_POSSESSIVE = regex.compile(r"^(\w+\s?)*+$")
