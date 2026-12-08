from flask import request


def find(conn):
    conn.search_s("ou=users", 2, "(uid=" + request.args.get("u") + ")")  # expect-finding: py.ldap-injection covers: python-ldap


def find_ldap3(conn):
    conn.search("ou=users", "(uid=" + request.args.get("u") + ")")  # expect-finding: py.ldap-injection covers: ldap3


# Hardened: escaped filter value.
def find_safe(conn):
    conn.search_s("ou=users", 2, "(uid=" + escape_filter_chars(request.args.get("u")) + ")")
