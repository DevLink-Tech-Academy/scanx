import lxml.etree
from flask import request


def parse_xml():
    return lxml.etree.fromstring(request.data)  # expect-finding: py.xxe covers: lxml


# Hardened: defusedxml.
def parse_safe():
    import defusedxml.ElementTree
    return defusedxml.ElementTree.fromstring(request.data)
