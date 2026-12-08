from flask import request


def lookup(tree):
    return tree.xpath("//user[name='" + request.args.get("n") + "']")  # expect-finding: py.xpath-injection covers: lxml


# Hardened: parameterized XPath variable.
def lookup_safe(tree):
    return tree.xpath("//user[name=$n]", n=request.args.get("n"))

# Depth phase 1: xml.etree.ElementTree ElementPath (find / findall / iterfind).
def etree_find(root):
    return root.find(".//user[@name='" + request.args.get("n") + "']")  # expect-finding: py.xpath-injection covers: xml.etree.ElementTree


def etree_findall(tree):
    path = "./users/user[@role='" + request.args.get("role") + "']"
    return tree.findall(path)  # expect-finding: py.xpath-injection covers: xml.etree.ElementTree


def etree_iterfind(root):
    return list(root.iterfind(request.args.get("path")))  # expect-finding: py.xpath-injection covers: xml.etree.ElementTree


# Hardened: constant path, filtered in Python; str.find is a substring search.
def etree_safe(root, text):
    n = request.args.get("n")
    hits = [u for u in root.findall("./users/user") if u.get("name") == n]
    return hits, text.find(request.args.get("q"))


# Hardened: BeautifulSoup's doc.find(tag) / find_all is a tag search, not ElementPath.
def soup_find(html):
    from bs4 import BeautifulSoup
    doc = BeautifulSoup(html, "html.parser")
    return doc.find(request.args.get("tag")), doc.findall(request.args.get("tag"))
