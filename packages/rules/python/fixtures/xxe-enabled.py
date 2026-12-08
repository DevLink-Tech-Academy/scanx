from lxml import etree
import xml.sax
from xml.sax.handler import feature_external_ges


def parser():
    return etree.XMLParser(resolve_entities=True)  # expect-finding: py.xxe-enabled covers: lxml


def networked():
    return etree.XMLParser(no_network=False, recover=True)  # expect-finding: py.xxe-enabled


def sax():
    p = xml.sax.make_parser()
    p.setFeature(feature_external_ges, True)  # expect-finding: py.xxe-enabled covers: xml.sax
    return p


# Hardened.
def parser_safe():
    return etree.XMLParser(resolve_entities=False, no_network=True)


# Depth phase 3: xml.dom.pulldom over a SAX parser with external general entities on
# (the feature named by its URI; pulldom does not resolve them by default since 3.7.1).
def pulldom_events(stream):
    from xml.dom import pulldom
    p = xml.sax.make_parser()
    p.setFeature("http://xml.org/sax/features/external-general-entities", True)  # expect-finding: py.xxe-enabled covers: xml.dom.pulldom
    return pulldom.parse(stream, parser=p)


def pulldom_string(doc):
    from xml.dom import pulldom
    from xml.sax import handler
    p = xml.sax.make_parser()
    p.setFeature(handler.feature_external_ges, 1)  # expect-finding: py.xxe-enabled covers: xml.dom.pulldom
    return pulldom.parseString(doc, parser=p)


# Hardened: the feature switched off, and an unrelated feature switched on.
def pulldom_safe(stream):
    from xml.dom import pulldom
    from xml.sax import handler
    p = xml.sax.make_parser()
    p.setFeature("http://xml.org/sax/features/external-general-entities", False)
    p.setFeature(handler.feature_namespaces, True)
    return pulldom.parse(stream, parser=p)
