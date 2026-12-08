import yaml


def legacy(doc):
    return yaml.load(doc)  # expect-finding: py.unsafe-yaml-load covers: PyYAML


def explicit(doc):
    return yaml.load(doc, Loader=yaml.UnsafeLoader)  # expect-finding: py.unsafe-yaml-load


def full(doc):
    return yaml.full_load(doc)  # expect-finding: py.unsafe-yaml-load covers: PyYAML


# Hardened.
def safe(doc):
    return yaml.safe_load(doc)


def safe_explicit(doc):
    return yaml.load(doc, Loader=yaml.SafeLoader)


# Depth phase 3: ruamel.yaml's unsafe loader.
def ruamel_unsafe(doc):
    from ruamel.yaml import YAML
    return YAML(typ="unsafe").load(doc)  # expect-finding: py.unsafe-yaml-load covers: ruamel.yaml


def ruamel_legacy(doc):
    import ruamel.yaml
    return ruamel.yaml.load(doc, Loader=ruamel.yaml.Loader)  # expect-finding: py.unsafe-yaml-load covers: ruamel.yaml


def ruamel_qualified(doc):
    import ruamel.yaml
    return ruamel.yaml.YAML(typ='unsafe', pure=True).load(doc)  # expect-finding: py.unsafe-yaml-load


# Hardened: round-trip / safe loaders.
def ruamel_safe(doc):
    import ruamel.yaml
    from ruamel.yaml import YAML
    YAML().load(doc)
    YAML(typ="safe").load(doc)
    return ruamel.yaml.load(doc, Loader=ruamel.yaml.SafeLoader)
