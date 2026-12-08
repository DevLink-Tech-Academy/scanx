# scanx-fixture-ignore: py.unbounded-read (adjudicates only deserialization)
import pickle
import marshal
import yaml
import jsonpickle
from flask import request


def pickled():
    return pickle.loads(request.data)  # expect-finding: py.deserialization covers: pickle


def marshalled():
    return marshal.loads(request.get_data())
    # (request.get_data() is not a shared source; request.data is — see above)


def yaml_unsafe():
    return yaml.unsafe_load(request.data)  # expect-finding: py.deserialization expect-finding: py.unsafe-yaml-load covers: PyYAML


def yaml_default():
    return yaml.load(request.data)  # expect-finding: py.deserialization expect-finding: py.unsafe-yaml-load


def jsonpickled():
    return jsonpickle.decode(request.form["state"])  # expect-finding: py.deserialization covers: jsonpickle


def marshalled_body():
    return marshal.loads(request.data)  # expect-finding: py.deserialization covers: marshal


def dilled():
    import dill
    return dill.loads(request.data)  # expect-finding: py.deserialization covers: dill


def pandas_pickle():
    import pandas
    return pandas.read_pickle(request.args.get("path"))  # expect-finding: py.deserialization covers: pandas


# Hardened: safe loaders.
def yaml_safe():
    return yaml.safe_load(request.data)
