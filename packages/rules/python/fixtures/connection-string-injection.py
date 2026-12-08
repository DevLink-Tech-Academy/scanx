# scanx-fixture-ignore: *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.idor-candidate (adjudicates only connection-string injection)
import os

import sqlite3

import psycopg2
import pymysql
import pyodbc
from flask import request
from sqlalchemy import create_engine


def vulnerable():
    host = request.args.get("host")
    psycopg2.connect("host=" + host + " dbname=app")  # expect-finding: py.connection-string-injection covers: psycopg2


def mysql_host():
    pymysql.connect(host=request.args.get("host"), user="app")  # expect-finding: py.connection-string-injection covers: PyMySQL


def sqlite_path():
    sqlite3.connect(request.args.get("db"))  # expect-finding: py.connection-string-injection covers: sqlite3


def engine_url():
    create_engine("postgresql://app@" + request.args.get("host") + "/app")  # expect-finding: py.connection-string-injection covers: SQLAlchemy


def odbc():
    pyodbc.connect("DRIVER={ODBC};SERVER=" + request.args.get("host"))  # expect-finding: py.connection-string-injection covers: pyodbc


def safe():
    create_engine(os.environ["DATABASE_URL"])

# Depth phase 1: PyMongo MongoClient(uri) / MongoClient(host=...).
def mongo_uri():
    from pymongo import MongoClient
    return MongoClient("mongodb://" + request.args.get("host") + ":27017/app")  # expect-finding: py.connection-string-injection covers: PyMongo


def mongo_host_kw():
    import pymongo
    return pymongo.MongoClient(host=request.args.get("host"), port=27017)  # expect-finding: py.connection-string-injection covers: PyMongo


# Hardened: URI from the environment; request data only as a database name lookup.
def mongo_safe():
    from pymongo import MongoClient
    client = MongoClient(os.environ["MONGO_URL"], appname=request.args.get("app"))
    return client
