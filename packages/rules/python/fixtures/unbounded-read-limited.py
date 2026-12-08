# The app caps request bodies (Flask docs form): request.get_data() is bounded (final review I3).
from flask import Flask, request

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 1024 * 1024


def upload():
    return len(request.get_data())
