# The app caps request bodies via config.update: request.get_data() is bounded (final review I3).
from flask import Flask, request

app = Flask(__name__)
app.config.update(SECRET_KEY="dev", MAX_CONTENT_LENGTH=1024 * 1024)


def upload():
    return len(request.get_data())
