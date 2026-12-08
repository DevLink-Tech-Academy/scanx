import os
from flask import request
from werkzeug.utils import secure_filename


def save_upload():
    f = request.files["doc"]
    f.save(os.path.join("/srv/uploads", f.filename))  # expect-finding: py.file-upload-path covers: Werkzeug FileStorage


def save_django_upload(request):
    up = request.FILES["doc"]
    with open("/srv/uploads/" + up.name, "wb") as out:  # expect-finding: py.file-upload-path covers: Django UploadedFile
        out.write(up.read())


def save_django_upload_safe(request):
    up = request.FILES["doc"]
    with open("/srv/uploads/" + os.path.basename(up.name), "wb") as out:
        out.write(up.read())


# Hardened: secure_filename.
def save_upload_safe():
    f = request.files["doc"]
    f.save(os.path.join("/srv/uploads", secure_filename(f.filename)))


# Hardened: an object's own filename attribute is not an upload name, and a
# read-mode open of it writes nothing.
class Report:
    def load(self):
        with open(self.filename) as f:
            return f.read()

    def save_to(self, image):
        image.save(self.filename)
