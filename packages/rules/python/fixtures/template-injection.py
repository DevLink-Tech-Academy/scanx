from flask import request, render_template_string, render_template
from jinja2 import Template, Environment


def flask_string():
    return render_template_string("<p>" + request.args.get("name") + "</p>")  # expect-finding: py.template-injection covers: Flask


def jinja_template():
    return Template(request.form["tpl"]).render()  # expect-finding: py.template-injection


def jinja_from_string():
    return Environment().from_string(request.form["tpl"])  # expect-finding: py.template-injection covers: Jinja2


def mako_template():
    import mako.template
    return mako.template.Template(request.form["tpl"]).render()  # expect-finding: py.template-injection covers: Mako


def django_template(request):
    from django.template import Template
    return Template(request.POST["tpl"])  # expect-finding: py.template-injection covers: Django templates


# Hardened: fixed template, user data in the context.
def context_only():
    return render_template_string("<p>{{ name }}</p>", name=request.args.get("name"))


def file_template():
    return render_template("page.html", name=request.args.get("name"))

# Depth phase 1: tornado.template.Template with an attribute callee.
def tornado_template():
    import tornado.template
    return tornado.template.Template("<p>" + request.args.get("name") + "</p>").generate()  # expect-finding: py.template-injection covers: Tornado


# Hardened: fixed template text, user data as a generate() variable.
def tornado_template_safe():
    import tornado.template
    return tornado.template.Template("<p>{{ name }}</p>").generate(name=request.args.get("name"))
