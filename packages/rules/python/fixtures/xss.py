from flask import request, make_response
from markupsafe import Markup, escape
from django.http import HttpResponse
from django.utils.safestring import mark_safe


def flask_response():
    return make_response("<h1>" + request.args.get("name") + "</h1>")  # expect-finding: py.xss covers: Flask


def django_response(request):
    return HttpResponse("<p>" + request.GET.get("q") + "</p>")  # expect-finding: py.xss covers: Django


def trusted_markup():
    return Markup(request.args.get("bio"))  # expect-finding: py.xss covers: markupsafe


def django_mark_safe(request):
    return mark_safe(request.GET.get("bio"))  # expect-finding: py.xss covers: Django


# Hardened: a rendered (auto-escaping) template is safe markup (PyGoat auth_lab).
def rendered(request):
    html = render_to_string("page.html", {"name": request.POST["name"]})
    return HttpResponse(html)


# Hardened: escaped before it becomes markup.
def escaped():
    return make_response("<h1>" + escape(request.args.get("name")) + "</h1>")


# Depth phase 2: FastAPI / Starlette HTML responses.
def starlette_html():
    from fastapi.responses import HTMLResponse
    return HTMLResponse("<h1>" + request.args.get("name") + "</h1>")  # expect-finding: py.xss covers: FastAPI / Starlette


def starlette_html_content_kw():
    from fastapi.responses import HTMLResponse
    return HTMLResponse(content="<p>" + request.args.get("q") + "</p>", status_code=200)  # expect-finding: py.xss covers: FastAPI / Starlette


def starlette_response_text_html():
    from starlette.responses import Response
    return Response("<p>" + request.args.get("q") + "</p>", media_type="text/html")  # expect-finding: py.xss covers: FastAPI / Starlette


# Hardened: escaped before it becomes HTML; a non-HTML media type; plain text.
def starlette_safe():
    import html
    from starlette.responses import Response, HTMLResponse, PlainTextResponse
    q = request.args.get("q")
    HTMLResponse("<p>" + html.escape(q) + "</p>")
    Response(q, media_type="application/json")
    PlainTextResponse(q)
    return HTMLResponse("<p>ok</p>")
