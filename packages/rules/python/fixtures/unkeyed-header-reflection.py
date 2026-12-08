def link(request, HttpResponse):
    host = request.headers.get("X-Forwarded-Host")
    return HttpResponse("https://" + host + "/reset")  # expect-finding: py.unkeyed-header-reflection expect-finding: py.xss covers: Django


def flask_link(request, redirect):
    host = request.headers.get("X-Forwarded-Host")
    return redirect("https://" + host + "/home")  # expect-finding: py.unkeyed-header-reflection expect-finding: py.open-redirect covers: Flask


# Hardened: a configured origin.
def link_safe(request, HttpResponse, settings):
    return HttpResponse("https://" + settings.HOST + "/reset")
