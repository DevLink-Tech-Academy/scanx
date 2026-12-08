application = ProtocolTypeRouter({  # expect-finding: py.websocket-origin covers: Django Channels
    "http": django_asgi_app,
    "websocket": AuthMiddlewareStack(URLRouter(ws_urls)),
})

# Hardened: the origin validator wraps the websocket router.
checked = ProtocolTypeRouter({
    "http": django_asgi_app,
    "websocket": AllowedHostsOriginValidator(AuthMiddlewareStack(URLRouter(ws_urls))),
})


# Depth phase 2: websockets.serve with no origins= allow-list accepts any Origin.
async def ws_main(handler):
    import websockets
    async with websockets.serve(handler, "0.0.0.0", 8765):  # expect-finding: py.websocket-origin covers: websockets
        await wait_forever()


def ws_legacy(handler):
    import websockets.server
    return websockets.server.serve(handler, "0.0.0.0", 8765)  # expect-finding: py.websocket-origin covers: websockets


# Hardened: an explicit origins= allow-list.
async def ws_checked(handler):
    import websockets
    async with websockets.serve(handler, "0.0.0.0", 8765, origins=["https://app.example.com"]):
        await wait_forever()
