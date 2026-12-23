# Offline mobile review sample

Serve the static demo on localhost (or HTTPS) and visit it online once:

```sh
python -m http.server --bind 127.0.0.1 --directory mobile/pwa/web 8080
```

The service worker caches only the public demo shell. IndexedDB remembers
one review action on a fixed sample across reloads and page reopen. The demo
never accepts real documents or credentials, and it never sends the queue to
a server. Do not serve these assets as authenticated responses. When changing
the shell, advance the service worker cache version.

The browser regression opens the real app on a mobile viewport, goes offline,
writes and clears the review, and checks that a private API fixture is not
cached. It does not prove browser installation, R08 sync, Push API delivery,
Lighthouse performance, or production tenant isolation.
