# Standalone workspace command palette

The command palette is a thin browser adapter. Import `mountPalette`
into the shared shell with a labeled modal dialog, launch button, the
host's visible route paths, and a navigation callback. The dialog includes
a labeled search input, a status element, and a list of action buttons.
The returned disposer removes listeners when the host unmounts it. The
shell must derive route visibility from trusted permissions and the server
must authorize each resource; a hidden command is not access control.

Run `python apps/web/tests/serve-palette.py` and open
`http://127.0.0.1:8765/workbench` to try the synthetic fixture. Use
Ctrl/Command+K, type a route or keyword, and press Enter. Arrow keys move
among results, and Escape returns focus. The fixture exercises five
workspace destinations but does not implement those production screens,
SSO, tenant switching, billing, or platform session bootstrap.
