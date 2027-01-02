# Agent installers: click to copy the commands

**Where:** Admin → Agent installers → the two command boxes under the downloads (they show once TLS is ready).

Click a box, or focus it and press Enter or Space, to copy all of its commands. A "Copied" message confirms it.
Dragging to select part of the text does not replace it with the whole box. Copying also works over plain http.

**Code:** `copyBox` and `copyText` in `static/app/core/ui.js`, `.copy-box` in `static/views.css`. The right-click
radial menu uses the same `copyText`.
