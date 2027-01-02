# Open counts in the menu

The **Incidents** and **Alerts** buttons in the left menu show what is still open, as badges at their right.

| Badge | Counts |
| --- | --- |
| Red | Critical and high |
| Yellow | Medium |
| Soft blue | Low and info |

- "Open" means not resolved, so items under investigation count too.
- A colour with nothing open has no badge. With nothing open at all, the button looks as it did before.
- Hover a badge to read what it counts. Screen readers get the same words from the button's label.
- The numbers update when you change a status, when the server reports a new alert, and every 30 seconds.
- Above 999 a badge reads `999+`.
- The phone tab bar does not show the badges.

The counts come from `open_by_severity` on `GET /api/dashboard`. Restart the server once to get them, then refresh the
browser.
