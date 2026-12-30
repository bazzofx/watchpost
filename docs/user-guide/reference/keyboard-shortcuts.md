# Keyboard Shortcuts

Watchpost supports keyboard navigation and triage on the lists and detail
pages.

## The shortcuts

| Key | Where | Action |
| --- | --- | --- |
| `j` / `k` | Alerts list, Incidents board | Select the next / previous alert or incident (a focus ring shows the selection). |
| `Enter` | Alerts list, Incidents board | Open the selected item. |
| `a` | Alert or incident page | Start investigating (analyst and admin only). |
| `r` | Alert page | Open the resolve dialog (analyst and admin only). |
| `Esc` | Alert or incident page | Back to the list, with the item still selected; in a dialog, closes it. |
| `/` | Any view | Focus the view's search box, or open Hunt when the view has none. |
| `?` | Any view | Show the shortcut help (also the **Keyboard shortcuts** button in the side rail). |

## When shortcuts do **not** fire

- While you are typing in an input, textarea or select.
- While a dialog is open.
- With **Ctrl**, **Alt** or **Cmd** held.

The read-only **viewer** role can move and open items with `j`/`k`/`Enter`/`Esc`
but gets no action keys (`a`, `r`).

## Tips

- `Esc` returns you to the list *with the same item still selected*, so you can
  tab through a queue.
- From any view, `/` jumps you straight to search (or opens Hunt).
- `?` is a slow but handy way to recall the list while learning the console.
