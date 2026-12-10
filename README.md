# Secret Santa

A static Secret Santa site. No server, no accounts.

## How it works

1. The organizer creates a room: names, the time the graph opens, optional budget, note, restrictions (who must not draw whom) and a "no swaps" rule.
2. The draw runs in the organizer's browser and is never displayed.
3. Each person gets one short link. It shows their pick once per device.
4. Opened again, the same link shows their private guesses on a graph. Guesses stay on the device, hidden by default, and can be saved as a picture.
5. At the set time the same link opens the full graph, plus a result picture with right and wrong arrows.

The interface is available in Ukrainian and English. A room opens in the organizer's language unless the visitor picked one.

## Limits of a serverless design

- Nothing is encrypted. Every link carries the whole draw in masked form, and the page holds it back until the reveal time. It keeps honest players honest; someone who reads the code can decode it early.
- "Open once" is enforced per device. Someone who saved the link can open it on another device.
- The organizer holds every link. The interface never shows the draw, but nothing technical stops the organizer from opening them.
- The list of links is stored in the browser that created the room.

## Structure

- `index.html` — the page shell
- `assets/logo.svg` — logo and tab icon
- `css/style.css` — styles
- `js/app.js` — draw, encryption, views
- `js/i18n.js` — Ukrainian and English strings

- Timed reveal is optional and enforced by the page only: the reveal key travels in the room link, so a determined participant can extract it early. Leave the reveal time empty to keep the draw sealed until the reveal link is posted.
- Everything the organizer needs (private links, reveal link) is stored in the browser that created the room.

## Development

Plain HTML, CSS and JavaScript. Serve the folder with any static server:

```bash
python3 -m http.server 4173
```
