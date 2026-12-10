# Secret Santa

A static Secret Santa site. No server, no accounts.

## How it works

1. The organizer creates a room: names, optional budget, exchange date, note, restrictions (who must not draw whom) and a "no swaps" rule.
2. The draw runs in the organizer's browser and is never displayed.
3. Each person gets a short private link. It carries the room details and only that person's pick, shown once per device. Opened again, it leads to that person's guesses.
4. Everyone guesses who gives to whom on a graph. Guesses stay on the device, hidden by default, and can be saved as a picture.
5. After the gifts, the organizer posts the reveal link: the full graph, plus a result picture for each person with right and wrong arrows.

The interface is available in Ukrainian and English. A room opens in the organizer's language unless the visitor picked one.

## Limits of a serverless design

- Picks are masked, not encrypted: a link is the secret. A private link contains nobody else's pick, so participants cannot learn other pairs from their own link.
- "Open once" is enforced per device. Someone who saved the link can open it on another device.
- The organizer holds every private link and the reveal link. The interface never shows the draw, but nothing technical stops the organizer from opening them.
- Timed reveal is optional and puts the whole draw (masked) into every link, held back by the page only. Leave the reveal time empty to keep the draw out of participants' links.
- Everything the organizer needs (private links, reveal link) is stored in the browser that created the room.

## Structure

- `index.html` — the page shell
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
