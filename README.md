# Secret Santa

A static Secret Santa site. No server, no accounts.

## How it works

1. The organizer creates a room: names, optional budget, exchange date, note, wishes, restrictions (who must not draw whom) and a "no swaps" rule.
2. The draw runs in the organizer's browser and is never displayed.
3. Each person gets a private link. The recipient and their wish are encrypted with AES-GCM under a key that exists only in that link.
4. The room link shows the participants and a guessing graph. It reveals nothing. Guesses stay on the device, so each person copies their graph as a picture and posts it in the chat.
5. After the gifts, the organizer posts the reveal link: the full graph, plus a result picture for each person with right and wrong arrows.

The interface is available in Ukrainian and English. A room opens in the organizer's language unless the visitor picked one.

## Limits of a serverless design

- "Open once" is enforced per device: the key is removed from the address bar and the pick is not shown again there. Someone who saved the link can open it on another device.
- The organizer holds every private link and the reveal link. The interface never shows the draw, but nothing technical stops the organizer from opening them.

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
