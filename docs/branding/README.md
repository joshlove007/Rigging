# Rigging branding

The Rigging mark is a rounded square with a rigging block at the top and three lines running down to three nodes. On a ship, the rigging is the network of lines that connects everything. Rigging does the same for your own cloud: it wires each app into DNS, certificates, the reverse proxy, sign-in, the portal, health checks and backups.

It shares its colors and construction with SHIP (a shield with a ship's wheel) and HomePort (a house with an anchor), so the three read as one family.

## Files

| File | What it is |
| --- | --- |
| `rigging-mark.svg` | The mark on its own, 64x64 viewBox. Use this for favicons, avatars and app tiles. |
| `rigging-mark-512.png` | The mark at 512x512, transparent background. |
| `rigging-mark-128.png` | The mark at 128x128, transparent background. |
| `rigging-logo-light.svg` | Mark, wordmark and subtitle for light backgrounds. |
| `rigging-logo-dark.svg` | Mark, wordmark and subtitle for dark backgrounds. |
| `social-preview.svg` | GitHub social preview, 1280x640. |
| `social-preview.png` | The social preview rendered to PNG. Upload this one in the repo settings. |
| `preview-sheet.png` | The mark at 16, 32, 64 and 128 px on light and dark, next to SHIP and HomePort. |

## Why this mark

We drew three candidates (not kept in the repo) and rendered each at 16, 32 and 256 px on light and dark:

1. **Shrouds** (chosen): a block at the masthead with three lines fanning out to three nodes, in a rounded square.
2. **Porthole mast**: a mast, yard and two shrouds inside a circle.
3. **Ratlines**: two shrouds in a V with rungs between them.

Shrouds won because it stays clear at 16 px: the fan of lines and the three white dots still read as "one thing connected to many". The porthole mast got crowded once the yard was added, and the circle felt close to SHIP's wheel. Ratlines turned into a blur at 16 px and looked a bit like a shopping cart. The rounded square also gives Rigging a container that is clearly different from the shield and the house.

Colors, type and shapes for the apps themselves are in the suite's shared design tokens: OwnWaters' [docs/branding/tokens.md](https://github.com/joshlove007/OwnWaters/blob/main/docs/branding/tokens.md).

## Fonts

All text in the SVGs is converted to outlines, so nothing depends on installed fonts.

- Wordmark: **Sora Bold** (SIL Open Font License)
- Subtitle: **Inter Medium** (SIL Open Font License)

Both are free on Google Fonts if you need to set new text to match.

## Colors

| Use | Hex |
| --- | --- |
| Gradient start (top left) | `#2563eb` |
| Gradient end (bottom right) | `#0d9488` |
| Right-half shade | `#0f172a` at 14% opacity |
| Symbol | `#ffffff` |
| Wordmark on light | `#0f172a` |
| Wordmark on dark | `#f8fafc` |
| Subtitle on light | `#475569` |
| Subtitle on dark | `#94a3b8` |
| Social preview accent | `#5eead4` |
| Social preview background | `#0b1220` to `#0f172a` |

The gradient runs at 135 degrees (`x1=0 y1=0 x2=1 y2=1`), the same as SHIP and HomePort.

## Usage

- Leave clear space around the mark of at least a quarter of its width.
- Don't show the mark smaller than 16 px.
- Use the light logo on light backgrounds and the dark logo on dark backgrounds.
- Don't recolor, stretch, rotate or add effects to the mark. Scale it evenly.
- Don't rebuild the wordmark in another font.

## Re-rendering the PNGs

If you change an SVG, re-render the PNGs from this folder with Docker:

```sh
docker run --rm -v "$PWD:/w" -w /w alpine sh -c "apk add --no-cache rsvg-convert >/dev/null && rsvg-convert -w 512 -h 512 rigging-mark.svg -o rigging-mark-512.png && rsvg-convert -w 128 -h 128 rigging-mark.svg -o rigging-mark-128.png && rsvg-convert -w 1280 -h 640 social-preview.svg -o social-preview.png"
```
