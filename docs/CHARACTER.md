# Vint, the character

A white plush cat with a dark screen for a face. It is not decoration: its
three dots, the ones of the logo, say how sure the answer is, and it only
moves for things that really happen.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/character/dots-dark.svg">
    <img src="../assets/character/dots-light.svg" alt="Confirmed: computed twice; Very likely: every fact fits; Likely: backed by sources; Possible: not all checked; Not known: and it says so; Careful: read this first" width="900">
  </picture>
</p>

## What drives it

| It shows | Because |
|---|---|
| reading, searching, calculating, thinking, writing, checking, scanning, waking | the step the program is in (`vint/watch.py`), sent to the page and to the terminal |
| arcs, three full dots, two, one, three empty dots | the certainty of the answer (`vint/certainty.py`) |
| amber dots | a wrong idea in the question, or commands that could cut the user off |
| three uneven dots | something is missing: it asks back |
| red dashes | an error |

There is no timer that pretends to work, and no pose the model can choose.

In the page it sits on the edge of the composer. It climbs there when the page
opens, follows the pointer and the text being typed, taps while it writes, and
the edge is lit by its dots, in their colour. While it waits it does something
now and then: an ear, the tail, a look around. The setting "Character" hides
it, and "Reduce motion" (or the system's own setting) stops every movement.

## How it is made

| File | What it holds |
|---|---|
| `training/character_3d.py` | the model, the fur, the lights: Blender builds it from this file alone |
| `training/character_pack.py` | cuts the pictures, writes `vint/data/cat-*.webp` and their places |
| `vint/data/character.js` | the drawing, the dots, the poses and the motion; no dependency |
| `training/character_assets.mjs` | the still images of `assets/character/` |

```bash
blender -b -P training/character_3d.py -- DAY layers 560 64
blender -b -P training/character_3d.py -- NIGHT layers 560 64 --night
python training/character_pack.py DAY NIGHT        # needs Pillow
node training/character_assets.mjs
```

It is rendered twice, lit for the light page and for the dark one, in seven
parts (ears, head, body, paws, tail): 80 kB in all. The page moves the parts,
and draws the dots itself. Below 30 pixels or without the pictures,
`svg({flat: true})` gives the drawing of the logo.

`tests/test_character.py` and `tests/character_page.mjs` check that the poses
follow the answers, that it covers no text, and that nothing moves when motion
is reduced.
