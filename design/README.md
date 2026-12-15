# design/

- [mockups/](mockups/): web and mobile mockups, HTML rendered to PNG with headless Chrome (rust-ui/shadcn look, Lucide icons).

## Rebuilding the mockups

    python3 design/mockups/gen_screens.py                 # generated screens -> mockups/src/screens/
    python3 design/mockups/build.py                       # light PNGs  -> mockups/png/
    python3 design/mockups/build.py --theme dark          # -> mockups/png-dark/
    python3 design/mockups/build.py --theme night         # -> mockups/png-night/
    python3 design/mockups/build.py gm-51                 # only screens whose name starts with gm-51

Files named `gm-*` are phone screens (470×924); the rest are web (1520×980). Render output is not committed.
The website (selfsovereigndating.com) copies these PNGs as JPEGs when it is built.
