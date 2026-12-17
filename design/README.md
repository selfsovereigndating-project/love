# design/

- [mockups/](mockups/): web and mobile mockups, HTML rendered to PNG with headless Chrome (rust-ui/shadcn look, Lucide icons).
- [avatar/](avatar/): the project avatar (network heart), generated from a seed by a small Rust tool.

## Rebuilding the mockups

    python3 design/mockups/gen_screens.py                 # generated screens -> mockups/src/screens/
    python3 design/mockups/build.py                       # light PNGs  -> mockups/png/
    python3 design/mockups/build.py --theme dark          # -> mockups/png-dark/
    python3 design/mockups/build.py --theme night         # -> mockups/png-night/
    python3 design/mockups/build.py gm-51                 # only screens whose name starts with gm-51

Files named `gm-*` are phone screens (470×924); the rest are web (1520×980). Render output is not committed.
The website (selfsovereigndating.com) copies these PNGs as JPEGs when it is built.

## Rebuilding the avatar

    cd design/avatar
    cargo run --release -- 31415 > avatar.svg             # the current avatar; omit the seed for a random one
    rsvg-convert -w 512 avatar.svg -o avatar.png
    cargo run --release -- --ios 31415 > avatar-ios.svg   # iOS 1.0-style glossy app icon
    rsvg-convert -w 512 avatar-ios.svg -o avatar-ios.png
    cargo run --release -- --logo 31415 > logo.svg       # filled heart, cropped, no background (website logo)

The heart outline is always mirror-symmetric; the seed only changes the interior mesh and where the keyholes go.
Tuning constants (node counts, depth, perspective, link density) are at the top of `avatar/src/main.rs`.
