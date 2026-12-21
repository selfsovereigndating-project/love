### Fixed

- The coverage gate no longer fails at random on main: the mainnet placeholder check no longer short-circuits on a constant, whose never-taken side branch coverage counted only in some builds (#311).
