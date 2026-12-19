//! H3 cells, shards and distance buckets (LP-40 §2).
//!
//! A phone turns its approximate location into an H3 cell at resolution
//! [`MAX_RES`] (about 36 km²), or [`DISCREET_RES`] in discreet mode, and
//! never publishes anything finer. Cells group into shards at
//! [`SHARD_RES`]. Distances between people are shown only as buckets
//! computed from cell centres, so they cannot be used to trilaterate.

use h3o::{CellIndex, LatLng, Resolution};

/// The finest resolution a card stub may carry.
pub const MAX_RES: u8 = 6;
/// The finest resolution a discreet card stub may carry.
pub const DISCREET_RES: u8 = 5;
/// The resolution of shards.
pub const SHARD_RES: u8 = 4;

/// Why a cell was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellError {
    /// Not a valid H3 cell index.
    Invalid,
    /// Finer than the mode allows.
    TooFine,
    /// Coordinates out of range.
    BadLocation,
}

impl CellError {
    /// The error code used in test vectors (LP-2-R5).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Invalid => "invalid-cell",
            Self::TooFine => "cell-too-fine",
            Self::BadLocation => "bad-location",
        }
    }
}

impl core::fmt::Display for CellError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for CellError {}

/// Visibility mode of a card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Resolution at most [`MAX_RES`].
    Normal,
    /// Resolution at most [`DISCREET_RES`].
    Discreet,
}

impl Mode {
    /// The finest resolution allowed in this mode.
    #[must_use]
    pub const fn max_res(self) -> u8 {
        match self {
            Self::Normal => MAX_RES,
            Self::Discreet => DISCREET_RES,
        }
    }
}

/// A cell that a card stub may carry: a valid H3 cell no finer than its
/// mode allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cell(CellIndex);

fn res(r: u8) -> Resolution {
    // `r` is one of this module's constants, all valid resolutions.
    Resolution::try_from(r).unwrap_or(Resolution::Zero)
}

impl Cell {
    /// Checks a cell index from a card stub (LP-40-R1, R2).
    ///
    /// # Errors
    /// [`CellError::Invalid`] if `index` is not an H3 cell,
    /// [`CellError::TooFine`] if it is finer than `mode` allows.
    pub fn from_index(index: u64, mode: Mode) -> Result<Self, CellError> {
        let cell = CellIndex::try_from(index).or(Err(CellError::Invalid))?;
        if u8::from(cell.resolution()) > mode.max_res() {
            return Err(CellError::TooFine);
        }
        Ok(Self(cell))
    }

    /// The cell holding a location, at the finest resolution `mode`
    /// allows (LP-40-R3). Coordinates are in degrees.
    ///
    /// # Errors
    /// [`CellError::BadLocation`] if a coordinate is not finite or out of
    /// range.
    pub fn from_location(lat: f64, lng: f64, mode: Mode) -> Result<Self, CellError> {
        if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lng) {
            return Err(CellError::BadLocation);
        }
        LatLng::new(lat, lng)
            .map(|ll| Self(ll.to_cell(res(mode.max_res()))))
            .or(Err(CellError::BadLocation))
    }

    /// The H3 index.
    #[must_use]
    pub fn index(self) -> u64 {
        u64::from(self.0)
    }

    /// The resolution.
    #[must_use]
    pub fn resolution(self) -> u8 {
        u8::from(self.0.resolution())
    }

    /// This cell coarsened to `mode` (LP-40-R3): a discreet card publishes
    /// the parent at [`DISCREET_RES`].
    #[must_use]
    pub fn coarsen(self, mode: Mode) -> Self {
        self.parent(mode.max_res())
    }

    fn parent(self, r: u8) -> Self {
        Self(self.0.parent(res(r)).unwrap_or(self.0))
    }

    /// The shard holding this cell: its parent at [`SHARD_RES`] (LP-40-R4).
    /// A cell coarser than a shard is its own shard.
    #[must_use]
    pub fn shard(self) -> u64 {
        self.parent(SHARD_RES).index()
    }

    /// The great-circle distance between the centres of two cells, in
    /// metres.
    #[must_use]
    pub fn distance_m(self, other: Self) -> f64 {
        LatLng::from(self.0).distance_m(LatLng::from(other.0))
    }
}

/// A distance as shown to people (LP-40-R5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Bucket {
    /// Under 10 km.
    Under10,
    /// Under 25 km.
    Under25,
    /// Under 50 km.
    Under50,
    /// Under 100 km.
    Under100,
    /// 100 km or farther.
    Farther,
}

impl Bucket {
    /// The bucket of a distance in metres.
    #[must_use]
    pub fn of(metres: f64) -> Self {
        if metres < 10_000.0 {
            Self::Under10
        } else if metres < 25_000.0 {
            Self::Under25
        } else if metres < 50_000.0 {
            Self::Under50
        } else if metres < 100_000.0 {
            Self::Under100
        } else {
            Self::Farther
        }
    }

    /// The bucket between two cells.
    #[must_use]
    pub fn between(a: Cell, b: Cell) -> Self {
        Self::of(a.distance_m(b))
    }

    /// The name used in test vectors.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Under10 => "under-10-km",
            Self::Under25 => "under-25-km",
            Self::Under50 => "under-50-km",
            Self::Under100 => "under-100-km",
            Self::Farther => "farther",
        }
    }
}
