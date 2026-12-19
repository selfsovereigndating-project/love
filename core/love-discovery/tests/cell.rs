//! H3 cells, shards and distance buckets (LP-40 §2). The LP-40 vectors in
//! `spec/vectors/LP-40` run through `love-vectors`.

use love_discovery::cell::{Bucket, Cell, CellError, DISCREET_RES, MAX_RES, Mode, SHARD_RES};

const PARIS6: u64 = 0x0861_fb46_67ff_ffff;

#[test]
fn finer_cells_are_rejected() {
    // spec: LP-40-R1, LP-40-R2
    let c = Cell::from_index(PARIS6, Mode::Normal).unwrap();
    assert_eq!(c.resolution(), MAX_RES);
    assert_eq!(c.index(), PARIS6);
    assert_eq!(
        Cell::from_index(PARIS6, Mode::Discreet),
        Err(CellError::TooFine)
    );
    assert_eq!(Cell::from_index(0, Mode::Normal), Err(CellError::Invalid));
    let ll_res7 = 0x0871_fb46_62ff_ffff;
    assert_eq!(
        Cell::from_index(ll_res7, Mode::Normal),
        Err(CellError::TooFine)
    );
}

#[test]
fn locations_become_coarse_cells() {
    // spec: LP-40-R3
    let n = Cell::from_location(48.8566, 2.3522, Mode::Normal).unwrap();
    assert_eq!(n.index(), PARIS6);
    let d = Cell::from_location(48.8566, 2.3522, Mode::Discreet).unwrap();
    assert_eq!(d.resolution(), DISCREET_RES);
    assert_eq!(n.coarsen(Mode::Discreet), d);
    assert_eq!(d.coarsen(Mode::Normal), d);
    assert_eq!(n.coarsen(Mode::Normal), n);
    for (lat, lng) in [
        (90.1, 0.0),
        (-90.1, 0.0),
        (0.0, 180.1),
        (0.0, -180.1),
        (f64::NAN, 0.0),
        (0.0, f64::NAN),
    ] {
        assert_eq!(
            Cell::from_location(lat, lng, Mode::Normal),
            Err(CellError::BadLocation),
            "{lat} {lng}"
        );
    }
    assert!(Cell::from_location(90.0, 180.0, Mode::Normal).is_ok());
    assert!(Cell::from_location(-90.0, -180.0, Mode::Normal).is_ok());
}

#[test]
fn shards() {
    // spec: LP-40-R4
    let n = Cell::from_index(PARIS6, Mode::Normal).unwrap();
    let shard = Cell::from_index(n.shard(), Mode::Normal).unwrap();
    assert_eq!(shard.resolution(), SHARD_RES);
    assert_eq!(shard.shard(), shard.index());
    let res0 = Cell::from_index(0x0801_ffff_ffff_ffff, Mode::Normal).unwrap();
    assert_eq!(res0.shard(), res0.index());
}

#[test]
fn distance_buckets() {
    // spec: LP-40-R5
    for (m, b) in [
        (0.0, Bucket::Under10),
        (9_999.9, Bucket::Under10),
        (10_000.0, Bucket::Under25),
        (24_999.9, Bucket::Under25),
        (25_000.0, Bucket::Under50),
        (49_999.9, Bucket::Under50),
        (50_000.0, Bucket::Under100),
        (99_999.9, Bucket::Under100),
        (100_000.0, Bucket::Farther),
    ] {
        assert_eq!(Bucket::of(m), b, "{m}");
    }
    let names: Vec<_> = [
        Bucket::Under10,
        Bucket::Under25,
        Bucket::Under50,
        Bucket::Under100,
        Bucket::Farther,
    ]
    .map(Bucket::name)
    .into();
    assert_eq!(
        names,
        [
            "under-10-km",
            "under-25-km",
            "under-50-km",
            "under-100-km",
            "farther"
        ]
    );
    let a = Cell::from_index(PARIS6, Mode::Normal).unwrap();
    assert_eq!(Bucket::between(a, a), Bucket::Under10);
    let far = Cell::from_location(-33.86, 151.21, Mode::Normal).unwrap();
    assert_eq!(Bucket::between(a, far), Bucket::Farther);
    assert!(a.distance_m(far) > 16_000_000.0);
}

#[test]
fn error_codes() {
    for (e, c) in [
        (CellError::Invalid, "invalid-cell"),
        (CellError::TooFine, "cell-too-fine"),
        (CellError::BadLocation, "bad-location"),
    ] {
        assert_eq!(e.to_string(), c);
    }
}
