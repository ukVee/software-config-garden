//! TEMPORARY (milestone `tui-stage-skeleton`, slices 002–004): the front's
//! frames, symbols and styles, cell for cell, as recorded before content and
//! state were split from drawing. Splitting must change nothing on screen.
//! Slice 004 removes this file, so no test pins the look once the owner
//! restyles.

use std::fmt::Write as _;

use super::*;

/// The frame sizes compared: wide, either side of `WIDE` 110 and of
/// `SHELF_FITS`, narrow, and the floor.
const SIZES: [(u16, u16); 7] = [
    (200, 62),
    (110, 30),
    (109, 19),
    (80, 40),
    (59, 24),
    (40, 30),
    (20, 6),
];

/// The model states compared, by name.
fn states() -> Vec<(&'static str, StageFront)> {
    let sheet = |mut front: StageFront, s: Subject| {
        front.open(s);
        front
    };
    let mouse = |mut front: StageFront| {
        front.rec.modality = Modality::Mouse;
        front.dense = Some(true);
        front
    };
    vec![
        ("idle", healthy()),
        ("alerting", alerting()),
        ("locked", with_fleet("locked", true, false)),
        ("paused", with_fleet("unlocked", true, true)),
        ("five-tiles", five_tiles()),
        ("mouse-alerting", mouse(alerting())),
        ("sheet-keeperd", sheet(healthy(), source(Source::Keeperd))),
        ("sheet-fleet", sheet(alerting(), source(Source::Fleet))),
        ("sheet-metric", sheet(healthy(), Subject::Metric(0))),
        (
            "mouse-sheet-keeperd",
            sheet(mouse(five_tiles()), source(Source::Keeperd)),
        ),
    ]
}

/// FNV-1a over every cell's symbol and style, row by row.
fn fingerprint(buf: &Buffer) -> u64 {
    let mut cells = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            let c = &buf[(x, y)];
            let _ = write!(cells, "{}\u{1}{:?}\u{2}", c.symbol(), c.style());
        }
        cells.push('\n');
    }
    cells.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Recorded at `8cebbbf` (pre-split), one line per state and size.
const RECORDED: &str = "\
idle 200x62 543da8829dbc3f03
idle 110x30 7c7049dccef551d7
idle 109x19 85e9a0200f02220d
idle 80x40 4cf6462ea00c183b
idle 59x24 fdc91c4bcf1983ee
idle 40x30 86149e7817002cfd
idle 20x6 7d58d46cb683b11c
alerting 200x62 2e36fed80eda7900
alerting 110x30 46e195deed6abbe5
alerting 109x19 b33cfbc674f0d0e4
alerting 80x40 42053aa97636e418
alerting 59x24 67e907de00d7ab08
alerting 40x30 f78a1e15258d7ce2
alerting 20x6 244d3800f8da4c29
locked 200x62 a271a8fd77852abc
locked 110x30 cc6eb899f1bf46a6
locked 109x19 a042a60c35e85c26
locked 80x40 1b3a9770d87f1962
locked 59x24 4bb83a1259de5841
locked 40x30 bdfb18454851f289
locked 20x6 4fb8360c49e6ae9f
paused 200x62 f2e6f3e30c7713ec
paused 110x30 922a73bc6456a703
paused 109x19 1375ffd1d58bdacd
paused 80x40 89fb564a521d35f0
paused 59x24 14027a29794bedb0
paused 40x30 40180b4f23cf0748
paused 20x6 4fb8360c49e6ae9f
five-tiles 200x62 160bae4809f29670
five-tiles 110x30 f747c03bc3e91fba
five-tiles 109x19 a181b9e2ae995926
five-tiles 80x40 4385e341fe84006d
five-tiles 59x24 e912a3facc5e6321
five-tiles 40x30 c9c996d3b37d26e5
five-tiles 20x6 b6018f1bbb4e98b6
mouse-alerting 200x62 020592580eab26a0
mouse-alerting 110x30 05ebb1e617054846
mouse-alerting 109x19 6821a40e4e6ac9f2
mouse-alerting 80x40 d562f6ca8323b234
mouse-alerting 59x24 c0b7f456be5213f6
mouse-alerting 40x30 2c52bb92b9e18565
mouse-alerting 20x6 e71d00f7cbbf161a
sheet-keeperd 200x62 ddff8937b3bcabaf
sheet-keeperd 110x30 4e9f907e39026f17
sheet-keeperd 109x19 bab1b5e37ecbe4c1
sheet-keeperd 80x40 10cadf661e17e004
sheet-keeperd 59x24 78062aaadfc7e3ff
sheet-keeperd 40x30 28468e23636147f6
sheet-keeperd 20x6 a28466b6165ff545
sheet-fleet 200x62 8f3cfcd05921fadd
sheet-fleet 110x30 d570fd9a4c8484bc
sheet-fleet 109x19 d5c95e1fd42728a3
sheet-fleet 80x40 ef0d4312b55f72d2
sheet-fleet 59x24 0d63c7a35603ee03
sheet-fleet 40x30 655e46a1621cc497
sheet-fleet 20x6 cce129d7bd8a5c90
sheet-metric 200x62 42679a632a935dd6
sheet-metric 110x30 1d89bba442e5c694
sheet-metric 109x19 abf458e0d34c8aa8
sheet-metric 80x40 3ef097f3536e9d4f
sheet-metric 59x24 5575ef8f2ef3b7d5
sheet-metric 40x30 3f0ce3e614153f02
sheet-metric 20x6 ad4d219eb6ded761
mouse-sheet-keeperd 200x62 93378ce7d5afee63
mouse-sheet-keeperd 110x30 598489a64720d652
mouse-sheet-keeperd 109x19 2e790eef8443e472
mouse-sheet-keeperd 80x40 731aa3f20d4f6451
mouse-sheet-keeperd 59x24 047b94f1487e5576
mouse-sheet-keeperd 40x30 01bd93560fc89b17
mouse-sheet-keeperd 20x6 e9e886f530c2ac2a";

#[test]
fn splitting_content_from_drawing_changes_no_cell() {
    let mut got = String::new();
    for (name, mut front) in states() {
        for (w, h) in SIZES {
            let area = Rect::new(0, 0, w, h);
            settle(&mut front, w, h);
            let mut buf = Buffer::empty(area);
            front.draw(&mut buf, area);
            let _ = writeln!(got, "{name} {w}x{h} {:016x}", fingerprint(&buf));
        }
    }
    assert_eq!(got.trim_end(), RECORDED, "\n<<<GOT\n{got}GOT>>>");
}
