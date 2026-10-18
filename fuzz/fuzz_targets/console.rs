// SPDX-License-Identifier: MIT

//! The text console under a loader's calls: strings of any code units and mode, cursor and
//! attribute requests in any order never panic, and the cursor stays inside the mode.

#![no_main]

use arbitrary::Arbitrary;
use cardea_gfx::{LinearFramebuffer, Pixel, TextConsole};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Op {
    SetMode(u8),
    SetAttribute(u8),
    SetCursor(u16, u16),
    EnableCursor(bool),
    ClearScreen,
    Redraw,
    Output(Vec<u16>),
    TestString(Vec<u16>),
}

#[derive(Arbitrary, Debug)]
struct Run {
    width: u16,
    height: u16,
    ops: Vec<Op>,
}

fuzz_target!(|run: Run| {
    let w = 640 + u32::from(run.width % 400);
    let h = 400 + u32::from(run.height % 400);
    let Ok(mut con) = TextConsole::new(w, h) else {
        return;
    };
    let mut buf = vec![Pixel::BLACK; (w * h) as usize];
    let mut fb = LinearFramebuffer::new(&mut buf, w, h, w as usize).unwrap();
    for op in run.ops {
        match op {
            Op::SetMode(m) => {
                let _ = con.set_mode(&mut fb, usize::from(m));
            }
            Op::SetAttribute(a) => {
                let _ = con.set_attribute(&mut fb, usize::from(a));
            }
            Op::SetCursor(c, r) => {
                let _ = con.set_cursor_position(&mut fb, usize::from(c), usize::from(r));
            }
            Op::EnableCursor(v) => {
                let _ = con.enable_cursor(&mut fb, v);
            }
            Op::ClearScreen => {
                let _ = con.clear_screen(&mut fb);
            }
            Op::Redraw => {
                let _ = con.redraw(&mut fb);
            }
            Op::Output(s) => {
                let _ = con.output_string(&mut fb, &s);
            }
            Op::TestString(s) => {
                let _ = con.test_string(&s);
            }
        }
        if let Some(m) = con.mode() {
            let (cols, rows) = con.query_mode(m).expect("the current mode is valid");
            let st = con.state();
            assert!((st.cursor_column as usize) < cols && (st.cursor_row as usize) < rows);
        }
    }
});
