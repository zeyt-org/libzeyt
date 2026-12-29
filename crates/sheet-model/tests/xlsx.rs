// SPDX-License-Identifier: Apache-2.0
//! `.xlsx` in and out (the design notes T6): a round trip keeps what the book has; untrusted files are bounded; the reader is
//! fuzzed with damaged XML inside a valid archive.
#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use zeyt_sheet_model::{Area, SheetBook, SheetSimplified, StylePatch, XlsxError, xlsx_import};

fn first(book: &SheetBook) -> String {
    book.sheets()[0].id.clone()
}

fn shown(book: &SheetBook, sheet: &str, row: u32, col: u32) -> String {
    book.window(sheet, row, 1, col, 1)
        .unwrap()
        .cells
        .first()
        .map(|c| c.display.clone())
        .unwrap_or_default()
}

fn sample() -> SheetBook {
    let a = SheetBook::create(1, "Бюджет", 20, 6).unwrap();
    let s = first(&a);
    a.set_input(&s, 0, 0, "Статья").unwrap();
    a.set_input(&s, 0, 1, "Сумма").unwrap();
    for (i, (name, sum)) in [
        ("Аренда", "50000"),
        ("Еда", "30000.5"),
        ("Транспорт", "4500"),
    ]
    .iter()
    .enumerate()
    {
        a.set_input(&s, i as u32 + 1, 0, name).unwrap();
        a.set_input(&s, i as u32 + 1, 1, sum).unwrap();
    }
    a.set_input(&s, 4, 0, "Итого").unwrap();
    a.set_input(&s, 4, 1, "=SUM(B2:B4)").unwrap();
    let bold = StylePatch {
        bold: Some(true),
        fill: Some(Some("#FFEEAA".into())),
        ..StylePatch::default()
    };
    a.set_style(
        &s,
        Area {
            row0: 0,
            col0: 0,
            row1: 0,
            col1: 1,
        },
        &bold,
    )
    .unwrap();
    let money = StylePatch {
        number_format: Some(Some("#,##0.00".into())),
        ..StylePatch::default()
    };
    a.set_style(
        &s,
        Area {
            row0: 1,
            col0: 1,
            row1: 4,
            col1: 1,
        },
        &money,
    )
    .unwrap();
    a.merge(
        &s,
        Area {
            row0: 6,
            col0: 0,
            row1: 7,
            col1: 2,
        },
    )
    .unwrap();
    a.freeze(&s, 1, 1).unwrap();
    a.set_row_height(&s, 0, 1, 30).unwrap();
    a.set_col_width(&s, 0, 1, 120).unwrap();
    a.set_rows_hidden(&s, 10, 1, true).unwrap();
    let s2 = a.add_sheet("Итоги", 5, 3).unwrap();
    a.set_input(&s2, 0, 0, "=Бюджет!B5*2").unwrap();
    a.set_sheet_color(&s2, Some("#3366FF")).unwrap();
    a
}

#[test]
fn a_round_trip_keeps_the_book() {
    let a = sample();
    let out = a.xlsx_export().unwrap();
    assert_eq!(
        out.simplified,
        [SheetSimplified::Formatting],
        "the tab colour does not go out"
    );
    let imported = xlsx_import(out.bytes, 2).unwrap();
    assert!(imported.simplified.is_empty(), "{:?}", imported.simplified);
    let b = SheetBook::open(&imported.state, 2).unwrap();
    let (sa, sb) = (a.sheets(), b.sheets());
    assert_eq!(sa.len(), sb.len());
    for (x, y) in sa.iter().zip(&sb) {
        assert_eq!(
            (&x.name, x.frozen_rows, x.frozen_cols, x.hidden),
            (&y.name, y.frozen_rows, y.frozen_cols, y.hidden)
        );
    }
    let (s, t) = (first(&a), first(&b));
    assert_eq!(shown(&b, &t, 4, 1), "84,500.50");
    assert_eq!(b.input(&t, 4, 1).unwrap(), "=SUM(B2:B4)");
    assert_eq!(shown(&b, &sb[1].id, 0, 0), shown(&a, &sa[1].id, 0, 0));
    let (wa, wb) = (
        a.window(&s, 0, 12, 0, 6).unwrap(),
        b.window(&t, 0, 12, 0, 6).unwrap(),
    );
    let cells = |w: &zeyt_sheet_model::Window| -> Vec<(u32, u32, String)> {
        w.cells
            .iter()
            .filter(|c| !c.display.is_empty())
            .map(|c| (c.row, c.col, c.display.clone()))
            .collect()
    };
    assert_eq!(cells(&wa), cells(&wb));
    assert_eq!(wa.merges, wb.merges);
    let style = |w: &zeyt_sheet_model::Window, book: &SheetBook| {
        let c = w.cells.iter().find(|c| c.row == 0 && c.col == 0).unwrap();
        book.style(&c.style)
    };
    assert_eq!(style(&wa, &a), style(&wb, &b));
    assert_eq!(wb.rows[0].size, 30);
    assert_eq!(wb.cols[0].size, 120);
    assert!(wb.rows[10].hidden);
}

#[test]
fn what_the_book_cannot_hold_is_refused() {
    assert_eq!(
        xlsx_import(b"not a zip".to_vec(), 1).unwrap_err(),
        XlsxError::NotXlsx
    );
    assert_eq!(
        xlsx_import(vec![0; zeyt_sheet_model::MAX_XLSX + 1], 1).unwrap_err(),
        XlsxError::TooLarge
    );
    // A sheet past the rows a book may have: refused before ids are made for it.
    let mut model = ironcalc_base::Model::new_empty("x", "en", "UTC", "en").unwrap();
    model.set_user_input(0, 200_000, 1, "x".into()).unwrap();
    model.evaluate();
    let file = ironcalc::export::save_xlsx_to_writer(&model, std::io::Cursor::new(Vec::new()))
        .unwrap()
        .into_inner();
    assert_eq!(
        xlsx_import(file, 1).unwrap_err(),
        XlsxError::Limit("sheet size")
    );
    // A formula the engine's guard refuses.
    let mut model = ironcalc_base::Model::new_empty("x", "en", "UTC", "en").unwrap();
    model
        .set_user_input(0, 1, 1, "=WEBSERVICE(\"http://evil\")".into())
        .unwrap();
    model.evaluate();
    let file = ironcalc::export::save_xlsx_to_writer(&model, std::io::Cursor::new(Vec::new()))
        .unwrap()
        .into_inner();
    assert_eq!(
        xlsx_import(file, 1).unwrap_err(),
        XlsxError::Formula,
        "refused before IronCalc reads the file"
    );
    // The same in a defined name, with the formula's quotes escaped in the XML.
    let base = sample().xlsx_export().unwrap().bytes;
    let named = repack(&base, |name, data| {
        if name == "xl/workbook.xml" {
            let text = String::from_utf8(data.clone()).unwrap();
            let defined = "<definedNames><definedName name=\"x\">WEBSERVICE(&quot;http://evil&quot;)</definedName></definedNames></workbook>";
            *data = text.replacen("</workbook>", defined, 1).into_bytes();
        }
    });
    assert_eq!(xlsx_import(named, 1).unwrap_err(), XlsxError::Formula);
}

#[test]
fn unknown_functions_are_reported_on_export() {
    let a = SheetBook::create(1, "Лист 1", 3, 3).unwrap();
    let s = first(&a);
    a.set_input(&s, 0, 0, "=НЕТТАКОЙ(1)").unwrap();
    assert!(
        a.xlsx_export()
            .unwrap()
            .simplified
            .contains(&SheetSimplified::UnknownFunctions)
    );
}

/// Unpacks an archive, lets `change` alter its parts, packs it again.
fn repack(bytes: &[u8], change: impl Fn(&str, &mut Vec<u8>)) -> Vec<u8> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for i in 0..archive.len() {
        let mut f = archive.by_index(i).unwrap();
        let name = f.name().to_string();
        let mut data = Vec::new();
        f.read_to_end(&mut data).unwrap();
        change(&name, &mut data);
        out.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        out.write_all(&data).unwrap();
    }
    out.finish().unwrap().into_inner()
}

#[test]
fn fuzz_the_reader_with_damaged_parts() {
    let rounds: u64 = std::env::var("FUZZ_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(60);
    let base = sample().xlsx_export().unwrap().bytes;
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    let mut timed_out = 0;
    for round in 0..rounds {
        let mut picks = Vec::new();
        for _ in 0..8 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            picks.push(x);
        }
        let file = repack(&base, |name, data| {
            if !name.ends_with(".xml") || data.is_empty() || picks[0] % 3 != name.len() as u64 % 3 {
                return;
            }
            let at = (picks[1] as usize) % data.len();
            match picks[2] % 6 {
                0 => data.truncate(at),
                1 => data[at] = picks[3] as u8,
                2 => {
                    let snippet: &[u8] = [
                        &b"<c r=\"XFD1048576\"><v>1</v></c>"[..],
                        b"<f>WEBSERVICE(1)</f>",
                        b"\xff\xfe",
                        b"<row r=\"-5\">",
                        b"<mergeCell ref=\"A1:XFD1048576\"/>",
                        b"&#0;",
                    ][(picks[4] % 6) as usize];
                    data.splice(at..at, snippet.iter().copied());
                }
                3 => {
                    let n = (picks[5] % 200) as usize;
                    let deep = b"<x>".repeat(n);
                    data.splice(at..at, deep);
                }
                4 => data
                    .drain(at..(at + (picks[6] % 64) as usize).min(data.len()))
                    .for_each(drop),
                _ => {
                    let from = (picks[6] as usize) % data.len();
                    let piece: Vec<u8> = data[from..(from + 40).min(data.len())].to_vec();
                    data.splice(at..at, piece);
                }
            }
        });
        let started = std::time::Instant::now();
        match xlsx_import(file, 9) {
            Ok(imported) => {
                // Whatever came in opens as a book within its limits.
                let b = SheetBook::open(&imported.state, 9).unwrap();
                assert!(b.within_limits(), "round {round}");
                for info in b.sheets() {
                    b.window(&info.id, 0, info.rows.min(50), 0, info.cols.min(20))
                        .unwrap();
                }
            }
            Err(XlsxError::TimedOut) => timed_out += 1,
            Err(_) => {}
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(40),
            "round {round}"
        );
    }
    assert_eq!(timed_out, 0);
}

/// Formulas are found where IronCalc finds sheets — by the workbook's relationships — and in every kind of formula
/// element (review of the book model, finding 2).
#[test]
fn formulas_in_any_sheet_part_and_any_formula_element_are_checked() {
    let base = sample().xlsx_export().unwrap().bytes;
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&base)).unwrap();
    let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for i in 0..archive.len() {
        let mut f = archive.by_index(i).unwrap();
        let mut name = f.name().to_string();
        let mut data = Vec::new();
        f.read_to_end(&mut data).unwrap();
        let mut text = String::from_utf8(data.clone()).unwrap_or_default();
        if name == "xl/worksheets/sheet1.xml" {
            name = "xl/zz/s1.xml".into();
            let rule = "<dataValidations count=\"1\"><dataValidation type=\"custom\" sqref=\"A1\"><formula1>WEBSERVICE(\"http://evil\")</formula1></dataValidation></dataValidations></worksheet>";
            text = text.replacen("</worksheet>", rule, 1);
            data = text.into_bytes();
        } else if name == "xl/_rels/workbook.xml.rels" || name == "[Content_Types].xml" {
            data = text
                .replace("worksheets/sheet1.xml", "zz/s1.xml")
                .into_bytes();
        }
        out.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        out.write_all(&data).unwrap();
    }
    let file = out.finish().unwrap().into_inner();
    assert_eq!(xlsx_import(file, 1).unwrap_err(), XlsxError::Formula);
}

/// `<col>` spans may overlap and repeat: each column takes what the last span over it says, and a sheet with more
/// spans than Excel has columns is refused before any is walked.
#[test]
fn column_spans_are_bounded_and_overlap() {
    let base = sample().xlsx_export().unwrap().bytes;
    let with_cols = |cols: String| {
        repack(&base, |name, data| {
            if name == "xl/worksheets/sheet1.xml" {
                let text = String::from_utf8(data.clone()).unwrap();
                let text = match (text.find("<cols>"), text.find("</cols>")) {
                    (Some(from), Some(to)) => format!("{}{}", &text[..from], &text[to + 7..]),
                    _ => text,
                };
                *data = text
                    .replacen("<sheetData", &format!("<cols>{cols}</cols><sheetData"), 1)
                    .into_bytes();
            }
        })
    };
    let spans = "<col min=\"1\" max=\"3\" width=\"20\" customWidth=\"1\"/>\
                 <col min=\"2\" max=\"2\" width=\"5\" customWidth=\"1\" hidden=\"1\"/>\
                 <col min=\"2\" max=\"16384\" width=\"9\"/>";
    let imported = xlsx_import(with_cols(spans.to_string()), 1).unwrap();
    let b = SheetBook::open(&imported.state, 1).unwrap();
    let cols = b.window(&first(&b), 0, 1, 0, 4).unwrap().cols;
    assert_eq!(cols[2].size, cols[0].size);
    assert!(cols[0].size > cols[1].size && cols[1].size > 0 && cols[3].size == 0);
    assert_eq!(
        cols.iter().map(|c| c.hidden).collect::<Vec<_>>(),
        [false, true, false, false]
    );
    let many = "<col min=\"1\" max=\"1\" width=\"9\" customWidth=\"1\"/>".repeat(16_385);
    assert_eq!(
        xlsx_import(with_cols(many), 1).unwrap_err(),
        XlsxError::Limit("columns")
    );
}

/// A formula that reads past the last cell with data is an ordinary formula: the sheet is as large as it reads.
#[test]
fn a_formula_may_read_past_the_data() {
    let a = SheetBook::create(1, "Лист 1", 300, 4).unwrap();
    let s = first(&a);
    for row in 1..20 {
        a.set_input(&s, row, 1, "2").unwrap();
    }
    a.set_input(&s, 0, 3, "=SUM(B2:B250)").unwrap();
    let file = a.xlsx_export().unwrap().bytes;
    let b = SheetBook::open(&xlsx_import(file, 2).unwrap().state, 2).unwrap();
    let s = first(&b);
    assert_eq!(shown(&b, &s, 0, 3), "38");
    assert_eq!(b.input(&s, 0, 3).unwrap(), "=SUM(B2:B250)");
    assert_eq!(b.sheets()[0].rows, 250);
}
