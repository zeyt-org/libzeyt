// SPDX-License-Identifier: Apache-2.0
//! What a formula may be before the engine reads it. Formulas come from files people send and from co-authors, so
//! they are untrusted: bounded in length and nesting before any parsing, and cut off from the world outside the
//! book — no web requests, no other workbooks, links only to the web and mail. The archive of an `.xlsx` is checked
//! before it is read by the model's `ooxml` checks (zeyt-doc-model); this is the formula side.

/// The longest formula, in characters (Excel's limit).
pub const FORMULA_MOST: usize = 8192;
/// The deepest nesting of brackets in a formula (Excel allows 64 levels of nested functions).
pub const NESTING_MOST: usize = 64;
/// The most operators in a formula: a chain of them is a tree as deep as it is long. The engine's parser has the same
/// bound (`ZEYT_MOST_OPERATORS`), this one stops a formula before any parsing.
pub const OPERATORS_MOST: usize = 1024;
/// The most signs in a row (`--1` turns text into a number; a thousand of them is an attack).
pub const SIGNS_IN_A_ROW_MOST: usize = 16;
/// The longest input of a cell, formula or text, in characters (Excel's limit for a cell).
pub const INPUT_MOST: usize = 32_767;
/// The longest input written by ids. A reference by ids is many times longer than in A1, so the A1 bounds are checked
/// on what the engine parses (the input written as A1); this one bounds the work of writing it.
pub const ID_INPUT_MOST: usize = 262_144;
/// The most rows of all sheets of a book together, and columns.
pub const ROWS_MOST: usize = 1_000_000;
/// The most columns of all sheets of a book together.
pub const COLUMNS_MOST: usize = 16_384;
/// The most defined names, merged areas and styles a book from a file may bring.
pub const NAMES_MOST: usize = 10_000;
/// See [`NAMES_MOST`].
pub const MERGES_MOST: usize = 100_000;
/// See [`NAMES_MOST`].
pub const STYLES_MOST: usize = 65_536;
/// The work one recalculation may do (cell reads and formula steps); past it, #CALC! (`zeyt_set_work_budget`).
pub const WORK_MOST: u64 = 50_000_000;
/// The most sheets in a book.
pub const SHEETS_MOST: usize = 256;
/// The most cells with input in a book.
pub const CELLS_MOST: usize = 2_000_000;
/// The longest link target, in bytes (as links in text).
pub const LINK_MOST: usize = 2048;
/// The engine's own bounds on what one formula may build, checked while it runs
/// (`vendor/ironcalc-base/src/zeyt_limits.rs`): how deep calls of a LAMBDA nest, in number and in stack; the elements
/// and the text of an array; the cells the arrays of a book spill into.
pub use ironcalc_base::zeyt_limits::{ARRAY_MOST, ARRAY_TEXT_MOST, LAMBDA_DEPTH_MOST, LAMBDA_STACK_MOST, SPILL_MOST};

/// Functions that reach outside the book: a request to the web, an outside program or library, an outside image.
/// IronCalc 0.9.1 has none of them; they are refused by name so that a newer engine does not let them in unnoticed.
const OUTSIDE: [&str; 6] = ["WEBSERVICE", "FILTERXML", "IMAGE", "RTD", "CALL", "REGISTER.ID"];

/// Whether an input may go to the engine; `Err` says why not. Anything that starts with `=`, `+` or `-` is checked as
/// a formula: the engine takes `+…` and `-…` that are not numbers as formulas, and a number passes these checks anyway.
pub fn check_formula(input: &str) -> Result<(), String> {
    let length = input.chars().count();
    if length > INPUT_MOST {
        return Err(format!("input: longer than {INPUT_MOST} characters"));
    }
    if !input.starts_with(['=', '+', '-']) {
        return Ok(());
    }
    if length > FORMULA_MOST {
        return Err(format!("formula: longer than {FORMULA_MOST} characters"));
    }
    let chars: Vec<char> = input.chars().collect();
    let mut depth = 0usize;
    let mut operators = 0usize;
    let mut signs = 0usize;
    let mut quoted = false;
    let mut sheet_quoted = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if quoted {
            if c == '"' {
                quoted = false;
            }
            i += 1;
            continue;
        }
        // A reference by ids, `{row|column}`: ids may hold `-` (UUIDs), which is no operator. Only what can be one is
        // passed over: braces with a quote or a bracket inside are an array, read like the rest of the formula (a `}`
        // in its text would otherwise end the passing over inside the text, and turn text and formula around).
        let reference = (c == '{' && !sheet_quoted)
            .then(|| chars[i..].iter().position(|&x| x == '}'))
            .flatten()
            .filter(|&close| chars[i..i + close].contains(&'|'))
            .filter(|&close| !chars[i + 1..i + close].iter().any(|x| "\"'(){".contains(*x)));
        if let Some(close) = reference {
            i += close + 1;
            signs = 0;
            continue;
        }
        // Operators, and signs in a row (spaces between them do not break the row).
        if i > 0 && !sheet_quoted && "+-*/^&=<>%".contains(c) {
            operators += 1;
            if operators > OPERATORS_MOST {
                return Err(format!("formula: more than {OPERATORS_MOST} operators"));
            }
            if c == '+' || c == '-' {
                signs += 1;
                if signs > SIGNS_IN_A_ROW_MOST {
                    return Err(format!("formula: more than {SIGNS_IN_A_ROW_MOST} signs in a row"));
                }
            } else {
                signs = 0;
            }
        } else if !c.is_whitespace() {
            signs = 0;
        }
        match c {
            // In a quoted sheet name a `"` is a character of the name, not the start of a text.
            '"' if !sheet_quoted => quoted = true,
            '\'' => sheet_quoted = !sheet_quoted,
            '(' | '{' if !sheet_quoted => {
                depth += 1;
                if depth > NESTING_MOST {
                    return Err(format!("formula: nested deeper than {NESTING_MOST}"));
                }
            }
            ')' | '}' if !sheet_quoted => depth = depth.saturating_sub(1),
            // A sheet's own name has no `[`: in a quoted name it is another workbook's (`'[1]Sheet (2)'!A1`), whatever
            // characters follow.
            '[' if sheet_quoted => return Err("formula: a reference to another workbook".to_string()),
            '[' => {
                // `[Book.xlsx]Sheet!A1`, `'[1]Sheet'!A1`: a reference to another workbook.
                if let Some(close) = chars[i..].iter().position(|&x| x == ']') {
                    let after = &chars[i + close + 1..];
                    let name_end = after.iter().position(|&x| !(x.is_alphanumeric() || " _.'-".contains(x)));
                    if name_end.is_some_and(|end| after[end] == '!') {
                        return Err("formula: a reference to another workbook".to_string());
                    }
                }
            }
            _ if c.is_alphabetic() || c == '_' => {
                // A name: a function if a bracket follows (IronCalc's parser skips whitespace between an identifier
                // and `(`). `_xlfn.`, `_xlws.`, and `_xlpm.` prefixes of files are looked through.
                let start = i;
                while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '.' || chars[i] == '_') {
                    i += 1;
                }
                let mut name = chars[start..i].iter().collect::<String>().to_uppercase();
                loop {
                    if let Some(rest) = name.strip_prefix("_XLFN.") {
                        name = rest.to_owned();
                    } else if let Some(rest) = name.strip_prefix("_XLWS.") {
                        name = rest.to_owned();
                    } else if let Some(rest) = name.strip_prefix("_XLPM.") {
                        name = rest.to_owned();
                    } else {
                        break;
                    }
                }
                let mut after = i;
                while after < chars.len() && chars[after].is_whitespace() {
                    after += 1;
                }
                if chars.get(after) == Some(&'(') && OUTSIDE.contains(&name.as_str()) {
                    return Err(format!("formula: {name} reaches outside the book"));
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    Ok(())
}

/// Whether a formula as an `.xlsx` keeps it — the text of `<f>` or of a `definedName`, without `=` — may be read: the
/// checks of [`check_formula`]. The model's `ooxml` check calls it on every formula of the archive before the engine
/// parses any of them.
pub fn check_xlsx_formula(text: &str) -> Result<(), String> {
    check_formula(&format!("={text}"))
}

/// Whether a link target may be opened: `http`, `https` or `mailto`, at most [`LINK_MOST`] bytes, no spaces or control
/// characters — the same rule as links in documents.
pub fn safe_link(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    let scheme = lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("mailto:");
    scheme && target.len() <= LINK_MOST && !target.chars().any(|c| c.is_whitespace() || c.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formulas_from_outside_are_bounded_and_kept_inside_the_book() {
        assert!(check_formula("=SUM(A1:A9)*2").is_ok());
        assert!(check_formula("плюс").is_ok());
        assert!(check_formula(&format!("={}", "1+".repeat(4100))).is_err());
        let deep = format!("={}1{}", "(".repeat(NESTING_MOST + 1), ")".repeat(NESTING_MOST + 1));
        assert!(check_formula(&deep).is_err());
        let fine = format!("={}1{}", "(".repeat(NESTING_MOST), ")".repeat(NESTING_MOST));
        assert!(check_formula(&fine).is_ok());
        for refused in [
            "=WEBSERVICE(\"https://x\")",
            "=WEBSERVICE (\"https://x\")",
            "=WEBSERVICE\t(\"https://x\")",
            "=_xlfn.WEBSERVICE(A1)",
            "=_xlpm.WEBSERVICE(A1)",
            "=_xlws._xlfn.RTD (\"a\",,\"b\")",
            "=filterxml(A1,\"//a\")",
            "=IMAGE(\"https://x/p.png\")",
            "=RTD(\"a\",,\"b\")",
            "=[Book.xlsx]Sheet1!A1",
            "='[1]Sheet 1'!A1+1",
            "=SUM([2]Sheet1!A1:A3)",
        ] {
            assert!(check_formula(refused).is_err(), "{refused}");
        }
        // Text in quotes and a quoted sheet name are not functions or workbooks.
        assert!(check_formula("=\"WEBSERVICE(\"&A1").is_ok());
        assert!(check_formula("=\"[Book]Sheet!A1\"").is_ok());
        assert!(check_formula("='Лист (2)'!A1").is_ok());
        // A cell named like a function is not a call.
        assert!(check_formula("=IMAGE1+1").is_ok());
    }

    #[test]
    fn quotes_and_braces_do_not_hide_the_rest_of_a_formula() {
        // A `"` in a quoted sheet name is a character of the name: what follows is still checked.
        assert!(check_formula("='x\"'!A1+WEBSERVICE(\"u\")").is_err());
        assert!(check_formula(&format!("='x\"'!A1+{}1{}", "(".repeat(NESTING_MOST + 1), ")".repeat(NESTING_MOST + 1))).is_err());
        assert!(check_formula("='Лист \"А\"'!A1+1").is_ok());
        // Braces with a `|` in a text are an array, not a reference by ids: the text and what follows are read.
        assert!(check_formula("={\"|}\",1}+WEBSERVICE(\"u\")").is_err());
        assert!(check_formula("={\"a|b\",1}").is_ok());
        assert!(check_formula("={s1!$r-1|$c-2}+1").is_ok());
        // Another workbook's sheet with a bracket in its name.
        assert!(check_formula("='[1]Sheet(2)'!A1").is_err());
        assert!(check_formula("='[Book.xlsx]Sheet (2)'!A1+1").is_err());
    }

    #[test]
    fn formulas_that_start_with_a_sign_are_formulas() {
        // The engine takes +… and -… that are not numbers as formulas.
        assert!(check_formula("+WEBSERVICE(\"https://x\")").is_err());
        assert!(check_formula(&format!("-{}1{}", "(".repeat(100_000), ")".repeat(100_000))).is_err());
        assert!(check_formula("-5").is_ok());
        assert!(check_formula("+A1*2").is_ok());
        // Long chains of operators and of signs.
        assert!(check_formula(&format!("={}1", "-".repeat(8000))).is_err());
        assert!(check_formula(&format!("={}1", "- ".repeat(17))).is_err());
        assert!(check_formula(&format!("={}1", "-".repeat(16))).is_ok());
        assert!(check_formula(&format!("=1{}", "+1".repeat(50_000))).is_err());
        assert!(check_formula(&format!("=1{}", "+1".repeat(OPERATORS_MOST))).is_ok());
        assert!(check_formula(&format!("=1{}", "+1".repeat(OPERATORS_MOST + 1))).is_err());
        // Text of any kind is bounded too; an operator inside quotes is text.
        assert!(check_formula(&"а".repeat(INPUT_MOST + 1)).is_err());
        assert!(check_formula(&format!("=\"{}\"", "+".repeat(5000))).is_ok());
        // Ids with dashes in references are not operators.
        let reference = "{0f8a-11-22-33|c-1-2-3}";
        assert!(check_formula(&format!("={}", vec![reference; 300].join("+"))).is_ok());
        // Formulas as an .xlsx keeps them.
        assert!(check_xlsx_formula("SUM(A1:A3)").is_ok());
        assert!(check_xlsx_formula("[1]Sheet1!A1").is_err());
        assert!(check_xlsx_formula(&"-".repeat(8000)).is_err());
    }

    #[test]
    fn links_only_to_the_web_and_mail() {
        assert!(safe_link("https://zeyt.org/a?b=c"));
        assert!(safe_link("mailto:a@b.c"));
        for refused in ["javascript:alert(1)", "file:///etc/passwd", "ftp://x", "https://a b", "data:text/html,x"] {
            assert!(!safe_link(refused), "{refused}");
        }
        assert!(!safe_link(&format!("https://{}", "a".repeat(LINK_MOST))));
    }
}
