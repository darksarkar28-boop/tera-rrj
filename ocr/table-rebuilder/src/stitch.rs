//! Bounded, in-memory reconstruction of structured table page fragments.
use serde::{Deserialize, Serialize};

const MAX_PAGES: usize = 128;
const MAX_COLUMNS: usize = 64;
const MAX_SLOTS: usize = 32_768;
const MAX_TEXT_BYTES: usize = 256 * 1024;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TablePage {
    pub page: u32,
    pub headers: Vec<String>,
    pub rows: Vec<Vec<Cell>>,
    /// True only when the upstream layout identified this as a continuation.
    #[serde(default)]
    pub continues_previous: bool,
    /// Upstream explicitly identified the first body row as a split continuation.
    #[serde(default)]
    pub continues_split_row: bool,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cell {
    pub text: String,
    #[serde(default = "one")]
    pub rowspan: usize,
    #[serde(default = "one")]
    pub colspan: usize,
}

fn one() -> usize {
    1
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Html,
    Markdown,
    Csv,
}

#[derive(Debug, Serialize)]
pub struct TableOutput {
    pub first_page: u32,
    pub last_page: u32,
    /// An expected continuation was split rather than ambiguously combined.
    pub separated_continuation: bool,
    pub content: String,
}

struct Grid<'a> {
    width: usize,
    slots: Vec<Option<&'a Cell>>,
    origins: Vec<bool>,
}

fn layout(page: &TablePage) -> Result<Grid<'_>, &'static str> {
    let width = page.headers.len();
    let height = page.rows.len();
    let mut slots = vec![None; width * height];
    let mut origins = vec![false; slots.len()];
    for (row, cells) in page.rows.iter().enumerate() {
        let mut col = 0;
        for cell in cells {
            while col < width && slots[row * width + col].is_some() {
                col += 1;
            }
            if cell.rowspan == 0
                || cell.colspan == 0
                || cell.rowspan > height - row
                || cell.colspan > width - col
            {
                return Err("cell span exceeds its page fragment");
            }
            for y in row..row + cell.rowspan {
                for x in col..col + cell.colspan {
                    let offset = y * width + x;
                    if slots[offset].is_some() {
                        return Err("overlapping cell spans");
                    }
                    slots[offset] = Some(cell);
                }
            }
            origins[row * width + col] = true;
            col += cell.colspan;
        }
    }
    Ok(Grid {
        width,
        slots,
        origins,
    })
}

fn html(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
}

fn markdown(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '\r' | '\n' => out.push(' '),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' | '|' | '*' | '_' | '`' | '[' | ']' | '~' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
}

fn csv(out: &mut String, text: &str) {
    // Quoting alone does not prevent spreadsheet formula interpretation.
    let trimmed = text.trim_start();
    let formula = trimmed.starts_with(['=', '+', '-', '@'])
        && !trimmed.trim_end().parse::<f64>().is_ok_and(f64::is_finite);
    out.push('"');
    if formula || text.starts_with(['\t', '\r', '\n']) {
        out.push('\'');
    }
    for c in text.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
}

fn flat_row<'a>(out: &mut String, format: Format, cells: impl Iterator<Item = &'a str>) {
    if matches!(format, Format::Markdown) {
        out.push('|');
    }
    for (i, text) in cells.enumerate() {
        match format {
            Format::Markdown => {
                out.push(' ');
                markdown(out, text);
                out.push_str(" |");
            }
            Format::Csv => {
                if i != 0 {
                    out.push(',');
                }
                csv(out, text);
            }
            Format::Html => unreachable!(),
        }
    }
    out.push_str(if matches!(format, Format::Csv) {
        "\r\n"
    } else {
        "\n"
    });
}

fn compatible(previous: &TablePage, next: &TablePage) -> bool {
    next.continues_previous
        && previous.page.checked_add(1) == Some(next.page)
        && previous.headers == next.headers
}

fn validate(pages: &[TablePage]) -> Result<usize, &'static str> {
    if pages.is_empty() || pages.len() > MAX_PAGES {
        return Err("invalid page count");
    }
    let mut total_slots = 0usize;
    let mut total_text = 0usize;
    let mut previous = None;
    for page in pages {
        if page.page == 0 || previous.is_some_and(|p: &TablePage| p.page >= page.page) {
            return Err("pages must be in increasing order");
        }
        let width = page.headers.len();
        if !(1..=MAX_COLUMNS).contains(&width) || page.rows.len() > MAX_SLOTS / width {
            return Err("invalid table dimensions");
        }
        total_slots += width * (page.rows.len() + 1);
        if total_slots > MAX_SLOTS {
            return Err("table slot limit exceeded");
        }
        for row in &page.rows {
            if row.len() > width {
                return Err("too many cells in row");
            }
        }
        for value in page
            .headers
            .iter()
            .map(String::as_str)
            .chain(page.rows.iter().flatten().map(|cell| cell.text.as_str()))
        {
            if value.len() > MAX_TEXT_BYTES - total_text {
                return Err("table text limit exceeded");
            }
            total_text += value.len();
        }
        layout(page)?;
        previous = Some(page);
    }
    Ok(total_text)
}

fn join_split_row(previous: &mut TablePage, next: &mut TablePage, text_budget: &mut usize) -> bool {
    if !compatible(previous, next) {
        return false;
    }
    let (Some(tail), Some(front)) = (previous.rows.last_mut(), next.rows.first()) else {
        return false;
    };
    // A seam is safe only when both rows completely cover the same columns with
    // matching spans and neither row depends on a vertical span. With a validated
    // grid, full-width coverage also excludes a rowspan arriving from above.
    let full_width = |cells: &[Cell]| {
        cells.iter().all(|cell| cell.rowspan == 1)
            && cells.iter().map(|cell| cell.colspan).sum::<usize>() == previous.headers.len()
    };
    if !full_width(tail)
        || !full_width(front)
        || tail.len() != front.len()
        || !tail.iter().zip(front).all(|(a, b)| a.colspan == b.colspan)
    {
        return false;
    }
    let separators = tail
        .iter()
        .zip(front)
        .filter(|(a, b)| !a.text.is_empty() && !b.text.is_empty())
        .count();
    if separators > *text_budget {
        return false;
    }
    *text_budget -= separators;
    for (a, b) in tail.iter_mut().zip(front) {
        if !a.text.is_empty() && !b.text.is_empty() {
            a.text.push('\n');
        }
        a.text.push_str(&b.text);
    }
    next.rows.remove(0);
    true
}

/// Reconstruct compatible consecutive fragments without guessing page seams.
/// Plain-text formats place horizontally merged cell text only at its origin.
pub fn rebuild(pages: &[TablePage], format: Format) -> Result<Vec<TableOutput>, &'static str> {
    use std::borrow::Cow;
    use std::fmt::Write as _;
    let mut text_budget = MAX_TEXT_BYTES - validate(pages)?;
    let mut pages = Cow::Borrowed(pages);
    let mut separate = vec![false; pages.len()];
    if pages.iter().any(|page| page.continues_split_row) {
        let owned = pages.to_mut();
        separate[0] = owned[0].continues_split_row;
        for (i, is_separate) in separate.iter_mut().enumerate().skip(1) {
            let (earlier, later) = owned.split_at_mut(i);
            if later[0].continues_split_row {
                *is_separate =
                    !join_split_row(&mut earlier[i - 1], &mut later[0], &mut text_budget);
            }
        }
    }
    let mut previous = None;
    let mut output: Vec<TableOutput> = Vec::new();
    for (page, separate) in pages.iter().zip(separate) {
        let width = page.headers.len();
        let grid = layout(page)?;
        let join = !separate && previous.is_some_and(|p| compatible(p, page));
        if !join {
            if matches!(format, Format::Html)
                && let Some(prior) = output.last_mut()
            {
                prior.content.push_str("</tbody></table>");
            }
            let mut content = String::new();
            match format {
                Format::Html => {
                    content.push_str("<table><thead><tr>");
                    for header in &page.headers {
                        content.push_str("<th>");
                        html(&mut content, header);
                        content.push_str("</th>");
                    }
                    content.push_str("</tr></thead><tbody>");
                }
                _ => {
                    flat_row(
                        &mut content,
                        format,
                        page.headers.iter().map(String::as_str),
                    );
                    if matches!(format, Format::Markdown) {
                        flat_row(&mut content, format, std::iter::repeat_n("---", width));
                    }
                }
            }
            output.push(TableOutput {
                first_page: page.page,
                last_page: page.page,
                separated_continuation: separate || page.continues_previous,
                content,
            });
        }
        let table = output.last_mut().expect("a table group is open");
        table.last_page = page.page;
        for (row, slots) in grid.slots.chunks_exact(grid.width).enumerate() {
            let origins = &grid.origins[row * width..(row + 1) * width];
            match format {
                Format::Html => {
                    table.content.push_str("<tr>");
                    for (&slot, &origin) in slots.iter().zip(origins) {
                        match slot {
                            Some(cell) if origin => {
                                table.content.push_str("<td");
                                if cell.rowspan > 1 {
                                    write!(table.content, " rowspan=\"{}\"", cell.rowspan).unwrap();
                                }
                                if cell.colspan > 1 {
                                    write!(table.content, " colspan=\"{}\"", cell.colspan).unwrap();
                                }
                                table.content.push('>');
                                html(&mut table.content, &cell.text);
                                table.content.push_str("</td>");
                            }
                            None => table.content.push_str("<td></td>"),
                            Some(_) => {}
                        }
                    }
                    table.content.push_str("</tr>");
                }
                _ => flat_row(
                    &mut table.content,
                    format,
                    slots.iter().zip(origins).map(|(slot, &origin)| {
                        slot.filter(|_| origin)
                            .map_or("", |cell| cell.text.as_str())
                    }),
                ),
            }
        }
        previous = Some(page);
    }
    if matches!(format, Format::Html) {
        output
            .last_mut()
            .expect("nonempty input")
            .content
            .push_str("</tbody></table>");
    }
    Ok(output)
}
