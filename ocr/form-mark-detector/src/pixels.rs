//! Conservative CPU detector for intact, upright square and round form controls.
//! It consumes actual grayscale pixels, not caller-supplied fill or confidence.
use serde::Serialize;
use tera_rrj_kernel::sha256_hex;

pub const MAX_PIXELS: usize = 2_000_000;
pub const MAX_INPUT: usize = MAX_PIXELS + 64;
const MAX_COMPONENTS: usize = 40_000;
const MAX_MARKS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkKind {
    Checkbox,
    Radio,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkState {
    Checked,
    Unchecked,
    Selected,
    Unselected,
    Indeterminate,
}

#[derive(Debug, Clone, Serialize)]
pub struct PixelMark {
    pub kind: MarkKind,
    pub state: MarkState,
    /// Half-open source pixel bounds.
    pub bbox: [usize; 4],
    pub normalized_bbox: [f64; 4],
    pub interior_ink_fraction: f64,
    pub outline_coverage: f64,
}

#[derive(Debug, Serialize)]
pub struct PixelResult {
    pub engine: &'static str,
    pub source_sha256: String,
    pub width: usize,
    pub height: usize,
    pub otsu_threshold: Option<u8>,
    pub mean_class_contrast: Option<f64>,
    pub marks: Vec<PixelMark>,
    pub requires_review: bool,
    pub accuracy_target_met: bool,
    pub latency_budget_met: bool,
}

fn parse_pgm(data: &[u8]) -> Result<(usize, usize, &[u8]), &'static str> {
    if !data.starts_with(b"P5\n") || data.len() > MAX_INPUT {
        return Err("canonical P5 image required");
    }
    let end = data[3..data.len().min(32)]
        .iter()
        .position(|&v| v == b'\n')
        .ok_or("missing dimensions")?
        + 3;
    let dims = std::str::from_utf8(&data[3..end]).map_err(|_| "invalid dimensions")?;
    let (w, h) = dims.split_once(' ').ok_or("invalid dimensions")?;
    let dimension = |s: &str| {
        if s.is_empty()
            || s.len() > 4
            || s.starts_with('0')
            || !s.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("invalid dimensions");
        }
        s.parse::<usize>().map_err(|_| "invalid dimensions")
    };
    let w = dimension(w)?;
    let h = dimension(h)?;
    if !(16..=3000).contains(&w) || !(16..=3000).contains(&h) || w * h > MAX_PIXELS {
        return Err("unsupported image dimensions");
    }
    let rest = data.get(end + 1..).ok_or("missing maxval")?;
    let pixels = rest.strip_prefix(b"255\n").ok_or("8-bit PGM required")?;
    if pixels.len() != w * h {
        return Err("incorrect raster length");
    }
    Ok((w, h, pixels))
}

/// Actual foreground-background Otsu threshold; no fabricated gain. A uniform
/// page or insufficient class contrast yields no usable threshold.
fn threshold(pixels: &[u8]) -> Option<(u8, f64)> {
    let mut hist = [0usize; 256];
    for &v in pixels {
        hist[v as usize] += 1;
    }
    let total = pixels.len() as f64;
    let sum: f64 = hist
        .iter()
        .enumerate()
        .map(|(i, n)| i as f64 * *n as f64)
        .sum();
    let mut low_n = 0.0;
    let mut low_sum = 0.0;
    let mut best = (0.0, 0, 0.0, 0.0);
    for (i, &n) in hist.iter().enumerate() {
        low_n += n as f64;
        low_sum += i as f64 * n as f64;
        let high_n = total - low_n;
        if low_n == 0.0 || high_n == 0.0 {
            continue;
        }
        let contrast = (sum - low_sum) / high_n - low_sum / low_n;
        let variance = low_n * high_n * contrast * contrast;
        if variance > best.0 {
            best = (variance, i as u8, contrast, low_n / total);
        }
    }
    (best.0 > 0.0 && best.2 >= 12.0 && best.3 < 0.45).then_some((best.1, best.2 / 255.0))
}

fn classify(mask: &[bool], width: usize, height: usize, bbox: [usize; 4]) -> Option<PixelMark> {
    let [x0, y0, x1, y1] = bbox;
    let (w, h) = (x1 - x0, y1 - y0);
    if !(12..=96).contains(&w)
        || !(12..=96).contains(&h)
        || w.abs_diff(h) > w.max(h) / 8
        || x0 == 0
        || y0 == 0
        || x1 == width
        || y1 == height
    {
        return None;
    }
    let ink = |x: usize, y: usize| mask[y * width + x];
    // Full frame evidence. Require each square side to have ink at its edge.
    let band = (w.min(h) / 8).max(1);
    let horizontal = |y: usize| {
        (x0..x1)
            .filter(|&x| (y..y + band).any(|yy| ink(x, yy)))
            .count() as f64
            / w as f64
    };
    let vertical = |x: usize| {
        (y0..y1)
            .filter(|&y| (x..x + band).any(|xx| ink(xx, y)))
            .count() as f64
            / h as f64
    };
    let square_score = horizontal(y0)
        .min(horizontal(y1 - band))
        .min(vertical(x0))
        .min(vertical(x1 - band));
    // A true round control has an annulus and white corners. Use 32 angular
    // sectors, measuring actual pixels in a narrow radial band.
    let mut ring = [false; 32];
    let mut corner_ink = 0;
    let mut corner_total = 0;
    let mut inner = (0usize, 0usize);
    let mut center = (0usize, 0usize);
    let mut outer = (0usize, 0usize);
    let mut square_inner = (0usize, 0usize);
    let mut extent = [w, h, 0, 0];
    for yy in 0..h {
        for xx in 0..w {
            let nx = (2.0 * xx as f64 + 1.0) / w as f64 - 1.0;
            let ny = (2.0 * yy as f64 + 1.0) / h as f64 - 1.0;
            let r2 = nx * nx + ny * ny;
            let dark = ink(x0 + xx, y0 + yy);
            if r2 > 1.32 {
                corner_total += 1;
                corner_ink += usize::from(dark);
            }
            if dark && (0.68..=1.12).contains(&r2) {
                let angle = ny.atan2(nx) + std::f64::consts::PI;
                let sector = ((angle / std::f64::consts::TAU * 32.0) as usize).min(31);
                ring[sector] = true;
            }
            if r2 <= 0.42 {
                inner.1 += 1;
                inner.0 += usize::from(dark);
                if r2 <= 0.18 {
                    center.1 += 1;
                    center.0 += usize::from(dark);
                } else {
                    outer.1 += 1;
                    outer.0 += usize::from(dark);
                }
            }
            if nx.abs() <= 0.64 && ny.abs() <= 0.64 {
                square_inner.1 += 1;
                square_inner.0 += usize::from(dark);
                if dark {
                    extent[0] = extent[0].min(xx);
                    extent[1] = extent[1].min(yy);
                    extent[2] = extent[2].max(xx + 1);
                    extent[3] = extent[3].max(yy + 1);
                }
            }
        }
    }
    let ratio = |n: (usize, usize)| n.0 as f64 / n.1.max(1) as f64;
    let ring_score = ring.iter().filter(|&&v| v).count() as f64 / 32.0;
    let corners = ratio((corner_ink, corner_total));
    let (kind, state, fraction, outline) = if square_score >= 0.90 && corners >= 0.35 {
        let f = ratio(square_inner);
        let spans = extent[2].saturating_sub(extent[0]) >= w / 3
            && extent[3].saturating_sub(extent[1]) >= h / 3;
        let state = if square_inner.0 == 0 {
            MarkState::Unchecked
        } else if f >= 0.08 && spans {
            MarkState::Checked
        } else {
            MarkState::Indeterminate
        };
        (MarkKind::Checkbox, state, f, square_score)
    } else if ring_score >= 0.875 && corners <= 0.10 && square_score < 0.80 && ratio(outer) < 0.80 {
        let f = ratio(inner);
        let state = if inner.0 == 0 {
            MarkState::Unselected
        } else if ratio(center) >= 0.55 && ratio(outer) <= 0.45 {
            MarkState::Selected
        } else {
            MarkState::Indeterminate
        };
        (MarkKind::Radio, state, f, ring_score)
    } else {
        return None;
    };
    Some(PixelMark {
        kind,
        state,
        bbox,
        normalized_bbox: [
            x0 as f64 / width as f64,
            y0 as f64 / height as f64,
            x1 as f64 / width as f64,
            y1 as f64 / height as f64,
        ],
        interior_ink_fraction: fraction,
        outline_coverage: outline,
    })
}

/// Bounded page detection from the actual image. No raw pixels are returned or
/// persisted. Unknown shapes can be missed; even empty results require review.
pub fn detect(data: &[u8]) -> Result<PixelResult, &'static str> {
    let (width, height, pixels) = parse_pgm(data)?;
    let otsu = threshold(pixels);
    let mut result = PixelResult {
        engine: "bounded_cpu_otsu_components",
        source_sha256: sha256_hex(data),
        width,
        height,
        otsu_threshold: otsu.map(|v| v.0),
        mean_class_contrast: otsu.map(|v| v.1),
        marks: Vec::new(),
        requires_review: true,
        accuracy_target_met: false,
        latency_budget_met: false,
    };
    let Some((threshold, _)) = otsu else {
        return Ok(result);
    };
    let mask: Vec<bool> = pixels.iter().map(|&v| v <= threshold).collect();
    let mut visited = vec![false; pixels.len()];
    let mut stack = Vec::new();
    let mut components = 0;
    for i in 0..pixels.len() {
        if !mask[i] || visited[i] {
            continue;
        }
        components += 1;
        if components > MAX_COMPONENTS {
            return Err("component budget exceeded");
        }
        visited[i] = true;
        stack.push(i);
        let (mut x0, mut y0, mut x1, mut y1) = (i % width, i / width, i % width + 1, i / width + 1);
        while let Some(pos) = stack.pop() {
            let (x, y) = (pos % width, pos / width);
            x0 = x0.min(x);
            y0 = y0.min(y);
            x1 = x1.max(x + 1);
            y1 = y1.max(y + 1);
            // Eight connectivity handles thin antialiased/diagonal outlines.
            for yy in y.saturating_sub(1)..=(y + 1).min(height - 1) {
                for xx in x.saturating_sub(1)..=(x + 1).min(width - 1) {
                    let next = yy * width + xx;
                    if mask[next] && !visited[next] {
                        visited[next] = true;
                        stack.push(next);
                    }
                }
            }
        }
        if let Some(mark) = classify(&mask, width, height, [x0, y0, x1, y1]) {
            if result.marks.len() >= MAX_MARKS {
                return Err("mark budget exceeded");
            }
            result.marks.push(mark);
        }
    }
    result
        .marks
        .sort_by_key(|m| (m.bbox[1], m.bbox[0], m.bbox[3], m.bbox[2]));
    // Any nested candidate (for example a square drawn inside another mark)
    // is ambiguous; do not emit two independent controls for one source region.
    for i in 0..result.marks.len() {
        for j in i + 1..result.marks.len() {
            let a = result.marks[i].bbox;
            let b = result.marks[j].bbox;
            if a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3] {
                result.marks[i].state = MarkState::Indeterminate;
                result.marks[j].state = MarkState::Indeterminate;
            }
        }
    }
    Ok(result)
}

/// An operator-provided field location. These labels describe the template,
/// not recognized identity, stamp content, or signature authenticity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InkZoneKind {
    StampZone,
    SignatureZone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InkState {
    InkPresent,
    Blank,
    Indeterminate,
}

#[derive(Debug, Clone, Serialize)]
pub struct InkZone {
    pub template_kind: InkZoneKind,
    pub bbox: [usize; 4],
    pub state: InkState,
    pub ink_fraction: f64,
    pub ignored_baseline_rows: usize,
    pub requires_review: bool,
}

/// Inspect pixels in template-provided stamp/signature fields; no semantic
/// detection or signature validation. Faint signals and partial marks abstain.
/// The scan is bounded by total requested pixel area and rejects overlap.
pub fn inspect_ink_zones(
    data: &[u8],
    zones: &[(InkZoneKind, [usize; 4])],
) -> Result<Vec<InkZone>, &'static str> {
    let (width, height, pixels) = parse_pgm(data)?;
    if zones.len() > 64 {
        return Err("zone count exceeded");
    }
    let mut total_area = 0usize;
    let mut output = Vec::with_capacity(zones.len());
    for (i, &(kind, bbox)) in zones.iter().enumerate() {
        let [x0, y0, x1, y1] = bbox;
        if x1 > width || y1 > height || x0 >= x1 || y0 >= y1 || x1 - x0 < 16 || y1 - y0 < 12 {
            return Err("invalid template zone");
        }
        for &(_, other) in &zones[..i] {
            if x0 < other[2] && other[0] < x1 && y0 < other[3] && other[1] < y1 {
                return Err("overlapping template zones");
            }
        }
        let (w, h) = (x1 - x0, y1 - y0);
        total_area += w * h;
        if total_area > MAX_PIXELS {
            return Err("zone pixel budget exceeded");
        }
        let crop: Vec<u8> = (y0..y1)
            .flat_map(|y| pixels[y * width + x0..y * width + x1].iter().copied())
            .collect();
        let mut result = InkZone {
            template_kind: kind,
            bbox,
            state: InkState::Indeterminate,
            ink_fraction: 0.0,
            ignored_baseline_rows: 0,
            requires_review: true,
        };
        if let Some((level, _)) = threshold(&crop) {
            let mut count = 0usize;
            let mut extent = [w, h, 0, 0];
            for y in 0..h {
                let row = &crop[y * w..(y + 1) * w];
                // Suppress only a thin, nearly full-width printed baseline in
                // the bottom fifth of a signature field; not arbitrary lines.
                if kind == InkZoneKind::SignatureZone
                    && y >= 4 * h / 5
                    && row.iter().filter(|&&v| v <= level).count() * 10 >= w * 9
                {
                    result.ignored_baseline_rows += 1;
                    continue;
                }
                for (x, &v) in row.iter().enumerate() {
                    if v <= level {
                        count += 1;
                        extent[0] = extent[0].min(x);
                        extent[1] = extent[1].min(y);
                        extent[2] = extent[2].max(x + 1);
                        extent[3] = extent[3].max(y + 1);
                    }
                }
            }
            let f = count as f64 / (w * h) as f64;
            result.ink_fraction = f;
            if result.ignored_baseline_rows > 3 {
                result.state = InkState::Indeterminate;
            } else if count == 0 {
                result.state = InkState::Blank;
            } else if (0.012..=0.35).contains(&f)
                && extent[2].saturating_sub(extent[0]) >= w / 10
                && extent[3].saturating_sub(extent[1]) >= h / 6
            {
                result.state = InkState::InkPresent;
            }
        } else if crop.iter().all(|&v| v >= 220) && crop.iter().all(|&v| v == crop[0]) {
            result.state = InkState::Blank;
        }
        output.push(result);
    }
    Ok(output)
}
