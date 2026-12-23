//! Bounded grayscale PGM image operations. No thresholding of returned pixels.
use serde::Serialize;
use std::time::Instant;

pub const MAX_PIXELS: usize = 12_000_000;
pub const MAX_SIDE: usize = 4096;
const MAX_OUTPUT: usize = 16_000_000;

#[derive(Clone, Debug, PartialEq)]
pub struct Gray {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u8>,
}

fn validate(w: usize, h: usize, n: usize, cap: usize) -> Result<(), &'static str> {
    if !(32..=MAX_SIDE).contains(&w)
        || !(32..=MAX_SIDE).contains(&h)
        || w.checked_mul(h) != Some(n)
        || n > cap
    {
        Err("invalid grayscale raster dimensions")
    } else {
        Ok(())
    }
}

impl Gray {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        // Canonical P5 only: no implicit conversion from binary, RGB or 16-bit formats.
        let mut parts = bytes.splitn(4, |b| *b == b'\n');
        if parts.next() != Some(b"P5") {
            return Err("expected canonical P5 grayscale");
        }
        let dims = std::str::from_utf8(parts.next().ok_or("missing dimensions")?)
            .map_err(|_| "invalid dimensions")?;
        let (w, h) = dims.split_once(' ').ok_or("invalid dimensions")?;
        let w = w.parse::<usize>().map_err(|_| "invalid width")?;
        let h = h.parse::<usize>().map_err(|_| "invalid height")?;
        if parts.next() != Some(b"255") {
            return Err("only 8-bit grayscale supported");
        }
        let pixels = parts.next().ok_or("missing pixels")?;
        validate(w, h, pixels.len(), MAX_PIXELS)?;
        Ok(Self {
            width: w,
            height: h,
            pixels: pixels.to_vec(),
        })
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = format!("P5\n{} {}\n255\n", self.width, self.height).into_bytes();
        out.extend_from_slice(&self.pixels);
        out
    }
}

fn raster_digest(image: &Gray) -> String {
    let mut hash = blake3::Hasher::new();
    hash.update(format!("P5\n{} {}\n255\n", image.width, image.height).as_bytes());
    hash.update(&image.pixels);
    hash.finalize().to_hex().to_string()
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub source_size_px: [usize; 2],
    pub ocr_size_px: [usize; 2],
    pub source_from_ocr: Option<[f64; 6]>,
    pub deskewed_to_source: [f64; 6],
    pub curl_inverse: Option<CurlMap>,
    pub skew_degrees: f64,
    pub skew_review: &'static str,
    pub background_range: [u8; 2],
    pub illumination_applied: bool,
    pub curl_review: &'static str,
    pub grayscale_bits: u8,
    pub pixels_elapsed_ms: f64,
    pub source_blake3: String,
    pub output_blake3: String,
    pub representative_accuracy_verified: bool,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct CurlMap {
    /// y on deskewed raster = output y - pad + coefficient * ((x-width/2)/(width/2))^2.
    pub coefficient_px: f64,
    pub pad_px: usize,
    pub deskewed_width: usize,
}

impl CurlMap {
    pub fn deskewed_from_output(self, x: f64, y: f64) -> (f64, f64) {
        let u = (x - self.deskewed_width as f64 / 2.0) / (self.deskewed_width as f64 / 2.0);
        (x, y - self.pad_px as f64 + self.coefficient_px * u * u)
    }
}

/// Parallelize independent output rows on larger native pages, with a bounded worker count.
fn rows_mut<F: Fn(usize, &mut [u8]) + Sync>(pixels: &mut [u8], width: usize, job: F) {
    let height = pixels.len() / width;
    let workers = if pixels.len() >= 1_000_000 && !cfg!(target_arch = "wasm32") {
        std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(4)
    } else {
        1
    };
    if workers <= 1 {
        for (y, row) in pixels.chunks_exact_mut(width).enumerate() {
            job(y, row);
        }
        return;
    }
    let block = height.div_ceil(workers);
    std::thread::scope(|scope| {
        let job = &job;
        for (part, data) in pixels.chunks_mut(block * width).enumerate() {
            scope.spawn(move || {
                for (y, row) in data.chunks_exact_mut(width).enumerate() {
                    job(part * block + y, row);
                }
            });
        }
    });
}

/// Bright background estimates from actual sampled tile percentiles.
/// Small tiles with insufficient bright evidence are not corrected.
fn illuminate(mut image: Gray) -> (Gray, [u8; 2], bool) {
    let (w, h) = (image.width, image.height);
    let gx = w.div_ceil(96);
    let gy = h.div_ceil(96);
    let tw = w as f64 / gx as f64;
    let th = h as f64 / gy as f64;
    let mut estimates = Vec::with_capacity(gx * gy);
    for ty in 0..gy {
        for tx in 0..gx {
            let (x0, x1) = (
                (tx as f64 * tw) as usize,
                ((tx + 1) as f64 * tw).round().min(w as f64) as usize,
            );
            let (y0, y1) = (
                (ty as f64 * th) as usize,
                ((ty + 1) as f64 * th).round().min(h as f64) as usize,
            );
            let mut bins = [0_u32; 256];
            let mut count = 0;
            for y in (y0..y1).step_by(3) {
                for x in (x0..x1).step_by(3) {
                    bins[image.pixels[y * w + x] as usize] += 1;
                    count += 1;
                }
            }
            let mut sum = 0;
            let q = bins
                .iter()
                .position(|v| {
                    sum += *v;
                    sum >= count * 85 / 100
                })
                .unwrap_or(255);
            estimates.push(q as u8);
        }
    }
    let min = *estimates.iter().min().unwrap();
    let max = *estimates.iter().max().unwrap();
    if max.saturating_sub(min) < 18 || min < 65 {
        return (image, [min, max], false);
    }
    let interp = |i: usize, step: f64, n: usize| {
        let u = ((i as f64 + 0.5) / step - 0.5).clamp(0.0, (n - 1) as f64);
        let j = u.floor() as usize;
        (
            j,
            (j + 1).min(n - 1),
            ((u - j as f64) * 256.0).round() as u32,
        )
    };
    let xs: Vec<_> = (0..w).map(|x| interp(x, tw, gx)).collect();
    let gains: Vec<u32> = estimates
        .iter()
        .map(|v| (u32::from(max) * 4096 / u32::from(*v)).min(12288))
        .collect();

    rows_mut(&mut image.pixels, w, |y, row| {
        let mut row_gains = [0_u32; 43];
        let (y0, y1, fy) = interp(y, th, gy);
        for (x, v) in row_gains[..gx].iter_mut().enumerate() {
            *v = (gains[y0 * gx + x] * (256 - fy) + gains[y1 * gx + x] * fy + 128) >> 8;
        }
        for (pixel, (x0, x1, fx)) in row.iter_mut().zip(xs.iter().copied()) {
            let gain = (row_gains[x0] * (256 - fx) + row_gains[x1] * fx + 128) >> 8;
            *pixel = ((u32::from(*pixel) * gain + 2048) >> 12).min(255) as u8;
        }
    });
    (image, [min, max], true)
}

/// Find dominant near-horizontal text-line orientation by maximizing dark-point projection concentration.
fn estimate_skew(image: &Gray) -> (f64, &'static str) {
    let (w, h) = (image.width, image.height);
    let stride = (w.max(h) / 550).max(1);
    let mut points = Vec::new();
    for y in (h / 20..h - h / 20).step_by(stride) {
        for x in (w / 20..w - w / 20).step_by(stride) {
            if image.pixels[y * w + x] < 145 {
                points.push((x as f64 / stride as f64, y as f64 / stride as f64));
            }
        }
    }
    if points.len() < 80 || points.len() > (w / stride + 1) * (h / stride + 1) / 2 {
        return (0.0, "insufficient_line_evidence");
    }
    let skip = points.len().div_ceil(35_000);
    let n = (w + h) / stride + 4;
    let shift = w as f64 / stride as f64;
    let score = |angle: f64| {
        let radians = angle.to_radians();
        let (s, c) = radians.sin_cos();
        let mut bins = vec![0_u32; n];
        for (x, y) in points.iter().step_by(skip) {
            let k = (c * y - s * x + shift).round() as usize;
            if k < n {
                bins[k] += 1;
            }
        }
        bins.iter()
            .map(|v| u64::from(*v) * u64::from(*v))
            .sum::<u64>() as f64
    };
    let zero = score(0.0);
    let mut best = (0.0, zero);
    for i in -24..=24 {
        let a = f64::from(i) * 0.5;
        let s = score(a);
        if s > best.1 {
            best = (a, s);
        }
    }
    let coarse = best.0;
    for i in -4..=4 {
        let a = coarse + f64::from(i) * 0.1;
        if a.abs() > 12.0 {
            continue;
        }
        let s = score(a);
        if s > best.1 {
            best = (a, s);
        }
    }
    if best.0.abs() < 0.25 {
        return (0.0, "near_horizontal");
    }
    if best.0.abs() >= 11.9
        || best.1 < zero * 1.08
        || best.1 < score(best.0 - 1.0).max(score(best.0 + 1.0)) * 1.025
    {
        return (0.0, "ambiguous_orientation");
    }
    (best.0, "measured_projection_peak")
}

fn apply_affine(image: Gray, angle: f64) -> Result<(Gray, [f64; 6]), &'static str> {
    if angle == 0.0 {
        return Ok((image, [1.0, 0.0, 0.0, 0.0, 1.0, 0.0]));
    }
    let (w, h) = (image.width, image.height);
    let (s, c) = angle.to_radians().sin_cos();
    let ow = (w as f64 * c.abs() + h as f64 * s.abs()).ceil() as usize;
    let oh = (h as f64 * c.abs() + w as f64 * s.abs()).ceil() as usize;
    validate(ow, oh, ow * oh, MAX_OUTPUT)?;
    // Half-open edge coordinates, sample at pixel centers. Matrix is output->source (#47).
    let tx = w as f64 / 2.0 - c * ow as f64 / 2.0 + s * oh as f64 / 2.0;
    let ty = h as f64 / 2.0 - s * ow as f64 / 2.0 - c * oh as f64 / 2.0;
    let mat = [c, -s, tx, s, c, ty];
    let mut pixels = vec![255; ow * oh];
    // Q16 incremental coordinates; interpolate eight-bit intensities with Q8 fractions.
    let scale = 65536.0;
    let dc = (c * scale).round() as i64;
    let ds = (s * scale).round() as i64;
    rows_mut(&mut pixels, ow, |y, row| {
        let yy = y as f64 + 0.5;
        let mut xx = ((c * 0.5 - s * yy + tx - 0.5) * scale).round() as i64;
        let mut sy = ((s * 0.5 + c * yy + ty - 0.5) * scale).round() as i64;
        for dest in row {
            if xx >= -32768
                && sy >= -32768
                && xx < (w as i64 * 65536 - 32768)
                && sy < (h as i64 * 65536 - 32768)
            {
                let ix = xx.max(0).min((w as i64 - 1) * 65536);
                let iy = sy.max(0).min((h as i64 - 1) * 65536);
                let x0 = (ix >> 16) as usize;
                let y0 = (iy >> 16) as usize;
                let x1 = (x0 + 1).min(w - 1);
                let y1 = (y0 + 1).min(h - 1);
                let fx = ((ix >> 8) & 255) as u32;
                let fy = ((iy >> 8) & 255) as u32;
                let top = u32::from(image.pixels[y0 * w + x0]) * (256 - fx)
                    + u32::from(image.pixels[y0 * w + x1]) * fx;
                let bot = u32::from(image.pixels[y1 * w + x0]) * (256 - fx)
                    + u32::from(image.pixels[y1 * w + x1]) * fx;
                *dest = ((top * (256 - fy) + bot * fy + 32768) >> 16) as u8;
            }
            xx += dc;
            sy += ds;
        }
    });
    Ok((
        Gray {
            width: ow,
            height: oh,
            pixels,
        },
        mat,
    ))
}

/// Narrow 2D cylindrical-like vertical displacement fit: compare measured horizontal
/// line projections in five x strips. Only symmetric, high-correlation fits are applied.
fn estimate_curl(image: &Gray) -> Option<f64> {
    let (w, h) = (image.width, image.height);
    if w < 240 || h < 160 {
        return None;
    }
    let centers = [0.15, 0.325, 0.5, 0.675, 0.85];
    let mut rows = vec![vec![0.0_f64; h]; 5];
    let half = (w / 40).max(3);
    for (i, p) in centers.iter().enumerate() {
        let cx = (w as f64 * p) as usize;
        for (y, out) in rows[i].iter_mut().enumerate() {
            *out = (cx - half..cx + half)
                .map(|x| {
                    if image.pixels[y * w + x] < 145 {
                        1.0
                    } else {
                        0.0
                    }
                })
                .sum();
        }
        if rows[i].iter().sum::<f64>() < 100.0 {
            return None;
        }
    }
    let bound = (h / 12).min(48) as i32;
    let margin = bound as usize + 2;
    if 2 * margin >= h {
        return None;
    }
    let base = &rows[2];
    let mut samples = Vec::new();
    for i in [0, 1, 3, 4] {
        let mut scores = Vec::new();
        for dy in -bound..=bound {
            let (mut dot, mut aa, mut bb) = (0.0, 0.0, 0.0);
            for (y, a) in base.iter().enumerate().take(h - margin).skip(margin) {
                let b = rows[i][(y as i32 + dy) as usize];
                dot += a * b;
                aa += a * a;
                bb += b * b;
            }
            let value = if aa * bb > 0.0 {
                dot / (aa * bb).sqrt()
            } else {
                0.0
            };
            scores.push((dy, value));
        }
        scores.sort_by(|a, b| b.1.total_cmp(&a.1));
        let (dy, score) = scores[0];
        let other = scores
            .iter()
            .find(|v| (v.0 - dy).abs() > 2)
            .map_or(0.0, |v| v.1);
        if score < 0.78 || score - other < 0.045 || dy.abs() >= bound {
            return None;
        }
        let u = 2.0 * (centers[i] - 0.5);
        samples.push((u * u, f64::from(dy)));
    }
    let denom = samples.iter().map(|(x, _)| x * x).sum::<f64>();
    let a = samples.iter().map(|(x, y)| x * y).sum::<f64>() / denom;
    if a.abs() < 3.0
        || a.abs() > f64::from(bound) * 1.5
        || samples.iter().any(|(x, y)| (a * x - y).abs() > 2.0)
    {
        return None;
    }
    Some(a)
}

fn apply_curl(image: Gray, coefficient: f64) -> Result<(Gray, CurlMap), &'static str> {
    let (w, h) = (image.width, image.height);
    let pad = coefficient.abs().ceil() as usize + 1;
    let oh = h + 2 * pad;
    validate(w, oh, w * oh, MAX_OUTPUT)?;
    let map = CurlMap {
        coefficient_px: coefficient,
        pad_px: pad,
        deskewed_width: w,
    };
    let shifts: Vec<_> = (0..w)
        .map(|x| map.deskewed_from_output(x as f64 + 0.5, 0.0).1)
        .collect();
    let mut output = vec![255; w * oh];
    rows_mut(&mut output, w, |y, row| {
        for (x, (dest, shift)) in row.iter_mut().zip(&shifts).enumerate() {
            let sy = y as f64 + shift;
            if sy >= -0.5 && sy < h as f64 - 0.5 {
                let sy = sy.clamp(0.0, (h - 1) as f64);
                let y0 = sy.floor() as usize;
                let y1 = (y0 + 1).min(h - 1);
                let f = sy - y0 as f64;
                *dest = (f64::from(image.pixels[y0 * w + x]) * (1.0 - f)
                    + f64::from(image.pixels[y1 * w + x]) * f)
                    .round() as u8;
            }
        }
    });
    Ok((
        Gray {
            width: w,
            height: oh,
            pixels: output,
        },
        map,
    ))
}

pub fn enhance(image: Gray, allow_curl: bool) -> Result<(Gray, Report), &'static str> {
    validate(image.width, image.height, image.pixels.len(), MAX_PIXELS)?;
    let time = Instant::now();
    let source_size_px = [image.width, image.height];
    let source_blake3 = raster_digest(&image);
    let (normalized, background_range, illumination_applied) = illuminate(image);
    let (angle, skew_review) = estimate_skew(&normalized);
    let (deskewed, mat) = apply_affine(normalized, angle)?;
    let curl = if allow_curl {
        estimate_curl(&deskewed)
    } else {
        None
    };
    let (output, curl_inverse, curl_review) = if let Some(a) = curl {
        let (output, map) = apply_curl(deskewed, a)?;
        (output, Some(map), "measured_symmetric_2d_correction")
    } else {
        (
            deskewed,
            None,
            if allow_curl {
                "insufficient_or_ambiguous_curl_evidence"
            } else {
                "not_requested"
            },
        )
    };
    let output_blake3 = raster_digest(&output);
    let report = Report {
        source_size_px,
        ocr_size_px: [output.width, output.height],
        source_from_ocr: if curl_inverse.is_none() {
            Some(mat)
        } else {
            None
        },
        deskewed_to_source: mat,
        curl_inverse,
        skew_degrees: angle,
        skew_review,
        background_range,
        illumination_applied,
        curl_review,
        grayscale_bits: 8,
        pixels_elapsed_ms: time.elapsed().as_secs_f64() * 1000.0,
        source_blake3,
        output_blake3,
        representative_accuracy_verified: false,
    };
    Ok((output, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn horizontal(w: usize, h: usize) -> Gray {
        let mut pixels = vec![245; w * h];
        for (i, y) in [60, 102, 157, 221, 286, 349, 401].into_iter().enumerate() {
            if y + 6 >= h {
                continue;
            }
            for yy in y..y + 5 {
                for x in 45..w - 45 {
                    // Slightly irregular word-like pattern, 8-bit foreground.
                    if (x + 13 * i) % 39 < 30 {
                        pixels[yy * w + x] = 45 + (x % 45) as u8;
                    }
                }
            }
        }
        Gray {
            width: w,
            height: h,
            pixels,
        }
    }

    #[test]
    fn identity_and_grayscale_exact() {
        let input = horizontal(600, 460);
        let (out, r) = enhance(input.clone(), false).unwrap();
        assert_eq!(out, input);
        assert_eq!(r.source_from_ocr, Some([1., 0., 0., 0., 1., 0.]));
        assert_eq!(r.source_blake3, r.output_blake3);
        assert_eq!(r.grayscale_bits, 8);
        assert!(!r.representative_accuracy_verified);
    }

    #[test]
    fn actual_rotation_estimation_and_inverse_coordinates() {
        let original = horizontal(600, 460);
        // In independently specified synthetic generation, pull output coordinates
        // from original rotated by -5 degrees, creating +5-degree text lines.
        let (s, c) = 5.0_f64.to_radians().sin_cos();
        let (w, h) = (original.width, original.height);
        let (cx, cy) = (w as f64 / 2., h as f64 / 2.);
        let mut distorted = vec![245; w * h];
        for y in 0..h {
            for x in 0..w {
                let dx = x as f64 + 0.5 - cx;
                let dy = y as f64 + 0.5 - cy;
                let sx = (c * dx + s * dy + cx).floor() as isize;
                let sy = (-s * dx + c * dy + cy).floor() as isize;
                if sx >= 0 && sy >= 0 && sx < w as isize && sy < h as isize {
                    distorted[y * w + x] = original.pixels[sy as usize * w + sx as usize];
                }
            }
        }
        let image = Gray {
            width: w,
            height: h,
            pixels: distorted,
        };
        let (out, r) = enhance(image.clone(), false).unwrap();
        assert!((r.skew_degrees - 5.).abs() < 0.5, "{r:?}");
        assert!(out.width > w && out.height > h);
        let m = r.source_from_ocr.unwrap();
        let x = out.width as f64 / 2.;
        let y = out.height as f64 / 2.;
        assert!((m[0] * x + m[1] * y + m[2] - cx).abs() < 1e-8);
        assert!((m[3] * x + m[4] * y + m[5] - cy).abs() < 1e-8);
        // Independent forward transform of a known source edge-coordinate point.
        let source = [200.0, 180.0];
        let dx = source[0] - cx;
        let dy = source[1] - cy;
        let theta = r.skew_degrees.to_radians();
        let (ss, cc) = theta.sin_cos();
        let ox = cc * dx + ss * dy + x;
        let oy = -ss * dx + cc * dy + y;
        assert!((m[0] * ox + m[1] * oy + m[2] - source[0]).abs() < 1e-8);
        assert!((m[3] * ox + m[4] * oy + m[5] - source[1]).abs() < 1e-8);
        // Expanded padding maps outside source and must be refused by #47.
        assert!(m[2] < 0.0 || m[5] < 0.0);
        assert!(estimate_skew(&out).0.abs() < 0.5);
        assert!(out.pixels.iter().any(|v| *v > 0 && *v < 255));
    }

    #[test]
    fn actual_shadow_normalization_retains_levels() {
        let (w, h) = (640, 480);
        let mut pixels = vec![0; w * h];
        for y in 0..h {
            for x in 0..w {
                let bg = 105.0 + 140.0 * x as f64 / (w - 1) as f64;
                pixels[y * w + x] = if y % 64 >= 30 && y % 64 < 35 && x > 40 && x < w - 40 {
                    (bg * 0.42) as u8
                } else {
                    bg as u8
                };
            }
        }
        let input = Gray {
            width: w,
            height: h,
            pixels,
        };
        let before = input.pixels[20 * w + 600].abs_diff(input.pixels[20 * w + 40]);
        let (out, r) = enhance(input, false).unwrap();
        assert!(r.illumination_applied);
        let after = out.pixels[20 * out.width + 600].abs_diff(out.pixels[20 * out.width + 40]);
        assert!(after < before / 3, "before={before}, after={after}");
        assert!(out.pixels.iter().any(|v| *v > 30 && *v < 200));
    }

    #[test]
    fn actual_symmetric_curl_fit_and_nonlinear_inverse() {
        let (w, h) = (800, 520);
        let mut pixels = vec![245; w * h];
        // Seven irregularly spaced line bands, independently displaced by quadratic 28px.
        for x in 40..w - 40 {
            let u = (x as f64 + 0.5 - w as f64 / 2.) / (w as f64 / 2.);
            let dy = (28.0 * u * u).round() as usize;
            for base in [70, 113, 167, 217, 283, 356, 431] {
                for y in base + dy..base + dy + 4 {
                    pixels[y * w + x] = 65;
                }
            }
        }
        let input = Gray {
            width: w,
            height: h,
            pixels,
        };
        let a = estimate_curl(&input).expect("synthetic symmetric curve should be measurable");
        assert!((a - 28.0).abs() < 4.0, "fit {a}");
        let (out, r) = enhance(input, true).unwrap();
        let map = r.curl_inverse.expect("measured curl");
        assert!(r.source_from_ocr.is_none());
        assert!((map.coefficient_px - 28.0).abs() < 4.0);
        let (sx, sy) = map.deskewed_from_output(680.5, 70.5 + map.pad_px as f64);
        assert_eq!(sx, 680.5);
        assert!((sy - (70.5 + 28.0 * ((680.5_f64 - 400.0) / 400.0).powi(2))).abs() < 2.0);
        let y = 70 + map.pad_px + 1;
        assert!(out.pixels[y * out.width + 400] < 150 && out.pixels[y * out.width + 680] < 150);
    }

    #[test]
    fn malformed_and_blank_fail_or_noop() {
        assert!(Gray::parse(b"P6\n64 64\n255\n").is_err());
        assert!(Gray::parse(b"P5\n9999999 64\n255\n").is_err());
        assert!(Gray::parse(b"P5\n64 64\n65535\n").is_err());
        assert!(Gray::parse(b"P5\n64 64\n255\n").is_err());
        let blank = Gray {
            width: 64,
            height: 64,
            pixels: vec![240; 4096],
        };
        let (out, report) = enhance(blank.clone(), true).unwrap();
        assert_eq!(out, blank);
        assert_eq!(
            report.curl_review,
            "insufficient_or_ambiguous_curl_evidence"
        );
        assert_eq!(report.skew_review, "insufficient_line_evidence");
    }

    #[test]
    fn release_full_page_timing() {
        if cfg!(debug_assertions) {
            return;
        }
        let (w, h) = (2480, 3508);
        let mut pixels = vec![0; w * h];
        for y in 0..h {
            for x in 0..w {
                let bg = 125 + ((x * 120 / w) as u8);
                let row = (y as i32 - (x as f64 * 3.0_f64.to_radians().tan()).round() as i32)
                    .rem_euclid(73);
                pixels[y * w + x] = if x > 100
                    && x < w - 100
                    && y > 100
                    && y < h - 100
                    && row < 11
                    && x % 61 < 44
                {
                    bg / 3
                } else {
                    bg
                };
            }
        }
        let input = Gray {
            width: w,
            height: h,
            pixels,
        };
        let time = Instant::now();
        let (out, r) = enhance(input, false).unwrap();
        let elapsed = time.elapsed().as_secs_f64() * 1000.;
        assert!(r.illumination_applied);
        assert!((r.skew_degrees - 3.0).abs() < 0.6, "{r:?}");
        assert!(out.width > w && out.height > h);
        println!(
            "synthetic 2480x3508 shadow+rotation full-page processing: {:.3} ms (measured function incl content digests; not representative SLA)",
            elapsed
        );
        assert!(r.pixels_elapsed_ms > 0.);
    }
}
