//! Map OCR raster coordinates to the original source raster.
use serde::{Deserialize, Serialize};
use std::fmt;

const MAX_SIDE: u32 = 32_768;
const EDGE_EPSILON: f64 = 1e-7;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Projection {
    pub source_size_px: [u32; 2],
    pub ocr_size_px: [u32; 2],
    /// Half-open OCR pixel box: left, top, right, bottom.
    pub ocr_box_px: [f64; 4],
    /// Two row-major affine rows [a, b, c, d, e, f], from OCR to source pixels.
    pub source_from_ocr: [f64; 6],
}

#[derive(Debug, PartialEq, Serialize)]
pub struct ProjectedAnchor {
    /// OCR corner order: top-left, top-right, bottom-right, bottom-left.
    pub source_quad_px: [[f64; 2]; 4],
    /// Outward-rounded, half-open envelope for source pixel APIs.
    pub source_box_px: [u32; 4],
    /// Unrounded source envelope in [0, 1], relative to width and height.
    pub normalized_box: [f64; 4],
}

#[derive(Debug, Eq, PartialEq)]
pub enum ProjectionError {
    InvalidRaster,
    InvalidBox,
    InvalidTransform,
    OutsideSource,
}

impl fmt::Display for ProjectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::InvalidRaster => "invalid raster dimensions",
                Self::InvalidBox => "OCR box must be non-empty and inside its raster",
                Self::InvalidTransform => "affine transform must be finite, bounded and invertible",
                Self::OutsideSource => "mapped citation extends beyond the source raster",
            }
        )
    }
}

impl std::error::Error for ProjectionError {}

pub fn project_anchor(input: &Projection) -> Result<ProjectedAnchor, ProjectionError> {
    let [width, height] = input.source_size_px.map(f64::from);
    let [ocr_width, ocr_height] = input.ocr_size_px.map(f64::from);
    if [width, height, ocr_width, ocr_height]
        .iter()
        .any(|v| !(1.0..=f64::from(MAX_SIDE)).contains(v))
    {
        return Err(ProjectionError::InvalidRaster);
    }
    let [x0, y0, x1, y1] = input.ocr_box_px;
    if !input.ocr_box_px.iter().all(|v| v.is_finite())
        || x0 < 0.0
        || y0 < 0.0
        || x1 > ocr_width
        || y1 > ocr_height
        || x0 >= x1
        || y0 >= y1
    {
        return Err(ProjectionError::InvalidBox);
    }
    let [a, b, c, d, e, f] = input.source_from_ocr;
    if [a, b, d, e]
        .iter()
        .any(|v| !v.is_finite() || v.abs() > 64.0)
        || [c, f].iter().any(|v| !v.is_finite() || v.abs() > 131_072.0)
        || a.mul_add(e, -b * d).abs() < 1e-8
    {
        return Err(ProjectionError::InvalidTransform);
    }
    let mut quad = [[0.0; 2]; 4];
    for (point, [x, y]) in quad
        .iter_mut()
        .zip([[x0, y0], [x1, y0], [x1, y1], [x0, y1]])
    {
        let sx = a.mul_add(x, b.mul_add(y, c));
        let sy = d.mul_add(x, e.mul_add(y, f));
        if !(-EDGE_EPSILON..=width + EDGE_EPSILON).contains(&sx)
            || !(-EDGE_EPSILON..=height + EDGE_EPSILON).contains(&sy)
        {
            // Cropped-out citations require upstream re-projection, not silent clamping.
            return Err(ProjectionError::OutsideSource);
        }
        *point = [sx.clamp(0.0, width), sy.clamp(0.0, height)];
    }
    let [mut left, mut top] = quad[0];
    let [mut right, mut bottom] = quad[0];
    for [x, y] in quad {
        left = left.min(x);
        right = right.max(x);
        top = top.min(y);
        bottom = bottom.max(y);
    }
    if left >= right || top >= bottom {
        return Err(ProjectionError::InvalidBox);
    }
    Ok(ProjectedAnchor {
        source_quad_px: quad,
        source_box_px: [
            left.floor() as u32,
            top.floor() as u32,
            right.ceil() as u32,
            bottom.ceil() as u32,
        ],
        normalized_box: [left / width, top / height, right / width, bottom / height],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> Projection {
        Projection {
            source_size_px: [300, 200],
            ocr_size_px: [150, 150],
            ocr_box_px: [10.0, 20.0, 30.0, 40.0],
            source_from_ocr: [0.8, -0.6, 100.25, 0.6, 0.8, 40.25],
        }
    }

    #[test]
    fn projects_all_four_corners_of_a_skewed_span() {
        let result = project_anchor(&example()).unwrap();
        let expected = [
            [96.25, 62.25],
            [112.25, 74.25],
            [100.25, 90.25],
            [84.25, 78.25],
        ];
        for (point, truth) in result.source_quad_px.into_iter().zip(expected) {
            for (axis, expected) in point.into_iter().zip(truth) {
                assert!((axis - expected).abs() < 1e-9);
            }
        }
        assert_eq!(result.source_box_px, [84, 62, 113, 91]);
        assert!((result.normalized_box[0] - 84.25 / 300.0).abs() < 1e-9);
        assert!((result.normalized_box[3] - 90.25 / 200.0).abs() < 1e-9);
    }

    #[test]
    fn source_edges_are_half_open_after_a_quarter_turn() {
        let result = project_anchor(&Projection {
            source_size_px: [80, 120],
            ocr_size_px: [120, 80],
            ocr_box_px: [0.0, 0.0, 120.0, 80.0],
            source_from_ocr: [0.0, -1.0, 80.0, 1.0, 0.0, 0.0],
        })
        .unwrap();
        assert_eq!(result.source_box_px, [0, 0, 80, 120]);
        assert_eq!(result.normalized_box, [0.0, 0.0, 1.0, 1.0]);
    }

    #[test]
    fn rejects_outside_singular_and_nonfinite_frames() {
        let mut input = example();
        input.source_from_ocr[2] = -100.0;
        assert_eq!(project_anchor(&input), Err(ProjectionError::OutsideSource));
        input.source_from_ocr = [1.0, 1.0, 0.0, 2.0, 2.0, 0.0];
        assert_eq!(
            project_anchor(&input),
            Err(ProjectionError::InvalidTransform)
        );
        input.source_from_ocr[3] = f64::INFINITY;
        assert_eq!(
            project_anchor(&input),
            Err(ProjectionError::InvalidTransform)
        );
        input = example();
        input.ocr_box_px[0] = f64::NAN;
        assert_eq!(project_anchor(&input), Err(ProjectionError::InvalidBox));
    }
}
