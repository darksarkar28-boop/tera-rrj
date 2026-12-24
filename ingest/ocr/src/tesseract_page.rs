//! Bounded Tesseract CPU fast path for a single PNG page.
use serde::Serialize;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const PNG_HEADER: &[u8; 16] = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR";
const MAX_PNG: usize = 12 * 1024 * 1024;
const MAX_PIXELS: u32 = 16_000_000;
const MAX_OUTPUT: usize = 2 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum PageOcrError {
    InvalidConfiguration,
    InvalidImage,
    EngineUnavailable,
    Timeout,
    InvalidOutput,
}
impl std::fmt::Display for PageOcrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for PageOcrError {}

#[derive(Debug, Serialize)]
pub struct PageWord {
    pub text: String,
    pub confidence: f64,
    /// Normalized [left, top, right, bottom].
    pub bounds: [f64; 4],
}

#[derive(Debug, Serialize)]
pub struct PageExtraction {
    pub width: u32,
    pub height: u32,
    pub words: Vec<PageWord>,
    pub elapsed_ms: u64,
}

/// The executable is trusted operator configuration, never part of an upload request.
pub struct TesseractPage {
    binary: PathBuf,
    timeout: Duration,
}
impl TesseractPage {
    pub fn new(binary: impl AsRef<Path>, timeout: Duration) -> Result<Self, PageOcrError> {
        if !binary.as_ref().is_absolute() || timeout.is_zero() || timeout > Duration::from_secs(30)
        {
            return Err(PageOcrError::InvalidConfiguration);
        }
        Ok(Self {
            binary: binary.as_ref().to_owned(),
            timeout,
        })
    }

    /// Run a single English PNG extraction. The input is not kept after this call.
    pub fn extract_png(&self, image: &[u8]) -> Result<PageExtraction, PageOcrError> {
        let started = Instant::now();
        let (width, height) = png_dimensions(image)?;
        let mut file = tempfile::Builder::new()
            .suffix(".png")
            .tempfile()
            .map_err(|_| PageOcrError::EngineUnavailable)?;
        file.write_all(image)
            .map_err(|_| PageOcrError::EngineUnavailable)?;
        let mut child = Command::new(&self.binary)
            .arg(file.path())
            .args(["stdout", "-l", "eng", "--psm", "6", "tsv"])
            .env("OMP_THREAD_LIMIT", "1")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| PageOcrError::EngineUnavailable)?;
        let stdout = child.stdout.take().expect("stdout was configured as piped");
        let reader = thread::spawn(move || {
            let mut output = Vec::new();
            stdout
                .take((MAX_OUTPUT + 1) as u64)
                .read_to_end(&mut output)?;
            Ok::<_, std::io::Error>(output)
        });
        let outcome = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if started.elapsed() < self.timeout => {
                    thread::sleep(Duration::from_millis(4))
                }
                Ok(None) => break Err(PageOcrError::Timeout),
                Err(_) => break Err(PageOcrError::EngineUnavailable),
            }
        };
        if outcome.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let data = reader
            .join()
            .map_err(|_| PageOcrError::InvalidOutput)?
            .map_err(|_| PageOcrError::InvalidOutput)?;
        if !outcome?.success() || data.len() > MAX_OUTPUT {
            return Err(PageOcrError::InvalidOutput);
        }
        let output = std::str::from_utf8(&data).map_err(|_| PageOcrError::InvalidOutput)?;
        Ok(PageExtraction {
            width,
            height,
            words: tsv_words(output, width, height)?,
            elapsed_ms: started.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
        })
    }
}

fn png_dimensions(image: &[u8]) -> Result<(u32, u32), PageOcrError> {
    if image.len() < 33 || image.len() > MAX_PNG || !image.starts_with(PNG_HEADER) {
        return Err(PageOcrError::InvalidImage);
    }
    let width = u32::from_be_bytes(image[16..20].try_into().unwrap());
    let height = u32::from_be_bytes(image[20..24].try_into().unwrap());
    if width == 0
        || height == 0
        || width > 8192
        || height > 8192
        || width.checked_mul(height).is_none_or(|n| n > MAX_PIXELS)
    {
        return Err(PageOcrError::InvalidImage);
    }
    Ok((width, height))
}

fn tsv_words(output: &str, width: u32, height: u32) -> Result<Vec<PageWord>, PageOcrError> {
    let mut lines = output.lines();
    if lines.next()
        != Some(
            "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext",
        )
    {
        return Err(PageOcrError::InvalidOutput);
    }
    let mut words = Vec::new();
    for line in lines {
        let mut fields = line.splitn(12, '\t');
        if fields.next() != Some("5") {
            continue;
        }
        if fields.next() != Some("1") {
            return Err(PageOcrError::InvalidOutput);
        }
        let fields: Vec<&str> = fields.collect();
        if fields.len() != 10 {
            return Err(PageOcrError::InvalidOutput);
        }
        let parse = |s: &str| s.parse::<u32>().map_err(|_| PageOcrError::InvalidOutput);
        let (left, top, w, h) = (
            parse(fields[4])?,
            parse(fields[5])?,
            parse(fields[6])?,
            parse(fields[7])?,
        );
        let right = left.checked_add(w).ok_or(PageOcrError::InvalidOutput)?;
        let bottom = top.checked_add(h).ok_or(PageOcrError::InvalidOutput)?;
        let confidence = fields[8]
            .parse::<f64>()
            .map_err(|_| PageOcrError::InvalidOutput)?;
        if w == 0
            || h == 0
            || right > width
            || bottom > height
            || !(0.0..=100.0).contains(&confidence)
        {
            return Err(PageOcrError::InvalidOutput);
        }
        if !fields[9].trim().is_empty() {
            words.push(PageWord {
                text: fields[9].trim().to_owned(),
                confidence: confidence / 100.0,
                bounds: [
                    f64::from(left) / f64::from(width),
                    f64::from(top) / f64::from(height),
                    f64::from(right) / f64::from(width),
                    f64::from(bottom) / f64::from(height),
                ],
            });
        }
    }
    Ok(words)
}
