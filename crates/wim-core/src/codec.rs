use std::fmt;

use crate::error::{Result, WimError};

/// Compression algorithms defined by the WIM / WIMGAPI specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum CompressionType {
    None = 0,
    Xpress = 1,
    Lzx = 2,
    Lzms = 3,
}

impl CompressionType {
    /// Returns whether `chunk_size` is valid for this compression algorithm per `wimlib`.
    pub fn is_valid_chunk_size(self, chunk_size: u32) -> bool {
        match self {
            CompressionType::None => chunk_size == 0,
            CompressionType::Xpress => chunk_size.is_power_of_two() && (4096..=65_536).contains(&chunk_size),
            CompressionType::Lzx => chunk_size.is_power_of_two() && (32_768..=2_097_152).contains(&chunk_size),
            CompressionType::Lzms => {
                chunk_size.is_power_of_two() && (32_768..=1_073_741_824).contains(&chunk_size)
            }
        }
    }
}

impl TryFrom<u32> for CompressionType {
    type Error = WimError;

    fn try_from(value: u32) -> Result<Self> {
        match value {
            0 => Ok(Self::None),
            1 => Ok(Self::Xpress),
            2 => Ok(Self::Lzx),
            3 => Ok(Self::Lzms),
            _ => Err(WimError::InvalidHeader("unknown compression type")),
        }
    }
}

impl fmt::Display for CompressionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompressionType::None => f.write_str("None"),
            CompressionType::Xpress => f.write_str("XPRESS"),
            CompressionType::Lzx => f.write_str("LZX"),
            CompressionType::Lzms => f.write_str("LZMS"),
        }
    }
}

/// Chunk decompressor abstraction so codec backends can be swapped independently of WIM parsing.
pub trait Decompressor: Send {
    /// Decompresses `input` into `output`, whose length must equal the exact uncompressed chunk size.
    ///
    /// `chunk_size` is the resource's declared power-of-two chunk size (needed by LZX for window
    /// geometry even on partial final chunks).
    fn decompress(
        &mut self,
        ctype: CompressionType,
        chunk_size: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<()>;
}

/// `ms-compress`-backed decompressor caching per-`(codec, chunk_size)` reusable decoder contexts.
pub struct MsCompressDecompressor {
    contexts: Vec<(CompressionType, u32, ms_compress::context::Decompressor)>,
}

impl MsCompressDecompressor {
    /// Creates an empty decompressor cache; contexts are allocated lazily on first use.
    pub fn new() -> Self {
        Self {
            contexts: Vec::with_capacity(2),
        }
    }

    fn context_for(
        &mut self,
        ctype: CompressionType,
        chunk_size: u32,
    ) -> Result<&mut ms_compress::context::Decompressor> {
        if let Some(idx) = self
            .contexts
            .iter()
            .position(|(c, cs, _)| *c == ctype && *cs == chunk_size)
        {
            return Ok(&mut self.contexts[idx].2);
        }

        let ctx = ms_compress::context::Decompressor::new(ctype as i32, chunk_size as usize)
            .map_err(|e| WimError::Decompression(e.to_string()))?;
        self.contexts.push((ctype, chunk_size, ctx));
        let last = self.contexts.len() - 1;
        Ok(&mut self.contexts[last].2)
    }
}

impl Default for MsCompressDecompressor {
    fn default() -> Self {
        Self::new()
    }
}

impl Decompressor for MsCompressDecompressor {
    fn decompress(
        &mut self,
        ctype: CompressionType,
        chunk_size: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<()> {
        if ctype == CompressionType::None || input.len() == output.len() {
            if input.len() != output.len() {
                return Err(WimError::Decompression(format!(
                    "uncompressed chunk length mismatch: input {}, output {}",
                    input.len(),
                    output.len()
                )));
            }
            output.copy_from_slice(input);
            return Ok(());
        }

        if output.is_empty() {
            return Ok(());
        }

        let ctx = self.context_for(ctype, chunk_size)?;
        ctx.decompress(input, output)
            .map_err(|e| WimError::Decompression(format!("{ctype} decode failed: {e}")))
    }
}
