use quick_xml::Reader;
use quick_xml::events::Event;

use crate::error::{Result, WimError};

/// Windows architecture identifiers used in `<WINDOWS><ARCH>` in WIM XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowsArch(pub u32);

impl WindowsArch {
    pub fn name(self) -> &'static str {
        match self.0 {
            0 => "x86",
            1 => "MIPS",
            5 => "ARM",
            6 => "ia64",
            9 => "x86_64",
            12 => "ARM64",
            _ => "unknown",
        }
    }
}

/// Parsed `<VERSION>` inside `<IMAGE><WINDOWS>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsVersion {
    pub major: u64,
    pub minor: u64,
    pub build: u64,
    pub sp_build: u64,
    pub sp_level: u64,
    pub branch: Option<String>,
}

/// Parsed `<WINDOWS>` metadata block for an image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsXmlInfo {
    pub arch: Option<u32>,
    pub product_name: Option<String>,
    pub edition_id: Option<String>,
    pub installation_type: Option<String>,
    pub hal: Option<String>,
    pub product_type: Option<String>,
    pub product_suite: Option<String>,
    pub system_root: Option<String>,
    pub languages: Vec<String>,
    pub default_language: Option<String>,
    pub version: Option<WindowsVersion>,
}

/// Parsed `<IMAGE INDEX="n">` element from WIM XML.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageXmlInfo {
    pub index: u32,
    pub name: Option<String>,
    pub description: Option<String>,
    pub display_name: Option<String>,
    pub display_description: Option<String>,
    pub flags: Option<String>,
    pub dir_count: Option<u64>,
    pub file_count: Option<u64>,
    pub total_bytes: Option<u64>,
    pub hard_link_bytes: Option<u64>,
    pub wimboot: bool,
    pub creation_time: Option<u64>,
    pub last_modification_time: Option<u64>,
    pub windows: Option<WindowsXmlInfo>,
}

/// Top-level parsed `<WIM>` XML document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WimXml {
    pub total_bytes: Option<u64>,
    pub images: Vec<ImageXmlInfo>,
}

impl WimXml {
    /// Decodes a raw UTF-16LE WIM XML byte buffer (with optional BOM) and parses it.
    pub fn parse_utf16le(raw: &[u8]) -> Result<Self> {
        if raw.len() % 2 != 0 {
            return Err(WimError::InvalidXml(
                "XML resource length is not a multiple of 2 bytes".into(),
            ));
        }
        let mut units = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .peekable();
        if units.peek() == Some(&0xFEFF) {
            units.next();
        }
        let xml_utf8: String = char::decode_utf16(units)
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        Self::parse_str(&xml_utf8)
    }

    /// Parses UTF-8 decoded WIM XML text.
    pub fn parse_str(xml: &str) -> Result<Self> {
        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(false);

        let mut stack: Vec<String> = Vec::new();
        let mut text_buf = String::new();
        let mut seen_root = false;

        let mut out = WimXml::default();
        let mut cur_image: Option<ImageXmlInfo> = None;
        let mut cur_windows: Option<WindowsXmlInfo> = None;
        let mut cur_version: Option<WindowsVersion> = None;
        let mut highpart: Option<u64> = None;
        let mut lowpart: Option<u64> = None;

        loop {
            match reader.read_event() {
                Ok(Event::Start(e)) => {
                    let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                    text_buf.clear();

                    if stack.is_empty() {
                        if tag != "WIM" {
                            return Err(WimError::InvalidXml(format!(
                                "expected root <WIM>, got <{tag}>"
                            )));
                        }
                        seen_root = true;
                    } else if stack.len() == 1 && tag == "IMAGE" {
                        let mut index = None;
                        for attr in e.attributes() {
                            let attr = attr.map_err(|err| WimError::InvalidXml(err.to_string()))?;
                            if attr.key.as_ref() == b"INDEX" {
                                let v = std::str::from_utf8(attr.value.as_ref())
                                    .map_err(|err| WimError::InvalidXml(err.to_string()))?;
                                index = Some(
                                    v.trim()
                                        .parse::<u32>()
                                        .map_err(|err| WimError::InvalidXml(err.to_string()))?,
                                );
                            }
                        }
                        let index = index.ok_or_else(|| {
                            WimError::InvalidXml("<IMAGE> missing INDEX attribute".into())
                        })?;
                        cur_image = Some(ImageXmlInfo {
                            index,
                            ..Default::default()
                        });
                    } else if stack.as_slice() == ["WIM", "IMAGE"] && tag == "WINDOWS" {
                        cur_windows = Some(WindowsXmlInfo::default());
                    } else if stack.as_slice() == ["WIM", "IMAGE", "WINDOWS"] && tag == "VERSION" {
                        cur_version = Some(WindowsVersion::default());
                    } else if stack.as_slice() == ["WIM", "IMAGE"]
                        && (tag == "CREATIONTIME" || tag == "LASTMODIFICATIONTIME")
                    {
                        highpart = None;
                        lowpart = None;
                    } else if stack.as_slice() == ["WIM", "ESD"] && tag == "ENCRYPTED" {
                        return Err(WimError::EncryptedEsd);
                    }

                    stack.push(tag);
                }
                Ok(Event::Empty(e)) => {
                    let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                    if stack.is_empty() && tag == "WIM" {
                        seen_root = true;
                    } else if stack.as_slice() == ["WIM", "ESD"] && tag == "ENCRYPTED" {
                        return Err(WimError::EncryptedEsd);
                    } else if stack.len() == 1 && tag == "IMAGE" {
                        let mut index = None;
                        for attr in e.attributes() {
                            let attr = attr.map_err(|err| WimError::InvalidXml(err.to_string()))?;
                            if attr.key.as_ref() == b"INDEX" {
                                let v = std::str::from_utf8(attr.value.as_ref())
                                    .map_err(|err| WimError::InvalidXml(err.to_string()))?;
                                index = Some(
                                    v.trim()
                                        .parse::<u32>()
                                        .map_err(|err| WimError::InvalidXml(err.to_string()))?,
                                );
                            }
                        }
                        let index = index.ok_or_else(|| {
                            WimError::InvalidXml("<IMAGE/> missing INDEX attribute".into())
                        })?;
                        out.images.push(ImageXmlInfo {
                            index,
                            ..Default::default()
                        });
                    }
                }
                Ok(Event::Text(e)) => {
                    let t = e
                        .unescape()
                        .map_err(|err| WimError::InvalidXml(err.to_string()))?;
                    text_buf.push_str(&t);
                }
                Ok(Event::CData(e)) => {
                    let t = std::str::from_utf8(e.as_ref())
                        .map_err(|err| WimError::InvalidXml(err.to_string()))?;
                    text_buf.push_str(t);
                }
                Ok(Event::End(e)) => {
                    let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                    let val = text_buf.trim();
                    let parent = if stack.len() >= 2 {
                        Some(stack[stack.len() - 2].as_str())
                    } else {
                        None
                    };

                    if stack.as_slice() == ["WIM", "TOTALBYTES"] {
                        out.total_bytes = parse_dec_u64(val)?;
                    } else if stack.as_slice() == ["WIM", "IMAGE"] && tag == "IMAGE" {
                        if let Some(img) = cur_image.take() {
                            out.images.push(img);
                        }
                    } else if stack.len() == 3 && parent == Some("IMAGE") {
                        if let Some(img) = cur_image.as_mut() {
                            match tag.as_str() {
                                "NAME" => img.name = non_empty(val),
                                "DESCRIPTION" => img.description = non_empty(val),
                                "DISPLAYNAME" => img.display_name = non_empty(val),
                                "DISPLAYDESCRIPTION" => img.display_description = non_empty(val),
                                "FLAGS" => img.flags = non_empty(val),
                                "DIRCOUNT" => img.dir_count = parse_dec_u64(val)?,
                                "FILECOUNT" => img.file_count = parse_dec_u64(val)?,
                                "TOTALBYTES" => img.total_bytes = parse_dec_u64(val)?,
                                "HARDLINKBYTES" => img.hard_link_bytes = parse_dec_u64(val)?,
                                "WIMBOOT" => {
                                    img.wimboot = parse_dec_u64(val)?.unwrap_or(0) != 0;
                                }
                                "WINDOWS" => img.windows = cur_windows.take(),
                                "CREATIONTIME" => {
                                    if let (Some(h), Some(l)) = (highpart.take(), lowpart.take()) {
                                        img.creation_time = Some((h << 32) | l);
                                    }
                                }
                                "LASTMODIFICATIONTIME" => {
                                    if let (Some(h), Some(l)) = (highpart.take(), lowpart.take()) {
                                        img.last_modification_time = Some((h << 32) | l);
                                    }
                                }
                                _ => {}
                            }
                        }
                    } else if stack.len() == 4
                        && (parent == Some("CREATIONTIME") || parent == Some("LASTMODIFICATIONTIME"))
                    {
                        match tag.as_str() {
                            "HIGHPART" => highpart = parse_hex_u64(val)?,
                            "LOWPART" => lowpart = parse_hex_u64(val)?,
                            _ => {}
                        }
                    } else if stack.len() == 4 && parent == Some("WINDOWS") {
                        if let Some(w) = cur_windows.as_mut() {
                            match tag.as_str() {
                                "ARCH" => {
                                    w.arch = parse_dec_u64(val)?.and_then(|v| u32::try_from(v).ok());
                                }
                                "PRODUCTNAME" => w.product_name = non_empty(val),
                                "EDITIONID" => w.edition_id = non_empty(val),
                                "INSTALLATIONTYPE" => w.installation_type = non_empty(val),
                                "HAL" => w.hal = non_empty(val),
                                "PRODUCTTYPE" => w.product_type = non_empty(val),
                                "PRODUCTSUITE" => w.product_suite = non_empty(val),
                                "SYSTEMROOT" => w.system_root = non_empty(val),
                                "VERSION" => w.version = cur_version.take(),
                                _ => {}
                            }
                        }
                    } else if stack.len() == 5 && parent == Some("LANGUAGES") {
                        if let Some(w) = cur_windows.as_mut() {
                            match tag.as_str() {
                                "LANGUAGE" => {
                                    if let Some(s) = non_empty(val) {
                                        w.languages.push(s);
                                    }
                                }
                                "DEFAULT" => w.default_language = non_empty(val),
                                _ => {}
                            }
                        }
                    } else if stack.len() == 5 && parent == Some("VERSION") {
                        if let Some(ver) = cur_version.as_mut() {
                            match tag.as_str() {
                                "MAJOR" => ver.major = parse_dec_u64(val)?.unwrap_or(0),
                                "MINOR" => ver.minor = parse_dec_u64(val)?.unwrap_or(0),
                                "BUILD" => ver.build = parse_dec_u64(val)?.unwrap_or(0),
                                "SPBUILD" => ver.sp_build = parse_dec_u64(val)?.unwrap_or(0),
                                "SPLEVEL" => ver.sp_level = parse_dec_u64(val)?.unwrap_or(0),
                                "BRANCH" => ver.branch = non_empty(val),
                                _ => {}
                            }
                        }
                    }

                    stack.pop();
                    text_buf.clear();
                }
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(e) => return Err(WimError::InvalidXml(e.to_string())),
            }
        }

        if !seen_root {
            return Err(WimError::InvalidXml("missing <WIM> root element".into()));
        }

        out.images.sort_by_key(|img| img.index);
        for (i, img) in out.images.iter().enumerate() {
            let expected = (i + 1) as u32;
            if img.index != expected {
                return Err(WimError::InvalidXml(format!(
                    "expected <IMAGE INDEX=\"{expected}\">, found {}",
                    img.index
                )));
            }
        }

        Ok(out)
    }
}

fn non_empty(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_owned())
    }
}

fn parse_dec_u64(s: &str) -> Result<Option<u64>> {
    if s.is_empty() {
        return Ok(None);
    }
    s.parse::<u64>()
        .map(Some)
        .map_err(|err| WimError::InvalidXml(format!("invalid decimal integer {s:?}: {err}")))
}

fn parse_hex_u64(s: &str) -> Result<Option<u64>> {
    if s.is_empty() {
        return Ok(None);
    }
    let hex = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    u64::from_str_radix(hex, 16)
        .map(Some)
        .map_err(|err| WimError::InvalidXml(format!("invalid hex integer {s:?}: {err}")))
}
