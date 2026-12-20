//! The web UI's static files (only the stylesheet; pages are rendered by
//! `ad-web`), compiled into the binary so the page needs no network
//! and no files beside the executable. The sources live in `crates/ad-web/static`.

#[derive(Debug)]
pub struct Asset {
    pub name: &'static str,
    pub content_type: &'static str,
    pub bytes: &'static [u8],
}

macro_rules! asset {
    ($name:literal, $type:literal) => {
        Asset {
            name: $name,
            content_type: $type,
            bytes: include_bytes!(concat!("../../ad-web/static/", $name)),
        }
    };
}

pub const ASSETS: &[Asset] = &[asset!("app.css", "text/css; charset=utf-8")];
