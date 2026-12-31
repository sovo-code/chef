// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Extract Audio Metadata operation.
 * -----------------------------------------------------------------------------
 */

use std::io::Cursor;

use lofty::{prelude::*, probe::Probe};
use serde::Serialize;

use super::{Failure, Param};

struct ExtractAudioMetadata;

#[derive(Serialize)]
struct AudioMetadata {
    artifact: Artifact,
    tags: Tags,
}

#[derive(Serialize)]
struct Artifact {
    filename: Option<String>,
    byte_length: usize,
}

#[derive(Serialize)]
struct Tags {
    common: HashMap<String, String>,
}

use std::collections::HashMap;

impl ExtractAudioMetadata {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let filename = args.first().and_then(|a| a.as_str()).map(|s| s.to_string());

        let cursor = Cursor::new(&input);
        let tagged_file = Probe::new(cursor)
            .guess_file_type()
            .map_err(|e| Failure::ProcessingError(e.to_string()))?
            .read()
            .map_err(|e| Failure::ProcessingError(e.to_string()))?;

        let mut common_tags = HashMap::new();
        if let Some(tag) = tagged_file.primary_tag() {
            if let Some(artist) = tag.artist() {
                common_tags.insert("artist".to_string(), artist.to_string());
            }
            if let Some(title) = tag.title() {
                common_tags.insert("title".to_string(), title.to_string());
            }
            if let Some(album) = tag.album() {
                common_tags.insert("album".to_string(), album.to_string());
            }
            if let Some(genre) = tag.genre() {
                common_tags.insert("genre".to_string(), genre.to_string());
            }
        }

        let metadata = AudioMetadata {
            artifact: Artifact {
                filename,
                byte_length: input.len(),
            },
            tags: Tags {
                common: common_tags,
            },
        };

        serde_json::to_vec(&metadata).map_err(|e| Failure::ProcessingError(e.to_string()))
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    filename_optional: String,
    #[schemars(range(min = 0, max = 1048576))]
    max_embedded_text_bytes: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            filename_optional: "".into(),
            max_embedded_text_bytes: 524288,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(0..=1048576).contains(&self.max_embedded_text_bytes) {
            return Err(super::invalid("max_embedded_text_bytes outside 0..1048576"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("extract_audio_metadata", self, data, max, |input, args| {
            ExtractAudioMetadata.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("extract_audio_metadata",3580,super::Bytes,super::Text).with_metadata(info!("extract","Extract common audio metadata across MP3, WAV, FLAC, OGG, etc. Outputs normalized JSON.",["提取"],"4944330300000000001054495432000000060000005469746c65fffb90640000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000fffb90640000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000","hex"))}
