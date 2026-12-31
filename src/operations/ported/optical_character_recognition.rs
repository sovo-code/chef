// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Optical Character Recognition mit Tesseract (optional Feature)
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Optical Character Recognition operation
struct OpticalCharacterRecognition;

impl OpticalCharacterRecognition {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        use std::{
            io::{Read, Write},
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        let show_confidence = args[0].as_bool().unwrap_or(true);
        let mode = match args[1].as_str() {
            Some("Legacy only") => "0",
            Some("Legacy + LSTM") => "2",
            Some("Default") => "3",
            _ => "1",
        };
        let mut reader = image::ImageReader::new(std::io::Cursor::new(input))
            .with_guessed_format()
            .map_err(|e| Failure::InvalidInput(e.to_string()))?;
        let mut limits = image::Limits::default();
        limits.max_image_width = Some(8192);
        limits.max_image_height = Some(8192);
        limits.max_alloc = Some(96 * 1024 * 1024);
        reader.limits(limits);
        let gray = reader
            .decode()
            .map_err(|e| Failure::InvalidInput(format!("Failed to load image: {e}")))?
            .to_luma8();
        let (width, height) = gray.dimensions();
        let path = std::env::var_os("CHEF_TESSERACT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                #[cfg(windows)]
                {
                    let default =
                        std::path::Path::new(r"C:\Program Files\Tesseract-OCR\tesseract.exe");
                    if default.is_file() {
                        return default.to_owned();
                    }
                }
                "tesseract".into()
            });
        let err = || {
            Failure::ProcessingError("OCR requires local Tesseract with English data and the selected engine (CHEF_TESSERACT)".into())
        };
        let mut child = Command::new(path)
            .args(["stdin", "stdout", "-l", "eng", "--oem", mode, "tsv"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| err())?;
        let mut stdin = child.stdin.take().ok_or_else(err)?;
        let stdout = child.stdout.take().ok_or_else(err)?;
        let writer = std::thread::spawn(move || {
            write!(stdin, "P5\n{width} {height}\n255\n")?;
            stdin.write_all(gray.as_raw())
        });
        let reader = std::thread::spawn(move || {
            let mut tsv = String::new();
            stdout
                .take(16 * 1024 * 1024)
                .read_to_string(&mut tsv)
                .map(|_| tsv)
        });
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => break,
                Ok(Some(_)) => return Err(err()),
                Ok(None) if start.elapsed() < Duration::from_secs(30) => {
                    std::thread::sleep(Duration::from_millis(15))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Failure::ProcessingError(
                        "Tesseract timeout or I/O error".into(),
                    ));
                }
            }
        }
        writer.join().map_err(|_| err())?.map_err(|_| err())?;
        let tsv = reader.join().map_err(|_| err())?.map_err(|_| err())?;
        let mut text = String::new();
        let mut sum = 0u64;
        let mut count = 0;
        let mut newline = false;
        for line in tsv.lines().skip(1) {
            let row: Vec<_> = line.splitn(12, '\t').collect();
            if row.len() != 12 {
                return Err(err());
            }
            if row[0] == "4" {
                newline = true;
            }
            if row[0] != "5" || row[11].is_empty() {
                continue;
            }
            if !text.is_empty() {
                text.push(if newline { '\n' } else { ' ' })
            }
            newline = false;
            text.push_str(row[11]);
            sum += row[10].parse::<f64>().map_err(|_| err())?.clamp(0., 100.) as u64;
            count += 1;
        }
        if show_confidence {
            let conf = sum / count.max(1);
            Ok(format!("{text}\n\nConfidence: {conf}%").into_bytes())
        } else {
            Ok(text.into_bytes())
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OcrEngineModeChoice {
    #[serde(rename = "LSTM only")]
    V0,
    #[serde(rename = "Default")]
    V1,
    #[serde(rename = "Legacy only")]
    V2,
    #[serde(rename = "Legacy + LSTM")]
    V3,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    show_confidence: bool,
    ocr_engine_mode: OcrEngineModeChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            show_confidence: true,
            ocr_engine_mode: OcrEngineModeChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply(
            "optical_character_recognition",
            self,
            data,
            max,
            |input, args| OpticalCharacterRecognition.transform(input, args),
        )
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("optical_character_recognition",4680,super::Bytes,super::Text).with_metadata(info!("image","Read English text from a local image with Tesseract OCR.",["互操作"],"89504e470d0a1a0a0000000d494844520000012c0000005f080600000052bcfaae000000017352474200aece1ce90000000467414d410000b18f0bfc6105000000097048597300000ec300000ec301c76fa8640000057849444154785eeddb618eda4c1084618ec781380e77e12adcc49143902260bd359e9a9e6ef33e52fff9a46c6af04cc5f6f29d160028e2f4fa1f00202b0a0b401914168032282c0065505800caa0b000944161012883c20250068505a00c0a0b401914168032282c0065505800caa0b000944161012883c20250068505a00c0a0b4019141610e47e3d2fa7d3499acbedf54f6395b3b06e97b70bf83e97c5734d6fcbe5ed67bf8fb481a4dc01a385f5addb2e73b616da3a7e9df375b9bffee82f4561899b4a3a1c52ee80d1c2fad66d97399b60d83e70edf9ba282ce7e19072078c16d6b76ebbccd9b6dc97ebf93da77df22d3c0c85e53c1c52ee80d1c2fad66d9739db0feed7e5fc21e3b8392fd72f7c4ea4b09c8743ca1d305a58dfbaed3267fb60e2754ff31904a1b09c8743ca1d305a58dfbaed32677b91e09aa7f81c825058cec321e50e182dac6fdd7699b3fd27fc31f0a7f99ec7430acb7938a4dc01a385f5addb2e73b6a7fd2fd83773ef2e41d779c88dc2721e8ed0dcbd8cebb6cb9ceda1e54ba07f67c777a96e970f3f676b667e2041282ce7e108cdddcbb86ebbccd9daef82ba7236fd5dc77f34a4b09c872334772fe3baed32676bbbf3b1646c292dcb5f981785e53c1ca1b97b19d76d97385b43799c9db73bd2de5ae7d877591496f37084e6ee655cb75dde6cf2bbab01e1d43b3b6b51264361390f4768ee5ec675db65cda6fe6670d45d8ef6b9ec79c15f0585256e02e97084e6ee655cb75dd26ceae3e0c0c2d0eeb24615e67c1496f37084e6ee655cb75dd26cd2f51d9c4bcc70d4c7420acb79384273f732aedb2e67b61c7737da6733e21d5a061496b801a4eb1f9abb9771dd7619b389efaf063e0e3e64c93147e1c28a1de970ccceddb4493396c253c66c5aa6883b1bed4e2fcb3f8c5e149638d23e9c9d9bc21a48cb14f1ee48fb6ac5e847d339282c71a4c3313b3785358ef81bc288c2d2f619851547ba20b1231d8ed9b929ac71c4c20ac924ed330a2b8e74416247da88b3735358e35058295058e2481b71766e0a6b1c0a2b050a4b1c6923cece4d618d4361a5406189236dc4d9b929ac71c4c2e2a5fb58850bcbf53d13e3e108cdddcbb86ebb8cd9b44c1185c5d71ab2093df8da46940e4768ee5ec675db65cca665e28ba3635158e24694f66168ee5ec675db65cc96e57f89c992630e0acb79384273f732aedb2e6736edce66f4a398f6d944dce9cd4061891b40bafea1b97b19d76d97339bf6ee68f07b2c698f0dce301185e53c1ca1b97b19d76d97349bf89bc2918f6339eef2e6a1b09c872334772fe3baedb26613df1f8dcaa616669a3de64761390f4768ee5ec675dbe5cda63e16faefb2f4b23ceafbab1585e53c1ca1b97b19d76d97389b7c97e32d0eb9280ffc38b8a2b09c872334772fe3baed326753df233dc6f2f25bda57ffc67e67970b85e53c1ca1b97b19d76d97395be35dd63a1d41f53bab758e7d77b5a2b09c872334772fe3baed32677b68b9cb7a4ceb756f7867f59c991f48100acb7938a4dc31f3fba388b6ee71b375379039dbd3fe8c9bd766f71e729d87dc282c71e35158eed92a85ccd9fed3fa68386cc4bc074061898783c272cfd621cb9ced45826b2eedcd83a0b0c4c3216d0a2977cc50583db395ed8389d75dda97074261898743da1852ee98a1b07a662bdb0fc21f0f77643c000a4b3c1c14967bb60e5ce66c5b76fc666fcf1cfcbb565b282cf1705058eed92a85ccd904c3eeb63a731d0085251e0e0acb3d5b872f73b616ae3b2ed75eaf2f67610147d4f00fdaefffe07c270a0b401914168032282c0065505800caa0b000944161012883c20250068505a00c0a0b401914168032282c0065505800caa0b000944161012883c20250068505a00c0a0b401914168032282c0065505800caa0b000944161012883c20250068505a00c0a0b401914168032282c0065505800caf803f32acf2cf870d1af0000000049454e44ae426082","hex"))}
