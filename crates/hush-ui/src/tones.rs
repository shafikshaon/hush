//! Built-in alert tones, synthesized as 16-bit mono WAV.
//!
//! [`Tone::Rise`] and [`Tone::Geiger`] scale with the amount of data the
//! connection transferred.

use hush_core::Tone;

const RATE: u32 = 22_050;

fn wav(samples: &[i16]) -> Vec<u8> {
    let data_len = u32::try_from(samples.len() * 2).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(44 + samples.len() * 2);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&1u16.to_le_bytes()); // mono
    out.extend_from_slice(&RATE.to_le_bytes());
    out.extend_from_slice(&(RATE * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    for s in samples {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

/// A sine burst with a short attack and exponential decay.
fn note(freq: f32, secs: f32, volume: f32) -> Vec<i16> {
    let n = (secs * RATE as f32) as usize;
    (0..n)
        .map(|i| {
            let t = i as f32 / RATE as f32;
            let env = (t / 0.005).min(1.0) * (-t * 6.0 / secs).exp();
            ((2.0 * std::f32::consts::PI * freq * t).sin() * env * volume * 32_000.0) as i16
        })
        .collect()
}

fn click(volume: f32) -> Vec<i16> {
    (0..(RATE / 200) as usize).map(|i| (((i as f32 * 1.7).sin()) * (1.0 - i as f32 / (RATE / 200) as f32) * volume * 32_000.0) as i16).collect()
}

fn silence(secs: f32) -> Vec<i16> {
    vec![0; (secs * RATE as f32) as usize]
}

/// Log-scale of a byte count to 0.0..=1.0 (1 KB .. 1 GB).
pub fn volume_scale(bytes: u64) -> f32 {
    ((bytes.max(1) as f32).log10() - 3.0).clamp(0.0, 6.0) / 6.0
}

/// The WAV bytes for a tone.
pub fn render(tone: Tone, bytes: u64) -> Vec<u8> {
    let s = volume_scale(bytes);
    let samples = match tone {
        Tone::Tick => click(0.6),
        Tone::Chime => [note(880.0, 0.12, 0.35), note(1318.5, 0.25, 0.35)].concat(),
        Tone::Buzz => {
            let n = (0.18 * RATE as f32) as usize;
            (0..n).map(|i| if (i / (RATE as usize / 240)) % 2 == 0 { 5000 } else { -5000 }).collect()
        }
        Tone::Rise => {
            // Sweep upwards; bigger transfers climb higher and last longer.
            let secs = 0.15 + 0.35 * s;
            let top = 500.0 + 1200.0 * s;
            let n = (secs * RATE as f32) as usize;
            let mut phase = 0.0f32;
            (0..n)
                .map(|i| {
                    let t = i as f32 / n as f32;
                    phase += 2.0 * std::f32::consts::PI * (400.0 + (top - 400.0) * t) / RATE as f32;
                    (phase.sin() * (1.0 - t).sqrt() * 0.35 * 32_000.0) as i16
                })
                .collect()
        }
        Tone::Geiger => {
            let count = 1 + (s * 14.0) as usize;
            let mut v = Vec::new();
            let mut x = 0x2545_f491u32;
            for _ in 0..count {
                v.extend(click(0.5));
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                v.extend(silence(0.02 + (x % 60) as f32 / 1000.0));
            }
            v
        }
    };
    wav(&samples)
}

/// Plays a tone without blocking.
#[cfg(target_os = "macos")]
pub fn play(tone: Tone, bytes: u64) {
    #[allow(unsafe_code)]
    {
        use objc2::AllocAnyThread;
        use objc2_app_kit::NSSound;
        use objc2_foundation::NSData;
        let data = NSData::with_bytes(&render(tone, bytes));
        // SAFETY: NSSound copies the data; play() returns immediately and the sound
        // keeps itself alive while playing.
        unsafe {
            if let Some(sound) = NSSound::initWithData(NSSound::alloc(), &data) {
                sound.play();
            }
        }
    }
}

/// Plays a tone without blocking (no-op elsewhere).
#[cfg(not(target_os = "macos"))]
pub fn play(_: Tone, _: u64) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_wavs_that_scale() {
        for t in Tone::ALL {
            let w = render(t, 10_000);
            assert_eq!(&w[..4], b"RIFF");
            assert_eq!(u32::from_le_bytes([w[4], w[5], w[6], w[7]]) as usize, w.len() - 8);
            assert!(w.len() > 100);
        }
        assert!(render(Tone::Rise, 1_000_000_000).len() > render(Tone::Rise, 100).len());
        assert!(render(Tone::Geiger, 1_000_000_000).len() > render(Tone::Geiger, 100).len());
        assert_eq!(volume_scale(0), 0.0);
        assert_eq!(volume_scale(u64::MAX), 1.0);
    }
}
