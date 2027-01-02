//! Options for the isolated publishing command. No endpoint or path arguments.
use super::{Error, Seed};
use std::num::NonZeroU64;

pub struct Options {
    pub rate: NonZeroU64,
    pub seed: Seed,
}

impl Options {
    pub fn parse(args: &[String]) -> Result<Self, Error> {
        let (mut rate, mut mode, mut seconds, mut ratio) = (None, None, None, None);
        let mut pairs = args.chunks_exact(2);
        for pair in &mut pairs {
            let value = pair[1].as_str();
            let decimal = || {
                if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(Error::Invalid);
                }
                Ok(value)
            };
            match pair[0].as_str() {
                "--upload-bps" if rate.is_none() => {
                    let n: NonZeroU64 = decimal()?.parse().map_err(|_| Error::Invalid)?;
                    if !(16384..=1048576).contains(&n.get()) {
                        return Err(Error::Unsupported);
                    }
                    rate = Some(n);
                }
                "--seed" if mode.is_none() => mode = Some(value),
                "--seconds" if seconds.is_none() => {
                    seconds = Some(decimal()?.parse().map_err(|_| Error::Invalid)?);
                }
                "--ratio-milli" if ratio.is_none() => {
                    ratio = Some(decimal()?.parse().map_err(|_| Error::Invalid)?);
                }
                _ => return Err(Error::Invalid),
            }
        }
        if !pairs.remainder().is_empty() {
            return Err(Error::Invalid);
        }
        let seed = match (mode, seconds, ratio) {
            (None, None, None) => Seed::default(),
            (Some("off"), None, None) => Seed::Off,
            (Some("manual"), None, None) => Seed::UntilStopped,
            (Some("limited"), Some(s), None) => Seed::Timed(s),
            (Some("limited"), None, Some(r)) => Seed::Ratio(r),
            (Some("limited"), Some(seconds), Some(ratio_milli)) => Seed::FirstOf {
                seconds,
                ratio_milli,
            },
            _ => return Err(Error::Invalid),
        };
        Ok(Self {
            rate: rate.ok_or(Error::Invalid)?,
            seed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &str) -> Result<Options, Error> {
        Options::parse(
            &args
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn omitted_explicit_and_combined_limits() {
        for (args, seed) in [
            ("", Seed::Off),
            ("--seed off", Seed::Off),
            ("--seed manual", Seed::UntilStopped),
            (
                "--seed limited --seconds 30",
                Seed::Timed(30.try_into().unwrap()),
            ),
            (
                "--ratio-milli 250 --seed limited",
                Seed::Ratio(250.try_into().unwrap()),
            ),
            (
                "--seconds 30 --seed limited --ratio-milli 250",
                Seed::FirstOf {
                    seconds: 30.try_into().unwrap(),
                    ratio_milli: 250.try_into().unwrap(),
                },
            ),
        ] {
            let options = parse(&format!("--upload-bps 65536 {args}")).unwrap();
            assert_eq!(options.rate.get(), 65536);
            assert_eq!(options.seed, seed);
        }
    }

    #[test]
    fn reject_ambiguous_or_invalid_options() {
        assert!(parse("--seed manual").is_err());
        for args in [
            "--upload-bps 65536",
            "--seed off --seed manual",
            "--seed",
            "--seed unknown",
            "--seed off --seconds 2",
            "--seed manual --ratio-milli 1",
            "--ratio-milli 10",
            "--seed limited",
            "--seed limited --seconds 0",
            "--seed limited --seconds +2",
            "--seed limited --ratio-milli 0",
            "--seed limited --ratio-milli 4294967296",
            "--seed limited --seconds 18446744073709551616",
            "--seed limited --seconds 2 --seconds 2",
            "--seed limited --ratio-milli 3 --ratio-milli 3",
            "--unknown 1",
        ] {
            assert!(parse(&format!("--upload-bps 65536 {args}")).is_err());
        }
        for rate in ["0", "16383", "1048577", "-1", "1.5"] {
            assert!(parse(&format!("--upload-bps {rate} --seed manual")).is_err());
        }
    }
}
