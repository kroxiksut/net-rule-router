// Included by the Windows build scripts and by the test that holds its order.
// Windows version fields take numbers only; without the pre-release in one of
// them, alpha.1 installs over alpha.2 as "the same version".

/// The pre-release part of a cargo version as one number, oldest lowest:
/// `dev` 0, `alpha[.N]` 1+N, `beta[.N]` 30+N, `rc[.N]` 60+N, and a release 99.
/// A stage or number outside that is refused, so a version the installers
/// cannot order stops the build instead of shipping. Never renumber: installed
/// builds carry these numbers, and a new build must still rank above them.
#[allow(dead_code)]
pub fn prerelease_rank(pre: &str) -> Result<u16, String> {
    if pre.is_empty() {
        return Ok(99);
    }
    if let Some(stamp) = pre.strip_prefix("dev-") {
        if let Some((date, number)) = stamp.split_once('-') {
            if date.len() == 6
                && date.bytes().all(|byte| byte.is_ascii_digit())
                && ("01"..="31").contains(&&date[..2])
                && ("01"..="12").contains(&&date[2..4])
                && !number.starts_with('0')
                && number.bytes().all(|byte| byte.is_ascii_digit())
                && number.parse::<u32>().is_ok()
            {
                // Every dated dev build uses the same slot below alpha.
                return Ok(0);
            }
        }
        return Err(format!("invalid dated development pre-release '{pre}'"));
    }
    let (stage, number) = match pre.split_once('.') {
        Some((stage, number)) => (stage, Some(number)),
        None => (pre, None),
    };
    let number: u16 = match number {
        None => 0,
        Some(n) => n
            .parse()
            .map_err(|_| format!("pre-release '{pre}': '{n}' is not a number"))?,
    };
    let (base, most) = match stage.to_ascii_lowercase().as_str() {
        "dev" if number == 0 => return Ok(0),
        "alpha" => (1, 28),
        "beta" => (30, 29),
        "rc" => (60, 29),
        _ => {
            return Err(format!(
                "pre-release '{pre}' has no place in the version order"
            ))
        }
    };
    if number > most {
        return Err(format!("pre-release '{pre}': at most {most} of this stage"));
    }
    Ok(base + number)
}
