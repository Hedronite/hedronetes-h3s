//! Kubernetes apimachinery-shaped resource quantities.
use std::fmt;

/// A validated resource quantity string (`resource.Quantity` wire form).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quantity {
    raw: String,
}

impl Quantity {
    /// Parse and validate apimachinery quantity syntax.
    pub fn parse(s: &str) -> Option<Self> {
        if !syntax_valid(s) {
            return None;
        }
        Some(Self { raw: s.into() })
    }

    /// CPU semantics: bare numbers are cores; `m`/`u`/`n` scale to millicores.
    pub fn as_milli_cpu(&self) -> Option<i64> {
        scaled(&self.raw, true)
    }

    /// Memory and storage semantics: bare numbers are bytes.
    pub fn as_bytes(&self) -> Option<i64> {
        scaled(&self.raw, false)
    }
}

impl fmt::Display for Quantity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

fn syntax_valid(s: &str) -> bool {
    if s.is_empty() || s.starts_with('-') {
        return false;
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (n, suffix) = s.split_at(split);
    // The numeric part is a whole number, optionally with a fraction; the
    // parser never guesses at an empty integer part or a trailing point.
    let (whole, frac) = n.split_once('.').unwrap_or((n, ""));
    let fraction = n.contains('.');
    if whole.is_empty()
        || (fraction && frac.is_empty())
        || frac.len() > 9
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    matches!(
        suffix,
        "" | "m" | "u" | "n" | "Ki" | "Mi" | "Gi" | "Ti" | "k" | "K" | "M" | "G"
    )
}

const SUFFIXES: &[(&str, i128, i128, bool, bool)] = &[
    ("", 1, 1, true, true),
    ("m", 1, 1000, true, true),
    ("u", 1, 1_000_000, true, false),
    ("n", 1, 1_000_000_000, true, false),
    ("Ki", 1024, 1, false, true),
    ("Mi", 1024 * 1024, 1, false, true),
    ("Gi", 1024 * 1024 * 1024, 1, false, true),
    ("Ti", 1024 * 1024 * 1024 * 1024, 1, false, true),
    ("k", 1000, 1, false, true),
    ("K", 1000, 1, false, true),
    ("M", 1_000_000, 1, false, true),
    ("G", 1_000_000_000, 1, false, true),
];

fn parse_frac(frac: &str) -> Option<i128> {
    if frac.is_empty() {
        Some(0)
    } else {
        frac.parse::<i128>().ok()
    }
}

fn parse_fixed_base(n: &str) -> Option<(i128, i128)> {
    let (whole, frac) = n.split_once('.').unwrap_or((n, ""));
    let scale = 10i128.pow(frac.len() as u32);
    let frac_val = parse_frac(frac)?;
    let base = whole
        .parse::<i128>()
        .ok()?
        .checked_mul(scale)?
        .checked_add(frac_val)?;
    Some((base, scale))
}

fn suffix_factors(suffix: &str, cpu: bool) -> Option<(i128, i128)> {
    let &(_, mul, div, cpu_ok, mem_ok) = SUFFIXES.iter().find(|entry| entry.0 == suffix)?;
    let allowed = if cpu { cpu_ok } else { mem_ok };
    allowed.then_some((mul, div))
}

fn split_quantity(s: &str) -> (&str, &str) {
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    s.split_at(split)
}

fn round_div_i64(numerator: i128, denominator: i128) -> Option<i64> {
    i64::try_from(numerator / denominator + i128::from(numerator % denominator != 0)).ok()
}

fn scaled_numerator(base: i128, mul: i128, cpu: bool) -> Option<i128> {
    let unit = if cpu { 1000 } else { 1 };
    base.checked_mul(mul)?.checked_mul(unit)
}

/// Exact fixed-point conversion; round fractional units up like Kubernetes.
fn scaled(s: &str, cpu: bool) -> Option<i64> {
    let (n, suffix) = split_quantity(s);
    let (base, scale) = parse_fixed_base(n)?;
    let (mul, div) = suffix_factors(suffix, cpu)?;
    let numerator = scaled_numerator(base, mul, cpu)?;
    round_div_i64(numerator, scale * div)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rejects_invalid_syntax() {
        for s in ["", "-1", "not-a-number", "1.2.3", "1Wi"] {
            assert!(Quantity::parse(s).is_none(), "{s}");
        }
        assert!(Quantity::parse("100m").is_some());
        assert!(Quantity::parse("64Mi").is_some());
    }

    #[test]
    fn cpu_millicores_round_up_without_float_drift() {
        for (s, expected) in [
            ("100m", 100),
            ("0.1", 100),
            ("0.0001", 1),
            ("1", 1000),
            ("2500m", 2500),
        ] {
            let q = Quantity::parse(s).unwrap();
            assert_eq!(q.as_milli_cpu(), Some(expected), "{s}");
        }
        assert!(Quantity::parse("64Mi").unwrap().as_milli_cpu().is_none());
    }

    #[test]
    fn memory_bytes_round_up_without_float_drift() {
        for (s, expected) in [
            ("64Mi", 67108864),
            ("1.5Gi", 1610612736),
            ("1000m", 1),
            ("100m", 1),
            ("1", 1),
            ("1k", 1000),
        ] {
            let q = Quantity::parse(s).unwrap();
            assert_eq!(q.as_bytes(), Some(expected), "{s}");
        }
        assert!(Quantity::parse("64Mi").unwrap().as_milli_cpu().is_none());
    }

    /// KP-43: golden vectors. Expectations follow apimachinery
    /// `resource.Quantity` with Kubernetes' exact milli-value rounding (up), so
    /// a divergence fails here instead of on a live admission path.
    #[test]
    fn golden_vectors_match_apimachinery_and_kubectl() {
        // CPU: one core is 1000m; m/u/n scale below it.
        for (s, millicores) in [
            ("0", 0),
            ("1", 1000),
            ("2", 2000),
            ("2500m", 2500),
            ("1000m", 1000),
            ("500m", 500),
            ("100m", 100),
            ("1m", 1),
            ("0.5", 500),
            ("1.5", 1500),
            ("0.1", 100),
            ("0.001", 1),
            ("0.0001", 1),
            ("1u", 1),
            ("1n", 1),
        ] {
            let q = Quantity::parse(s).unwrap_or_else(|| panic!("{s} must parse"));
            assert_eq!(q.as_milli_cpu(), Some(millicores), "{s} millicores");
        }
        // Memory and storage: a bare number is bytes; Ki/Mi/Gi scale by 1024.
        for (s, bytes) in [
            ("0", 0),
            ("1", 1),
            ("1k", 1000),
            ("1M", 1_000_000),
            ("1G", 1_000_000_000),
            ("1Ki", 1024),
            ("1Mi", 1_048_576),
            ("64Mi", 67_108_864),
            ("128Mi", 134_217_728),
            ("1Gi", 1_073_741_824),
            ("1.5Gi", 1_610_612_736),
            ("0.5Gi", 536_870_912),
            ("1Ti", 1_099_511_627_776),
            ("1000m", 1),
            ("100m", 1),
            ("1.5", 2),
        ] {
            let q = Quantity::parse(s).unwrap_or_else(|| panic!("{s} must parse"));
            assert_eq!(q.as_bytes(), Some(bytes), "{s} bytes");
        }
        // A quantity converts only in its own dimension.
        assert!(Quantity::parse("64Mi").unwrap().as_milli_cpu().is_none());
        assert!(Quantity::parse("1Gi").unwrap().as_milli_cpu().is_none());
        assert!(Quantity::parse("1k").unwrap().as_milli_cpu().is_none());
    }
    /// Forms this parser refuses rather than approximating: a stated subset of
    /// apimachinery, never a silently different value.
    #[test]
    fn refused_forms_are_a_stated_subset() {
        for s in [
            "", " ", "-1", "+1", "1e3", "1E3", "1.2.3", ".5", "1.", "1Wi", "1ki", "1T", "1E",
            "1Pi", "1Ei", "1Gi ", " 1Gi", "1GiB",
        ] {
            assert!(Quantity::parse(s).is_none(), "{s:?} must be refused");
        }
        // Above the i64 range the value is refused, never truncated.
        assert!(Quantity::parse("18446744073709551616").is_some());
        assert!(Quantity::parse("18446744073709551616")
            .unwrap()
            .as_bytes()
            .is_none());
    }
    #[test]
    fn overflow_returns_none() {
        let q = Quantity::parse("999999999999999999999999999999999999999Gi").unwrap();
        assert!(q.as_bytes().is_none());
        assert!(q.as_milli_cpu().is_none());
    }
}
