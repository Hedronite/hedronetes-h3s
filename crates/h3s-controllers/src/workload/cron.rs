//! Zero-dependency 5-field UTC cron schedule evaluator.
use crate::Error;
use chrono::{DateTime, Datelike, Duration, TimeZone, Timelike, Utc};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CronField {
    mask: u64,
    wildcard: bool,
}

impl CronField {
    fn contains(self, value: u32) -> bool {
        1u64.checked_shl(value)
            .is_some_and(|bit| (self.mask & bit) != 0)
    }
}

/// Parsed 5-field UTC cron schedule (`minute hour dom month dow`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CronSchedule {
    minute: CronField,
    hour: CronField,
    dom: CronField,
    month: CronField,
    dow: CronField,
}

const ALIASES: [(&str, &str); 7] = [
    ("@yearly", "0 0 1 1 *"),
    ("@annually", "0 0 1 1 *"),
    ("@monthly", "0 0 1 * *"),
    ("@weekly", "0 0 * * 0"),
    ("@daily", "0 0 * * *"),
    ("@midnight", "0 0 * * *"),
    ("@hourly", "0 * * * *"),
];

fn alias_expr(expr: &str) -> &str {
    let trimmed = expr.trim();
    ALIASES
        .iter()
        .find(|(k, _)| *k == trimmed)
        .map_or(trimmed, |(_, v)| *v)
}

/// # Errors
/// Returns `Error::Invalid` when `raw` is not a number in `min..=max`.
fn parse_num(raw: &str, min: u32, max: u32) -> Result<u32, Error> {
    let val: u32 = raw
        .parse()
        .ok()
        .ok_or(Error::Invalid("invalid cron field number"))?;
    if val < min || val > max {
        return Err(Error::Invalid("cron field number out of range"));
    }
    Ok(val)
}

/// # Errors
/// Returns `Error::Invalid` when the bounds are invalid or `start > end`.
fn parse_dash_range(a: &str, b: &str, min: u32, max: u32) -> Result<(u32, u32), Error> {
    let start = parse_num(a, min, max)?;
    let end = parse_num(b, min, max)?;
    if start > end {
        return Err(Error::Invalid("cron range start exceeds end"));
    }
    Ok((start, end))
}

/// # Errors
/// Returns `Error::Invalid` when `raw` is not `*`, a number, or a valid `a-b` range.
fn parse_range(raw: &str, min: u32, max: u32) -> Result<(u32, u32), Error> {
    if raw == "*" {
        return Ok((min, max));
    }
    if let Some((a, b)) = raw.split_once('-') {
        return parse_dash_range(a, b, min, max);
    }
    let single = parse_num(raw, min, max)?;
    Ok((single, single))
}

fn fill_bits(start: u32, end: u32, step: u32, is_dow: bool) -> u64 {
    let mut mask = 0u64;
    let mut cur = start;
    while cur <= end {
        let bit = if is_dow && cur == 7 { 0 } else { cur };
        if let Some(flag) = 1u64.checked_shl(bit) {
            mask |= flag;
        }
        cur = cur.saturating_add(step);
    }
    mask
}

/// # Errors
/// Returns `Error::Invalid` when the step suffix is non-numeric or out of range.
fn split_step(seg: &str, max: u32) -> Result<(&str, bool, u32), Error> {
    match seg.split_once('/') {
        Some((r, s)) => Ok((r, true, parse_num(s, 1, max)?)),
        None => Ok((seg, false, 1)),
    }
}

fn segment_end(range_part: &str, has_step: bool, end: u32, max: u32) -> u32 {
    if has_step && range_part != "*" && !range_part.contains('-') {
        max
    } else {
        end
    }
}

/// # Errors
/// Returns `Error::Invalid` when the segment range or step is invalid.
fn parse_segment(seg: &str, min: u32, max: u32, is_dow: bool) -> Result<u64, Error> {
    let (range_part, has_step, step) = split_step(seg, max)?;
    let (start, end) = parse_range(range_part, min, max)?;
    Ok(fill_bits(
        start,
        segment_end(range_part, has_step, end, max),
        step,
        is_dow,
    ))
}

/// # Errors
/// Returns `Error::Invalid` when any comma-separated segment is empty or invalid.
fn parse_field(raw: &str, min: u32, max: u32, is_dow: bool) -> Result<CronField, Error> {
    let mut mask = 0u64;
    for seg in raw.split(',') {
        if seg.is_empty() {
            return Err(Error::Invalid("empty cron list segment"));
        }
        mask |= parse_segment(seg, min, max, is_dow)?;
    }
    Ok(CronField {
        mask,
        wildcard: raw == "*",
    })
}

fn floor_minute(dt: DateTime<Utc>) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(dt.year(), dt.month(), dt.day(), dt.hour(), dt.minute(), 0)
        .single()
        .unwrap_or(dt)
}

fn day_matches(schedule: &CronSchedule, dt: DateTime<Utc>) -> bool {
    let dom_ok = schedule.dom.contains(dt.day());
    let dow_ok = schedule.dow.contains(dt.weekday().num_days_from_sunday());
    if !schedule.dom.wildcard && !schedule.dow.wildcard {
        dom_ok || dow_ok
    } else {
        dom_ok && dow_ok
    }
}

fn step_forward(schedule: &CronSchedule, cur: DateTime<Utc>) -> DateTime<Utc> {
    if !schedule.month.contains(cur.month()) || !day_matches(schedule, cur) {
        return Utc
            .with_ymd_and_hms(cur.year(), cur.month(), cur.day(), 0, 0, 0)
            .single()
            .unwrap_or(cur)
            + Duration::days(1);
    }
    if !schedule.hour.contains(cur.hour()) {
        return Utc
            .with_ymd_and_hms(cur.year(), cur.month(), cur.day(), cur.hour(), 0, 0)
            .single()
            .unwrap_or(cur)
            + Duration::hours(1);
    }
    cur + Duration::minutes(1)
}

fn step_backward(schedule: &CronSchedule, cur: DateTime<Utc>) -> DateTime<Utc> {
    if !schedule.month.contains(cur.month()) || !day_matches(schedule, cur) {
        return Utc
            .with_ymd_and_hms(cur.year(), cur.month(), cur.day(), 0, 0, 0)
            .single()
            .unwrap_or(cur)
            - Duration::minutes(1);
    }
    if !schedule.hour.contains(cur.hour()) {
        return Utc
            .with_ymd_and_hms(cur.year(), cur.month(), cur.day(), cur.hour(), 0, 0)
            .single()
            .unwrap_or(cur)
            - Duration::minutes(1);
    }
    cur - Duration::minutes(1)
}

impl CronSchedule {
    /// Parses a 5-field UTC cron expression or standard `@` alias.
    ///
    /// # Errors
    /// Returns `Error::Invalid` when the expression has the wrong arity or invalid fields.
    pub fn parse(expr: &str) -> Result<Self, Error> {
        let normalized = alias_expr(expr);
        let fields: Vec<&str> = normalized.split_whitespace().collect();
        let [m, h, dom, mon, dow] = fields.as_slice() else {
            return Err(Error::Invalid("cron schedule must have 5 fields"));
        };
        Ok(Self {
            minute: parse_field(m, 0, 59, false)?,
            hour: parse_field(h, 0, 23, false)?,
            dom: parse_field(dom, 1, 31, false)?,
            month: parse_field(mon, 1, 12, false)?,
            dow: parse_field(dow, 0, 7, true)?,
        })
    }

    /// Returns true when `dt` matches this schedule using standard DOM/DOW OR semantics.
    pub fn matches(&self, dt: DateTime<Utc>) -> bool {
        self.month.contains(dt.month())
            && day_matches(self, dt)
            && self.hour.contains(dt.hour())
            && self.minute.contains(dt.minute())
    }

    /// Returns the earliest matching UTC minute strictly after `after` (bounded to 4 years).
    pub fn next_after(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let mut cur = floor_minute(after) + Duration::minutes(1);
        let limit = cur + Duration::days(366 * 4);
        while cur <= limit {
            if self.matches(cur) {
                return Some(cur);
            }
            cur = step_forward(self, cur);
        }
        None
    }

    /// Returns the most recent matching UTC minute strictly after `since` and `<= now`.
    pub fn latest_due(&self, since: DateTime<Utc>, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let mut cur = floor_minute(now);
        let floor = since.max(cur - Duration::days(366 * 4));
        while cur > floor {
            if self.matches(cur) {
                return Some(cur);
            }
            cur = step_backward(self, cur);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Panics
    /// Panics if the literal UTC timestamp is invalid.
    fn utc(y: i32, m: u32, d: u32, h: u32, min: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, min, 0).single().unwrap()
    }

    /// # Panics
    /// Panics if cron field syntax or Sunday `0`/`7` normalization drifts.
    #[test]
    fn parses_fields_lists_ranges_steps_and_sunday() {
        let every_15 = CronSchedule::parse("*/15 1-10/2 1,15 * 7").unwrap();
        assert!(every_15.matches(utc(2026, 3, 1, 1, 0)), "sun 7 matches 0");
        assert!(every_15.matches(utc(2026, 3, 15, 3, 45)), "step+list");
        assert!(!every_15.matches(utc(2026, 3, 15, 2, 0)), "even hour");
        assert!(CronSchedule::parse("5/15 * * * *")
            .unwrap()
            .matches(utc(2026, 1, 1, 0, 20)));
    }

    /// # Panics
    /// Panics if standard `@` aliases drift.
    #[test]
    fn parses_standard_aliases() {
        assert_eq!(
            CronSchedule::parse("@hourly")
                .unwrap()
                .next_after(utc(2026, 1, 1, 0, 10)),
            Some(utc(2026, 1, 1, 1, 0))
        );
        assert_eq!(
            CronSchedule::parse("@daily")
                .unwrap()
                .next_after(utc(2026, 1, 1, 0, 0)),
            Some(utc(2026, 1, 2, 0, 0))
        );
        assert_eq!(
            CronSchedule::parse("@midnight").unwrap(),
            CronSchedule::parse("@daily").unwrap()
        );
        assert_eq!(
            CronSchedule::parse("@weekly")
                .unwrap()
                .next_after(utc(2026, 1, 1, 0, 0)),
            Some(utc(2026, 1, 4, 0, 0))
        );
        assert_eq!(
            CronSchedule::parse("@monthly")
                .unwrap()
                .next_after(utc(2026, 1, 1, 0, 0)),
            Some(utc(2026, 2, 1, 0, 0))
        );
        assert_eq!(
            CronSchedule::parse("@yearly").unwrap(),
            CronSchedule::parse("@annually").unwrap()
        );
    }

    /// # Panics
    /// Panics if DOM/DOW OR semantics, leap-day rollover, or `latest_due` drift.
    #[test]
    fn dom_dow_or_leap_day_and_latest_due_work() {
        let or_sched = CronSchedule::parse("0 12 15 * 1").unwrap();
        assert!(or_sched.matches(utc(2026, 6, 15, 12, 0)), "DOM matches");
        assert!(or_sched.matches(utc(2026, 6, 1, 12, 0)), "DOW matches");
        assert!(!or_sched.matches(utc(2026, 6, 2, 12, 0)), "neither");
        let leap = CronSchedule::parse("0 0 29 2 *").unwrap();
        assert_eq!(
            leap.next_after(utc(2026, 1, 1, 0, 0)),
            Some(utc(2028, 2, 29, 0, 0)),
            "leap day"
        );
        let min5 = CronSchedule::parse("*/5 * * * *").unwrap();
        assert_eq!(
            min5.latest_due(utc(2026, 1, 1, 0, 0), utc(2026, 1, 1, 0, 12)),
            Some(utc(2026, 1, 1, 0, 10))
        );
        assert_eq!(
            min5.latest_due(utc(2026, 1, 1, 0, 10), utc(2026, 1, 1, 0, 12)),
            None
        );
        let month_end = CronSchedule::parse("0 0 1 3 *").unwrap();
        assert_eq!(
            month_end.latest_due(utc(2026, 1, 1, 0, 0), utc(2026, 3, 2, 0, 0)),
            Some(utc(2026, 3, 1, 0, 0))
        );
    }

    /// # Panics
    /// Panics if `step_forward`, `step_backward`, same-bound range, or 4-year `latest_due` drift.
    #[test]
    fn step_helpers_same_bound_range_and_four_year_lookback() {
        assert!(
            CronSchedule::parse("5-5 * * * *")
                .unwrap()
                .matches(utc(2026, 1, 1, 0, 5)),
            "5-5 valid"
        );
        let s = CronSchedule::parse("0 10 20 6 *").unwrap();
        assert_eq!(
            step_forward(&s, utc(2026, 6, 19, 10, 0)),
            utc(2026, 6, 20, 0, 0),
            "skip day"
        );
        assert_eq!(
            step_forward(&s, utc(2026, 6, 20, 9, 0)),
            utc(2026, 6, 20, 10, 0),
            "skip hour"
        );
        assert_eq!(
            step_backward(&s, utc(2026, 6, 21, 10, 0)),
            utc(2026, 6, 20, 23, 59),
            "back day"
        );
        let leap = CronSchedule::parse("0 0 29 2 *").unwrap();
        assert_eq!(
            leap.latest_due(utc(2020, 1, 1, 0, 0), utc(2026, 3, 1, 0, 0)),
            Some(utc(2024, 2, 29, 0, 0)),
            "2-year lookback finds 2024 leap day"
        );
    }

    /// # Panics
    /// Panics if malformed cron expressions are accepted.
    #[test]
    fn rejects_invalid_expressions() {
        for bad in [
            "* * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * * 13 *",
            "* * * * 8",
            "5-1 * * * *",
            "*/0 * * * *",
            "1,,2 * * * *",
            "abc * * * *",
        ] {
            assert!(CronSchedule::parse(bad).is_err(), "expected err for {bad}");
        }
        assert_eq!(
            CronSchedule::parse("0 0 31 2 *")
                .unwrap()
                .next_after(utc(2026, 1, 1, 0, 0)),
            None,
            "impossible date"
        );
    }
}
