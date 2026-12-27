use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use appcore::localization::{LocalDateTime, TimeZone};
use viewkit::prelude::*;
use viewkit::view::{Constraints, MeasureContext, PaintContext};

use crate::login_language::LoginLanguage;

const ENGLISH_WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

const JAPANESE_WEEKDAYS: [&str; 7] = ["日", "月", "火", "水", "木", "金", "土"];

#[derive(Clone, Copy)]
pub(crate) struct LoginClock(LoginLanguage, TimeZone);

impl LoginClock {
    pub(crate) fn new(language: LoginLanguage) -> Self {
        #[cfg(target_os = "mochios")]
        let zone = appcore::localization::system_locale().1;
        #[cfg(not(target_os = "mochios"))]
        let zone = TimeZone::default();
        Self(language, zone)
    }
}

impl View for LoginClock {
    fn measure(&self, constraints: Constraints, _context: &mut MeasureContext<'_>) -> Size {
        constraints.constrain(Size::new(520.0, 118.0))
    }

    fn paint(&self, bounds: Rect, context: &mut PaintContext<'_>) {
        let Some(clock) = ClockValue::now(self.0, self.1) else {
            return;
        };
        Text::new(clock.time)
            .font_size(64.0)
            .line_height(74.0)
            .weight(500)
            .alignment(TextAlignment::Center)
            .color(Color::WHITE)
            .paint(
                Rect::new(bounds.origin.x, bounds.origin.y, bounds.size.width, 74.0),
                context,
            );
        Text::new(clock.date)
            .font_size(18.0)
            .line_height(28.0)
            .weight(500)
            .alignment(TextAlignment::Center)
            .color(Color::rgba(255, 255, 255, 230))
            .paint(
                Rect::new(
                    bounds.origin.x,
                    bounds.origin.y + 76.0,
                    bounds.size.width,
                    28.0,
                ),
                context,
            );
        context.request_redraw_in_at(bounds, Instant::now() + clock.until_next_minute);
    }
}

struct ClockValue {
    time: String,
    date: String,
    until_next_minute: Duration,
}

impl ClockValue {
    fn now(language: LoginLanguage, zone: TimeZone) -> Option<Self> {
        let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        Self::at(language, zone, elapsed)
    }

    fn at(language: LoginLanguage, zone: TimeZone, elapsed: Duration) -> Option<Self> {
        let local = zone.at(elapsed.as_secs())?;
        let date = date_label(local, language)?;
        let (hour, minute) = (local.hour, local.minute);
        let remaining = 60 - (elapsed.as_secs() % 60);
        Some(Self {
            time: format!("{hour:02}:{minute:02}"),
            date,
            until_next_minute: Duration::from_secs(remaining.max(1)),
        })
    }
}

fn date_label(local: LocalDateTime, language: LoginLanguage) -> Option<String> {
    let LocalDateTime { year, month, day, weekday, .. } = local;
    Some(match language {
        LoginLanguage::English => {
            let weekday = ENGLISH_WEEKDAYS[weekday];
            format!("{weekday}, {month:02}/{day:02}/{year:04}")
        }
        LoginLanguage::Japanese => {
            let weekday = JAPANESE_WEEKDAYS[weekday];
            format!("{year}年{month}月{day}日（{weekday}）")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use appcore::localization::civil_date;

    #[test]
    fn date_and_time_follow_the_same_system_zone() {
        let tick = Duration::from_secs(15 * 3600);
        let tokyo = ClockValue::at(LoginLanguage::Japanese, TimeZone::Tokyo, tick).unwrap();
        assert_eq!(tokyo.time, "00:00");
        assert_eq!(tokyo.date, "1970年1月2日（金）");
        let utc = ClockValue::at(LoginLanguage::Japanese, TimeZone::Utc, tick).unwrap();
        assert_eq!(utc.time, "15:00");
        assert_eq!(utc.date, "1970年1月1日（木）");
    }

    #[test]
    fn localizes_the_date_without_changing_which_day_is_shown() {
        assert_eq!(date_label(TimeZone::Utc.at(0).unwrap(), LoginLanguage::English).as_deref(), Some("Thursday, 01/01/1970"));
        assert_eq!(date_label(TimeZone::Utc.at(0).unwrap(), LoginLanguage::Japanese).as_deref(), Some("1970年1月1日（木）"));
    }

    #[test]
    fn converts_unix_epoch_date() {
        assert_eq!(civil_date(0), Some((1970, 1, 1)));
    }

    #[test]
    fn converts_leap_day() {
        assert_eq!(civil_date(19_782), Some((2024, 2, 29)));
    }
}
