use zxcvbn::Score;

use crate::models::PasswordStrength;

pub const MIN_MASTER_PASSWORD_LEN: usize = 12;

pub fn evaluate_password(password: &str) -> PasswordStrength {
    if password.is_empty() {
        return PasswordStrength {
            score: 0,
            label: "Empty".to_string(),
        };
    }

    let estimate = zxcvbn::zxcvbn(password, &[]);
    let log10 = estimate.guesses_log10();

    // Map zxcvbn discrete score + log10 guesses into 0..100 without letting weak dictionary words hit "Secure".
    let score: u8 = match estimate.score() {
        Score::Zero => (5.0 + (log10.clamp(0.0, 3.0) / 3.0) * 18.0).round() as u8,
        Score::One => (24.0 + ((log10 - 3.0).clamp(0.0, 3.0) / 3.0) * 15.0).round() as u8,
        Score::Two => (42.0 + ((log10 - 6.0).clamp(0.0, 2.0) / 2.0) * 23.0).round() as u8,
        Score::Three => (70.0 + ((log10 - 8.0).clamp(0.0, 2.0) / 2.0) * 16.0).round() as u8,
        Score::Four => (88.0 + ((log10 - 10.0).clamp(0.0, 4.0) / 4.0) * 12.0).round() as u8,
        _ => 100,
    };

    let label = match score {
        0..=39 => "Weak",
        40..=69 => "Fair",
        70..=87 => "Secure",
        _ => "Strong",
    }
    .to_string();

    PasswordStrength { score, label }
}

pub fn validate_master_password(password: &str) -> Result<(), String> {
    if password.chars().count() < MIN_MASTER_PASSWORD_LEN {
        return Err(format!(
            "Master password must be at least {MIN_MASTER_PASSWORD_LEN} characters."
        ));
    }
    let estimate = zxcvbn::zxcvbn(password, &[]);
    if estimate.score() < Score::Four {
        if let Some(fb) = estimate.feedback() {
            if let Some(warning) = fb.warning() {
                return Err(format!("Master password is too weak: {warning}"));
            }
            if let Some(first) = fb.suggestions().first() {
                return Err(format!("Master password is too weak: {first}"));
            }
        }
        return Err("Master password is too weak or predictable. Use a longer passphrase.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zxcvbn_catches_dictionary_and_repeats() {
        assert!(evaluate_password("Summer2024!").score < 70);
        assert!(evaluate_password(&"a".repeat(32)).score < 40);
        assert!(validate_master_password("short1").is_err());
        assert!(validate_master_password("Summer2024!!").is_err());
        assert!(validate_master_password("correct-horse-battery-99!").is_ok());
    }
}
