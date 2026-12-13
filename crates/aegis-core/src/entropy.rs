//! Entropy calculation for secret detection
//!
//! Shannon entropy is used to detect high-entropy strings
//! like API keys, tokens, and passwords.

use std::collections::HashMap;

/// Calculate Shannon entropy of a string
///
/// # Formula
/// H = -Σ p(x) * log2(p(x))
///
/// where p(x) is the frequency of character x
///
/// # Arguments
/// * `content` - The string to analyze
///
/// # Returns
/// Entropy value between 0.0 and 8.0 (for typical ASCII)
#[must_use]
pub fn shannon_entropy(content: &str) -> f64 {
    if content.is_empty() {
        return 0.0;
    }

    // Fast path: for ASCII input — the common case for secret-shaped
    // matches — every char is exactly one byte, so byte counting is
    // identical to char counting, and a fixed array avoids the HashMap
    // allocation and per-char hashing. The experiment's 8.8x result reused
    // scratch storage, so it is not a production-call measurement;
    // `benches/entropy.rs` compares the actual per-call paths.
    if content.is_ascii() {
        let mut counts = [0usize; 256];
        for &b in content.as_bytes() {
            counts[usize::from(b)] += 1;
        }
        let len = content.len() as f64;
        let mut entropy = 0.0;
        for &c in &counts {
            if c > 0 {
                let p = c as f64 / len;
                entropy -= p * p.log2();
            }
        }
        return entropy;
    }

    // General path: count Unicode code points. Note the denominator is the
    // byte length (`content.len()`), which is consistent with the char
    // counts only for ASCII; this preserves the historical behaviour for
    // non-ASCII input.
    let mut freq: HashMap<char, usize> = HashMap::new();
    for c in content.chars() {
        *freq.entry(c).or_insert(0) += 1;
    }

    let len = content.len() as f64;
    let mut entropy = 0.0;

    for count in freq.values() {
        let p = *count as f64 / len;
        if p > 0.0 {
            entropy -= p * p.log2();
        }
    }

    entropy
}

/// Calculate entropy with a base (for different character sets)
///
/// # Arguments
/// * `content` - The string to analyze
/// * `base` - The base for log (e.g., 2 for bits, e for nats)
///
/// # Returns
/// Entropy value
#[must_use]
pub fn entropy_with_base(content: &str, base: f64) -> f64 {
    if content.is_empty() {
        return 0.0;
    }

    let mut freq: HashMap<char, usize> = HashMap::new();
    for c in content.chars() {
        *freq.entry(c).or_insert(0) += 1;
    }

    let len = content.len() as f64;
    let mut entropy = 0.0;

    for count in freq.values() {
        let p = *count as f64 / len;
        if p > 0.0 {
            entropy -= p * p.log(base);
        }
    }

    entropy / base.ln()
}

/// Calculate the information density of a string
///
/// This is the ratio of unique characters to total length.
/// High density suggests randomness (like secrets).
#[must_use]
pub fn information_density(content: &str) -> f64 {
    if content.is_empty() {
        return 0.0;
    }

    let unique: std::collections::HashSet<char> = content.chars().collect();
    unique.len() as f64 / content.len() as f64
}

/// Classify entropy level
#[must_use]
pub fn classify_entropy(entropy: f64) -> &'static str {
    if entropy < 2.0 {
        "very_low"
    } else if entropy < 3.0 {
        "low"
    } else if entropy < 4.0 {
        "medium"
    } else if entropy < 5.0 {
        "high"
    } else {
        "very_high"
    }
}

/// Check if content appears to be base64 encoded
#[must_use]
pub fn is_base64_suggestive(content: &str) -> bool {
    // Base64 should have high density of uppercase, lowercase, digits, +, /
    // and length should be divisible by 4 (with padding)
    if content.len() < 4 {
        return false;
    }

    let valid_chars = content
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=');

    if !valid_chars {
        return false;
    }

    // Check for padding
    let has_padding = content.ends_with("==") || content.ends_with('=');

    // Base64 density check
    let alpha_count = content.chars().filter(char::is_ascii_alphabetic).count();
    let alpha_density = alpha_count as f64 / content.len() as f64;

    has_padding || (alpha_density > 0.5 && content.len().is_multiple_of(4))
}

/// Check if content appears to be hex encoded
#[must_use]
pub fn is_hex_suggestive(content: &str) -> bool {
    if content.len() < 4 || !content.len().is_multiple_of(2) {
        return false;
    }

    content.chars().all(|c| c.is_ascii_hexdigit())
}

/// Calculate the guessability score (0-100)
///
/// Higher scores mean harder to guess (more entropy)
#[must_use]
pub fn guessability_score(content: &str) -> f64 {
    let entropy = shannon_entropy(content);
    let density = information_density(content);

    // Normalize entropy (0-8 range) to 0-70 points
    let entropy_score = (entropy / 8.0) * 70.0;

    // Density contributes up to 30 points
    let density_score = density * 30.0;

    entropy_score + density_score
}

#[cfg(test)]
mod tests {
    use super::*;

    fn historical_entropy(content: &str) -> f64 {
        if content.is_empty() {
            return 0.0;
        }
        let mut freq: HashMap<char, usize> = HashMap::new();
        for c in content.chars() {
            *freq.entry(c).or_insert(0) += 1;
        }
        let len = content.len() as f64;
        let mut entropy = 0.0;
        for count in freq.values() {
            let p = *count as f64 / len;
            if p > 0.0 {
                entropy -= p * p.log2();
            }
        }
        entropy
    }

    /// Float equality within one ULP-ish epsilon; direct `==` on `f64` is
    /// rejected by `clippy::float_cmp` and by good sense.
    fn assert_close(actual: f64, expected: f64) {
        assert!(
            (actual - expected).abs() < f64::EPSILON,
            "{actual} should equal {expected}"
        );
    }

    #[test]
    fn test_empty_entropy() {
        assert_close(shannon_entropy(""), 0.0);
    }

    #[test]
    fn test_low_entropy() {
        // All same character - very low entropy
        let entropy = shannon_entropy("aaaaaaaa");
        assert!(entropy < 1.0);
    }

    #[test]
    fn test_medium_entropy() {
        // English text - medium entropy
        let entropy = shannon_entropy("hello world");
        assert!(entropy > 2.0 && entropy < 5.0);
    }

    #[test]
    fn test_non_ascii_entropy_fallback() {
        // Non-ASCII input takes the char-based fallback path. `é` is one
        // char but two UTF-8 bytes, so "éé" has char count 2 over a byte
        // length of 4: p = 2/4 = 0.5, H = -0.5 * log2(0.5) = 0.5. This
        // pins the historical char-count-over-byte-length behaviour.
        let entropy = shannon_entropy("éé");
        assert_close(entropy, 0.5);
    }

    #[test]
    fn test_ascii_fast_path_matches_historical_character_counting() {
        let all_ascii: String = (0_u8..=127).map(char::from).collect();
        let candidates = [
            String::from(""),
            String::from("aaaaaaaaaaaaaaaa"),
            String::from("AKIAIOSFODNN7EXAMPLE"),
            String::from("aaaabbbbccccddddeeeeffff"),
            all_ascii,
        ];
        for content in &candidates {
            let actual = shannon_entropy(content);
            let expected = historical_entropy(content);
            assert!(
                (actual - expected).abs() < 1.0e-12,
                "ASCII fast path changed entropy for {content:?}: {actual} vs {expected}"
            );
        }
    }

    #[test]
    fn test_information_density() {
        assert_close(information_density("aaaa"), 0.25);
        assert_close(information_density("abcd"), 1.0);
        assert_close(information_density(""), 0.0);
    }

    #[test]
    fn test_classify_entropy() {
        assert_eq!(classify_entropy(1.0), "very_low");
        assert_eq!(classify_entropy(2.5), "low");
        assert_eq!(classify_entropy(3.5), "medium");
        assert_eq!(classify_entropy(4.5), "high");
        assert_eq!(classify_entropy(6.0), "very_high");
    }

    #[test]
    fn test_is_base64() {
        assert!(is_base64_suggestive("SGVsbG8gV29ybGQ="));
        assert!(is_base64_suggestive("dGVzdA=="));
        assert!(!is_base64_suggestive("hello"));
        assert!(!is_base64_suggestive(""));
    }

    #[test]
    fn test_is_hex() {
        assert!(is_hex_suggestive("deadbeef"));
        assert!(is_hex_suggestive("0123456789abcdef"));
        assert!(!is_hex_suggestive("hello"));
        assert!(!is_hex_suggestive("xyz"));
    }

    #[test]
    fn test_guessability() {
        let weak = "password";
        let strong = "x7K9#mP2@kL3nQ";
        assert!(guessability_score(strong) > guessability_score(weak));
    }

    #[test]
    fn test_entropy_with_base() {
        // entropy_with_base with base 2 should give base-2 entropy
        let content = "test";
        let base2 = entropy_with_base(content, 2.0);
        assert!(base2 > 0.0);
    }

    #[test]
    fn test_entropy_with_base_natural() {
        // Base e (natural log) should give natural entropy
        let content = "hello";
        let natural = entropy_with_base(content, std::f64::consts::E);
        assert!(natural > 0.0);
    }

    #[test]
    fn test_empty_entropy_with_base() {
        assert_close(entropy_with_base("", 2.0), 0.0);
    }

    #[test]
    fn test_is_base64_short() {
        // Too short
        assert!(!is_base64_suggestive("abc"));
        assert!(!is_base64_suggestive(""));
    }

    #[test]
    fn test_is_base64_invalid_chars() {
        // Has invalid characters
        assert!(!is_base64_suggestive("SGVsbG8gV29ybGQ!"));
    }

    #[test]
    fn test_is_hex_invalid_length() {
        // Odd length
        assert!(!is_hex_suggestive("abc"));
        // Too short
        assert!(!is_hex_suggestive("ab"));
    }

    #[test]
    fn test_guessability_empty() {
        assert_close(guessability_score(""), 0.0);
    }
}
