//! Small lexical helpers for Lean-specific source checks.
//!
//! These helpers preserve byte offsets so category-specific patterns can
//! ignore ordinary comments and strings without changing reported locations.

/// Replace Lean line comments, nested block comments, and ordinary strings
/// with spaces while preserving every byte offset and newline.
///
/// This is intentionally not a Lean parser. Syntax quotations, macros,
/// custom parser extensions, and nonstandard string forms require Lean's
/// frontend and are outside this source-level hygiene pass.
#[must_use]
pub(crate) fn mask_comments_and_strings(source: &str) -> String {
    let mut bytes = source.as_bytes().to_vec();
    let mut index = 0;
    let mut block_depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_escaped_identifier = false;

    while index < bytes.len() {
        if block_depth > 0 {
            if bytes.get(index..index.saturating_add(2)) == Some(b"/-") {
                mask_range(&mut bytes, index, index + 2);
                block_depth += 1;
                index += 2;
            } else if bytes.get(index..index.saturating_add(2)) == Some(b"-/") {
                mask_range(&mut bytes, index, index + 2);
                block_depth -= 1;
                index += 2;
            } else {
                mask_byte(&mut bytes, index);
                index += 1;
            }
            continue;
        }

        if in_string {
            let byte = bytes[index];
            mask_byte(&mut bytes, index);
            index += 1;
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }

        // Lean's «identifier» syntax can contain otherwise meaningful
        // marker words. Mask the UTF-8 range while preserving offsets.
        if bytes.get(index..index.saturating_add(2)) == Some("«".as_bytes()) {
            mask_range(&mut bytes, index, index + 2);
            in_escaped_identifier = true;
            index += 2;
            continue;
        }
        if in_escaped_identifier {
            if bytes.get(index..index.saturating_add(2)) == Some("»".as_bytes()) {
                mask_range(&mut bytes, index, index + 2);
                in_escaped_identifier = false;
                index += 2;
            } else {
                mask_byte(&mut bytes, index);
                index += 1;
            }
            continue;
        }

        if bytes.get(index..index.saturating_add(2)) == Some(b"--") {
            while index < bytes.len() && bytes[index] != b'\n' && bytes[index] != b'\r' {
                mask_byte(&mut bytes, index);
                index += 1;
            }
        } else if bytes.get(index..index.saturating_add(2)) == Some(b"/-") {
            mask_range(&mut bytes, index, index + 2);
            block_depth = 1;
            index += 2;
        } else if bytes[index] == b'"' {
            mask_byte(&mut bytes, index);
            in_string = true;
            index += 1;
        } else {
            index += 1;
        }
    }

    // Invalid source with an unclosed construct should not let the masking
    // pass hide every later marker. Leave such input untouched so findings
    // remain conservative; Lean itself will reject the malformed source.
    if block_depth > 0 || in_string || in_escaped_identifier {
        return source.to_string();
    }

    // All bytes replaced inside trivia are ASCII spaces or original ASCII
    // line endings. Bytes outside trivia were copied from valid UTF-8.
    String::from_utf8(bytes).unwrap_or_else(|_| source.to_string())
}

fn mask_range(bytes: &mut [u8], start: usize, end: usize) {
    for index in start..end {
        mask_byte(bytes, index);
    }
}

fn mask_byte(bytes: &mut [u8], index: usize) {
    if bytes[index] != b'\n' && bytes[index] != b'\r' {
        bytes[index] = b' ';
    }
}

#[cfg(test)]
mod tests {
    use super::mask_comments_and_strings;

    #[test]
    fn masks_line_comments_strings_and_nested_block_comments() {
        let source = concat!(
            "theorem unfinished : True := by sorry\n",
            "-- sorry axiom Fake : False\n",
            "/- axiom Hidden : False /- sorry -/ still hidden -/\n",
            "/-! sorry in module docs -/\n",
            "def marker : String := \"sorry axiom native_decide\"\n",
        );
        let masked = mask_comments_and_strings(source);

        assert!(masked.contains("theorem unfinished : True := by sorry"));
        assert_eq!(masked.len(), source.len());
        assert_eq!(masked.matches('\n').count(), source.matches('\n').count());
        assert!(!masked.contains("Hidden"));
        assert!(!masked.contains("Fake"));
        assert!(!masked.contains("in module docs"));
        assert!(!masked.contains("native_decide"));
    }

    #[test]
    fn escaped_quotes_do_not_end_a_string_early() {
        let source = "def marker : String := \"escaped \\\" quote and sorry\"\ntheorem incomplete : True := by sorry";
        let masked = mask_comments_and_strings(source);

        assert_eq!(masked.len(), source.len());
        assert!(masked.contains("theorem incomplete : True := by sorry"));
        assert!(!masked.contains("escaped"));
    }

    #[test]
    fn malformed_unclosed_comment_does_not_hide_source_markers() {
        let source = "/- unfinished comment with sorry";

        assert_eq!(mask_comments_and_strings(source), source);
    }

    #[test]
    fn masks_escaped_identifiers_without_changing_offsets() {
        let source = "def «sorry» : Nat := 1\ntheorem unfinished : True := by sorry";
        let masked = mask_comments_and_strings(source);

        assert_eq!(masked.len(), source.len());
        assert!(!masked.contains("sorry»"));
        assert!(masked.ends_with("by sorry"));
    }

    #[test]
    fn malformed_unclosed_escaped_identifier_keeps_source_conservative() {
        let source = "def «name with sorry";

        assert_eq!(mask_comments_and_strings(source), source);
    }
}
