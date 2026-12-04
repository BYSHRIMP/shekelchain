use std::fmt;

/// Source span identifying file index, 1-based line and column, and token length in UTF-8 scalars.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    pub file_id: u32,
    pub line: usize,
    pub col: usize,
    pub len: usize,
}

impl Span {
    pub fn new(line: usize, col: usize, len: usize) -> Self {
        Self::new_in_file(0, line, col, len)
    }

    pub fn new_in_file(file_id: u32, line: usize, col: usize, len: usize) -> Self {
        Self {
            file_id,
            line: line.max(1),
            col: col.max(1),
            len: len.max(1),
        }
    }

    pub fn merge(self, other: Span) -> Span {
        if self.file_id == other.file_id && self.line == other.line {
            let start_col = self.col.min(other.col);
            let end_col = (self.col + self.len).max(other.col + other.len);
            Span::new_in_file(
                self.file_id,
                self.line,
                start_col,
                end_col.saturating_sub(start_col),
            )
        } else {
            self
        }
    }
}

/// Standardized compiler diagnostic identifiers per Jew++ language specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    ErrLexerInvalidToken,
    ErrSyntaxUnexpectedToken,
    ErrTypeMismatch,
    ErrKashrutViolation,
    ErrWastefulAllocationDisallowed,
    ErrSemanticError,
    ErrContractViolation,
    ErrNonExhaustiveMatch,
    ErrShabbatConcurrencyViolation,
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErrorCode::ErrLexerInvalidToken => write!(f, "ERR_LEXER_INVALID_TOKEN"),
            ErrorCode::ErrSyntaxUnexpectedToken => write!(f, "ERR_SYNTAX_UNEXPECTED_TOKEN"),
            ErrorCode::ErrTypeMismatch => write!(f, "ERR_TYPE_MISMATCH"),
            ErrorCode::ErrKashrutViolation => write!(f, "ERR_KASHRUT_VIOLATION"),
            ErrorCode::ErrWastefulAllocationDisallowed => {
                write!(f, "ERR_WASTEFUL_ALLOCATION_DISALLOWED")
            }
            ErrorCode::ErrSemanticError => write!(f, "ERR_SEMANTIC_ERROR"),
            ErrorCode::ErrContractViolation => write!(f, "ERR_CONTRACT_VIOLATION"),
            ErrorCode::ErrNonExhaustiveMatch => write!(f, "ERR_NON_EXHAUSTIVE_MATCH"),
            ErrorCode::ErrShabbatConcurrencyViolation => {
                write!(f, "ERR_SHABBAT_CONCURRENCY_VIOLATION")
            }
        }
    }
}

/// Formal compiler diagnostic record containing source span, annotation, and specification reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: ErrorCode,
    pub message: String,
    pub span: Span,
    pub label: String,
    pub secondary: Option<(Span, String)>,
    pub spec_note: String,
}

/// Returns true for Unicode bidirectional/BOM formatting codepoints stripped prior to tokenization.
pub fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{200E}'
        | '\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2066}'..='\u{2069}'
        | '\u{061C}'
        | '\u{FEFF}'
    )
}

/// Strips Unicode bidirectional formatting characters so visible columns remain canonical.
pub fn strip_bidi_controls(s: &str) -> String {
    s.chars().filter(|&c| !is_bidi_control(c)).collect()
}

impl Diagnostic {
    pub fn lexer_error(
        message: impl Into<String>,
        span: Span,
        label: impl Into<String>,
        spec_note: impl Into<String>,
    ) -> Self {
        Self {
            code: ErrorCode::ErrLexerInvalidToken,
            message: message.into(),
            span,
            label: label.into(),
            secondary: None,
            spec_note: spec_note.into(),
        }
    }

    pub fn syntax_error(
        message: impl Into<String>,
        span: Span,
        label: impl Into<String>,
        spec_note: impl Into<String>,
    ) -> Self {
        Self {
            code: ErrorCode::ErrSyntaxUnexpectedToken,
            message: message.into(),
            span,
            label: label.into(),
            secondary: None,
            spec_note: spec_note.into(),
        }
    }

    pub fn missing_semicolon(span: Span) -> Self {
        Self {
            code: ErrorCode::ErrSyntaxUnexpectedToken,
            message: format!("Missing ';' statement terminator at line {}.", span.line),
            span,
            label: "expected ';' terminator".to_string(),
            secondary: None,
            spec_note: "Section 2.2: All non-block statements require an explicit semicolon terminator."
                .to_string(),
        }
    }

    pub fn type_mismatch(expected: &str, actual: &str, span: Span, context: &str) -> Self {
        Self {
            code: ErrorCode::ErrTypeMismatch,
            message: format!("Type mismatch ({context}): expected '{expected}', found '{actual}'."),
            span,
            label: format!("expected '{expected}', found '{actual}'"),
            secondary: None,
            spec_note: "Section 2.1: Static type equivalence is required without implicit coercion."
                .to_string(),
        }
    }

    pub fn type_error(
        message: impl Into<String>,
        span: Span,
        label: impl Into<String>,
        spec_note: impl Into<String>,
    ) -> Self {
        Self {
            code: ErrorCode::ErrTypeMismatch,
            message: message.into(),
            span,
            label: label.into(),
            secondary: None,
            spec_note: spec_note.into(),
        }
    }

    pub fn memory_leak(var_name: &str, scope_end: Span, alloc_span: Span) -> Self {
        Self {
            code: ErrorCode::ErrKashrutViolation,
            message: format!(
                "Kashrut ownership violation: managed resource '{var_name}' allocated on line {} was not released via לנקות prior to scope exit.",
                alloc_span.line
            ),
            span: scope_end,
            label: format!("resource '{var_name}' unreleased at scope boundary"),
            secondary: Some((
                alloc_span,
                format!("allocated via כשר on line {}", alloc_span.line),
            )),
            spec_note:
                "Section 2.2: Every כשר allocation MUST be explicitly released via לנקות before exiting scope."
                    .to_string(),
        }
    }

    pub fn double_free(var_name: &str, span: Span, prev_clean_span: Span) -> Self {
        Self {
            code: ErrorCode::ErrKashrutViolation,
            message: format!(
                "Kashrut ownership violation: duplicate לנקות release on '{var_name}' (previously released on line {}).",
                prev_clean_span.line
            ),
            span,
            label: format!("duplicate release on '{var_name}'"),
            secondary: Some((
                prev_clean_span,
                format!("initial release occurred on line {}", prev_clean_span.line),
            )),
            spec_note: "Section 2.2: Duplicate reclamation of a managed slab is prohibited."
                .to_string(),
        }
    }

    pub fn use_after_free(var_name: &str, span: Span, clean_span: Span) -> Self {
        Self {
            code: ErrorCode::ErrKashrutViolation,
            message: format!(
                "Kashrut lifetime violation: access to '{var_name}' after לנקות release on line {}.",
                clean_span.line
            ),
            span,
            label: format!("use after release of '{var_name}'"),
            secondary: Some((
                clean_span,
                format!("released via לנקות on line {}", clean_span.line),
            )),
            spec_note: "Section 2.2: Dereferencing a released כשר resource is statically rejected."
                .to_string(),
        }
    }

    pub fn uninitialized_var(var_name: &str, span: Span) -> Self {
        Self {
            code: ErrorCode::ErrKashrutViolation,
            message: format!("Kashrut initialization violation: read from uninitialized binding '{var_name}'."),
            span,
            label: format!("uninitialized read of '{var_name}'"),
            secondary: None,
            spec_note: "Section 2.2: Definite initialization must hold prior to variable read."
                .to_string(),
        }
    }

    pub fn ffi_isolation_violation(span: Span, detail: &str) -> Self {
        Self {
            code: ErrorCode::ErrKashrutViolation,
            message: format!(
                "Kashrut FFI isolation violation: unsafe operation ({detail}) requires an explicit הכשר isolation boundary."
            ),
            span,
            label: "unisolated טרף_מצביע / כשר boundary crossing".to_string(),
            secondary: None,
            spec_note:
                "Section 2.2: Interoperability between טרף_מצביע raw pointers and כשר managed allocations MUST occur within an הכשר boundary."
                    .to_string(),
        }
    }

    pub fn wasteful_allocation(
        size_desc: &str,
        remaining_cycles: u32,
        span: Span,
    ) -> Self {
        Self {
            code: ErrorCode::ErrWastefulAllocationDisallowed,
            message: format!(
                "Tea-Bag Object Pool violation: fresh כשר allocation requested for {size_desc} while an active pooled buffer with {remaining_cycles} remaining reuse cycle(s) is available in local pool."
            ),
            span,
            label: "use מחזר_כשר to reuse active pooled slab".to_string(),
            secondary: None,
            spec_note:
                "Section 2.3: Fresh heap allocation is disallowed when a matching zero-scrubbed slab (reuse_cycles < 5) exists in the local pool."
                    .to_string(),
        }
    }

    pub fn const_mutation(var_name: &str, span: Span, decl_span: Span) -> Self {
        Self {
            code: ErrorCode::ErrKashrutViolation,
            message: format!("Immutability violation: cannot reassign קבוע constant '{var_name}'."),
            span,
            label: format!("'{var_name}' declared קבוע"),
            secondary: Some((
                decl_span,
                format!("constant declaration on line {}", decl_span.line),
            )),
            spec_note: "Section 2.2: Reassignment to קבוע bindings is forbidden.".to_string(),
        }
    }

    pub fn invalid_clean(var_name: &str, reason: &str, span: Span) -> Self {
        Self {
            code: ErrorCode::ErrKashrutViolation,
            message: format!("Invalid לנקות target '{var_name}': {reason}"),
            span,
            label: "target is not a managed כשר binding".to_string(),
            secondary: None,
            spec_note: "Section 2.2: לנקות applies strictly to כשר managed allocations.".to_string(),
        }
    }

    pub fn kashrut_error(
        message: impl Into<String>,
        span: Span,
        label: impl Into<String>,
        secondary: Option<(Span, String)>,
        spec_note: impl Into<String>,
    ) -> Self {
        Self {
            code: ErrorCode::ErrKashrutViolation,
            message: message.into(),
            span,
            label: label.into(),
            secondary,
            spec_note: spec_note.into(),
        }
    }

    pub fn semantic_error(
        message: impl Into<String>,
        span: Span,
        label: impl Into<String>,
        spec_note: impl Into<String>,
    ) -> Self {
        Self {
            code: ErrorCode::ErrSemanticError,
            message: message.into(),
            span,
            label: label.into(),
            secondary: None,
            spec_note: spec_note.into(),
        }
    }

    pub fn contract_violation(
        message: impl Into<String>,
        span: Span,
        label: impl Into<String>,
    ) -> Self {
        Self {
            code: ErrorCode::ErrContractViolation,
            message: message.into(),
            span,
            label: label.into(),
            secondary: None,
            spec_note: "Static נדר contract verification failed during semantic analysis."
                .to_string(),
        }
    }

    pub fn non_exhaustive_match(missing: &str, span: Span) -> Self {
        Self {
            code: ErrorCode::ErrNonExhaustiveMatch,
            message: format!("Non-exhaustive התאם pattern match: missing pattern case(s) {missing}."),
            span,
            label: format!("unhandled case(s): {missing}"),
            secondary: None,
            spec_note: "All reachable variants or states of a matched expression MUST be covered."
                .to_string(),
        }
    }

    pub fn shabbat_violation(
        message: impl Into<String>,
        span: Span,
        secondary: Option<(Span, String)>,
    ) -> Self {
        Self {
            code: ErrorCode::ErrShabbatConcurrencyViolation,
            message: message.into(),
            span,
            label: "concurrent shared state mutation across שבת boundary".to_string(),
            secondary,
            spec_note:
                "Section 2.4: Concurrent מניין tasks MUST NOT mutate shared state while another sibling executes שבת."
                    .to_string(),
        }
    }

    pub fn format_diagnostic(&self, filename: &str, source: &str) -> String {
        let lines: Vec<String> = source.lines().map(strip_bidi_controls).collect();
        let line_width = self
            .secondary
            .as_ref()
            .map(|(s, _)| s.line.max(self.span.line))
            .unwrap_or(self.span.line)
            .to_string()
            .len()
            .max(2);

        let mut out = String::new();
        out.push_str(&format!("error[{}]: {}\n", self.code, self.message));
        out.push_str(&format!(
            "{:>width$}--> {}:{}:{}\n",
            "",
            filename,
            self.span.line,
            self.span.col,
            width = line_width
        ));

        render_snippet(&mut out, &lines, self.span, '^', &self.label, line_width);
        if let Some((sec_span, sec_label)) = &self.secondary {
            render_snippet(&mut out, &lines, *sec_span, '-', sec_label, line_width);
        }
        out.push_str(&format!(
            "{:>width$} = note: {}\n",
            "",
            self.spec_note,
            width = line_width
        ));
        out
    }
}

fn render_snippet(
    out: &mut String,
    lines: &[String],
    span: Span,
    underline_char: char,
    label: &str,
    line_width: usize,
) {
    out.push_str(&format!("{:>width$} |\n", "", width = line_width));
    if let Some(raw_line) = lines.get(span.line.saturating_sub(1)) {
        out.push_str(&format!("{:>width$} | {}\n", span.line, raw_line, width = line_width));
        let mut pad = String::new();
        let prefix_chars = span.col.saturating_sub(1);
        let mut count = 0usize;
        for ch in raw_line.chars() {
            if count >= prefix_chars {
                break;
            }
            if ch == '\t' {
                pad.push('\t');
            } else {
                pad.push(' ');
            }
            count += 1;
        }
        while count < prefix_chars {
            pad.push(' ');
            count += 1;
        }
        let carets: String = std::iter::repeat(underline_char)
            .take(span.len.max(1))
            .collect();
        out.push_str(&format!(
            "{:>width$} | {}{} {}\n",
            "",
            pad,
            carets,
            label,
            width = line_width
        ));
    } else {
        out.push_str(&format!(
            "{:>width$} | <source line {} unavailable> ({})\n",
            span.line,
            span.line,
            label,
            width = line_width
        ));
    }
}
