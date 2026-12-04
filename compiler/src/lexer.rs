use crate::diagnostics::{is_bidi_control, Diagnostic, Span};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    // Compiler directives
    DirectivePilpul, // #פלפול

    // Control & declaration keywords
    KwFunction, // פונקציה
    KwVar,      // משתנה
    KwConst,    // קבוע
    KwReturn,   // החזר
    KwIf,       // אם
    KwElse,     // אחרת
    KwWhile,    // כל_עוד
    KwBreak,    // שבור
    KwContinue, // המשך
    KwPrint,    // הדפס
    KwInclude,  // כלול

    // Primitive & compound types
    KwInt,    // מספר
    KwFloat,  // שבר
    KwShekel, // שקל
    KwString, // מחרוזת
    KwBytes,  // בתים
    KwBool,   // בוליאני
    KwVoid,   // ריק

    // Structures, algebraic data types, collections, loops, contracts, concurrency
    KwStruct,   // מבנה
    KwEnum,     // מנה
    KwMatch,    // התאם
    KwResult,   // תוצאה
    KwOk,       // הצלחה
    KwErr,      // שגיאה
    KwList,     // רשימה
    KwMap,      // מפה
    KwFor,      // עבור
    KwIn,       // בתוך
    KwComptime, // בזמן_קומפילציה
    KwNeder,    // נדר
    KwMinyan,   // מניין
    KwTask,     // משימה

    // Three-valued boolean literals
    KwTrue,  // אמת
    KwFalse, // שקר
    KwMaybe, // אולי

    // Resource management, object pool, FFI isolation & temporal suspension
    KwKosher,      // כשר
    KwReuseKosher, // מחזר_כשר
    KwClean,       // לנקות
    KwTreifPtr,    // טרף_מצביע
    KwHechsher,    // הכשר
    KwTzedakah,    // צדקה
    KwShabbat,     // שבת

    // Literals & identifiers
    IntLit(i64),
    FloatLit(String),
    GematriaLit { raw: String, value: i64 },
    StringLit(String),
    Ident(String),

    // Punctuation & operators
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semicolon,
    Colon,
    ColonColon, // ::
    Dot,        // .
    DotDot,     // ..
    Arrow,      // ->
    FatArrow,   // =>
    Question,   // ?
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Eq,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    EqEq,
    BangEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Shl,   // <<
    Shr,   // >>
    AndAnd,
    OrOr,
    Bang,
    Amp,   // &
    Pipe,  // |
    Caret, // ^
    Tilde, // ~

    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

/// Maps a Hebrew letter (standard or final form) to its canonical Gematria value.
pub fn gematria_char_value(c: char) -> Option<i64> {
    match c {
        'א' => Some(1),
        'ב' => Some(2),
        'ג' => Some(3),
        'ד' => Some(4),
        'ה' => Some(5),
        'ו' => Some(6),
        'ז' => Some(7),
        'ח' => Some(8),
        'ט' => Some(9),
        'י' => Some(10),
        'כ' | 'ך' => Some(20),
        'ל' => Some(30),
        'מ' | 'ם' => Some(40),
        'נ' | 'ן' => Some(50),
        'ס' => Some(60),
        'ע' => Some(70),
        'פ' | 'ף' => Some(80),
        'צ' | 'ץ' => Some(90),
        'ק' => Some(100),
        'ר' => Some(200),
        'ש' => Some(300),
        'ת' => Some(400),
        _ => None,
    }
}

/// Evaluates the integer sum of a Hebrew Gematria literal, ignoring geresh/gershayim/BiDi markers.
pub fn eval_gematria(raw: &str) -> Result<i64, String> {
    let mut total: i64 = 0;
    let mut letter_count = 0usize;

    for c in raw.chars() {
        if is_bidi_control(c) || c == '׳' || c == '״' {
            continue;
        }
        match gematria_char_value(c) {
            Some(v) => {
                total = total
                    .checked_add(v)
                    .ok_or_else(|| "Gematria literal exceeds 64-bit signed integer range".to_string())?;
                letter_count += 1;
            }
            None => {
                return Err(format!(
                    "Invalid character '{c}' in Gematria literal '{raw}'; expected Hebrew letters U+05D0..U+05EA."
                ));
            }
        }
    }

    if letter_count == 0 {
        return Err("Empty Gematria literal contains no Hebrew numeral glyphs.".to_string());
    }

    Ok(total)
}

fn is_hebrew_letter(c: char) -> bool {
    ('\u{05D0}'..='\u{05EA}').contains(&c)
}

fn is_ident_start(c: char) -> bool {
    is_hebrew_letter(c) || c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_continue(c: char) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

fn keyword_or_ident(word: &str) -> TokenKind {
    match word {
        "פונקציה" => TokenKind::KwFunction,
        "משתנה" => TokenKind::KwVar,
        "קבוע" => TokenKind::KwConst,
        "החזר" => TokenKind::KwReturn,
        "אם" => TokenKind::KwIf,
        "אחרת" => TokenKind::KwElse,
        "כל_עוד" => TokenKind::KwWhile,
        "שבור" => TokenKind::KwBreak,
        "המשך" => TokenKind::KwContinue,
        "הדפס" => TokenKind::KwPrint,
        "כלול" => TokenKind::KwInclude,
        "מספר" => TokenKind::KwInt,
        "שבר" => TokenKind::KwFloat,
        "שקל" => TokenKind::KwShekel,
        "מחרוזת" => TokenKind::KwString,
        "בתים" => TokenKind::KwBytes,
        "בוליאני" => TokenKind::KwBool,
        "ריק" => TokenKind::KwVoid,
        "מבנה" => TokenKind::KwStruct,
        "מנה" => TokenKind::KwEnum,
        "התאם" => TokenKind::KwMatch,
        "תוצאה" => TokenKind::KwResult,
        "הצלחה" => TokenKind::KwOk,
        "שגיאה" => TokenKind::KwErr,
        "רשימה" => TokenKind::KwList,
        "מפה" => TokenKind::KwMap,
        "עבור" => TokenKind::KwFor,
        "בתוך" => TokenKind::KwIn,
        "בזמן_קומפילציה" => TokenKind::KwComptime,
        "נדר" => TokenKind::KwNeder,
        "מניין" => TokenKind::KwMinyan,
        "משימה" => TokenKind::KwTask,
        "אמת" => TokenKind::KwTrue,
        "שקר" => TokenKind::KwFalse,
        "אולי" => TokenKind::KwMaybe,
        "כשר" => TokenKind::KwKosher,
        "מחזר_כשר" => TokenKind::KwReuseKosher,
        "לנקות" => TokenKind::KwClean,
        "טרף_מצביע" => TokenKind::KwTreifPtr,
        "הכשר" => TokenKind::KwHechsher,
        "צדקה" => TokenKind::KwTzedakah,
        "שבת" => TokenKind::KwShabbat,
        _ => TokenKind::Ident(word.to_string()),
    }
}

struct Scanner {
    file_id: u32,
    chars: Vec<char>,
    pos: usize,
    line: usize,
    col: usize,
    tokens: Vec<Token>,
    errors: Vec<Diagnostic>,
}

impl Scanner {
    fn new_in_file(source: &str, file_id: u32) -> Self {
        Self {
            file_id,
            chars: source.chars().collect(),
            pos: 0,
            line: 1,
            col: 1,
            tokens: Vec::new(),
            errors: Vec::new(),
        }
    }

    fn span(&self, line: usize, col: usize, len: usize) -> Span {
        Span::new_in_file(self.file_id, line, col, len)
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.chars.len()
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_non_bidi_nth(&self, mut nth: usize) -> Option<char> {
        let mut idx = self.pos;
        while let Some(&c) = self.chars.get(idx) {
            if !is_bidi_control(c) {
                if nth == 0 {
                    return Some(c);
                }
                nth -= 1;
            }
            idx += 1;
        }
        None
    }

    #[allow(dead_code)]
    fn peek_non_bidi(&self) -> Option<char> {
        self.peek_non_bidi_nth(0)
    }

    fn advance(&mut self) -> Option<char> {
        let c = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        if c == '\n' {
            self.line += 1;
            self.col = 1;
        } else if !is_bidi_control(c) {
            self.col += 1;
        }
        Some(c)
    }

    fn skip_bidi(&mut self) {
        while let Some(c) = self.peek() {
            if is_bidi_control(c) {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn match_char(&mut self, expected: char) -> bool {
        self.skip_bidi();
        if self.peek() == Some(expected) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn lex_all(mut self) -> Result<Vec<Token>, Vec<Diagnostic>> {
        while !self.is_eof() {
            self.skip_bidi();
            let Some(c) = self.peek() else {
                break;
            };

            if c.is_whitespace() {
                self.advance();
                continue;
            }

            let start_line = self.line;
            let start_col = self.col;

            if c == '/' {
                self.advance();
                if self.match_char('/') {
                    while let Some(ch) = self.peek() {
                        if ch == '\n' {
                            break;
                        }
                        self.advance();
                    }
                    continue;
                } else if self.match_char('*') {
                    let mut closed = false;
                    while let Some(ch) = self.advance() {
                        if ch == '*' && self.match_char('/') {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        let sp = self.span(start_line, start_col, 2);
                        self.errors.push(Diagnostic::lexer_error(
                            "Unterminated block comment '/*'.",
                            sp,
                            "unclosed block comment",
                            "Section 2.2: All delimited comments MUST be terminated with '*/'.",
                        ));
                    }
                    continue;
                } else if self.match_char('=') {
                    let sp = self.span(start_line, start_col, 2);
                    self.tokens.push(Token {
                        kind: TokenKind::SlashEq,
                        span: sp,
                    });
                    continue;
                } else {
                    let sp = self.span(start_line, start_col, 1);
                    self.tokens.push(Token {
                        kind: TokenKind::Slash,
                        span: sp,
                    });
                    continue;
                }
            }

            if c == '#' {
                self.lex_directive(start_line, start_col);
                continue;
            }

            if c == '"' {
                self.lex_string(start_line, start_col);
                continue;
            }

            if c == '\'' {
                self.lex_gematria(start_line, start_col);
                continue;
            }

            if c.is_ascii_digit() {
                self.lex_number(start_line, start_col);
                continue;
            }

            if is_ident_start(c) {
                self.lex_ident(start_line, start_col);
                continue;
            }

            self.advance();
            let token_kind = match c {
                '(' => Some(TokenKind::LParen),
                ')' => Some(TokenKind::RParen),
                '{' => Some(TokenKind::LBrace),
                '}' => Some(TokenKind::RBrace),
                '[' => Some(TokenKind::LBracket),
                ']' => Some(TokenKind::RBracket),
                ',' => Some(TokenKind::Comma),
                ';' => Some(TokenKind::Semicolon),
                ':' => {
                    if self.match_char(':') {
                        Some(TokenKind::ColonColon)
                    } else {
                        Some(TokenKind::Colon)
                    }
                }
                '.' => {
                    if self.match_char('.') {
                        Some(TokenKind::DotDot)
                    } else {
                        Some(TokenKind::Dot)
                    }
                }
                '?' => Some(TokenKind::Question),
                '%' => Some(TokenKind::Percent),
                '^' => Some(TokenKind::Caret),
                '~' => Some(TokenKind::Tilde),
                '+' => {
                    if self.match_char('=') {
                        Some(TokenKind::PlusEq)
                    } else {
                        Some(TokenKind::Plus)
                    }
                }
                '-' => {
                    if self.match_char('>') {
                        Some(TokenKind::Arrow)
                    } else if self.match_char('=') {
                        Some(TokenKind::MinusEq)
                    } else {
                        Some(TokenKind::Minus)
                    }
                }
                '*' => {
                    if self.match_char('=') {
                        Some(TokenKind::StarEq)
                    } else {
                        Some(TokenKind::Star)
                    }
                }
                '=' => {
                    if self.match_char('=') {
                        Some(TokenKind::EqEq)
                    } else if self.match_char('>') {
                        Some(TokenKind::FatArrow)
                    } else {
                        Some(TokenKind::Eq)
                    }
                }
                '!' => {
                    if self.match_char('=') {
                        Some(TokenKind::BangEq)
                    } else {
                        Some(TokenKind::Bang)
                    }
                }
                '<' => {
                    if self.match_char('=') {
                        Some(TokenKind::LtEq)
                    } else if self.match_char('<') {
                        Some(TokenKind::Shl)
                    } else {
                        Some(TokenKind::Lt)
                    }
                }
                '>' => {
                    if self.match_char('=') {
                        Some(TokenKind::GtEq)
                    } else if self.match_char('>') {
                        Some(TokenKind::Shr)
                    } else {
                        Some(TokenKind::Gt)
                    }
                }
                '&' => {
                    if self.match_char('&') {
                        Some(TokenKind::AndAnd)
                    } else {
                        Some(TokenKind::Amp)
                    }
                }
                '|' => {
                    if self.match_char('|') {
                        Some(TokenKind::OrOr)
                    } else {
                        Some(TokenKind::Pipe)
                    }
                }
                _ => {
                    let sp = self.span(start_line, start_col, 1);
                    self.errors.push(Diagnostic::lexer_error(
                        format!("Unrecognized scalar character '{c}' (U+{:04X}).", c as u32),
                        sp,
                        "invalid character token",
                        "Section 2.2: Input stream contains a codepoint outside the lexical grammar.",
                    ));
                    None
                }
            };

            if let Some(kind) = token_kind {
                let len = self.col.saturating_sub(start_col).max(1);
                let sp = self.span(start_line, start_col, len);
                self.tokens.push(Token { kind, span: sp });
            }
        }

        let eof_span = self.span(self.line, self.col, 1);
        self.tokens.push(Token {
            kind: TokenKind::Eof,
            span: eof_span,
        });

        if self.errors.is_empty() {
            Ok(self.tokens)
        } else {
            Err(self.errors)
        }
    }

    fn lex_directive(&mut self, start_line: usize, start_col: usize) {
        self.advance(); // '#'
        self.skip_bidi();
        let mut name = String::new();
        while let Some(c) = self.peek() {
            if is_bidi_control(c) {
                self.pos += 1;
                continue;
            }
            if is_ident_continue(c) {
                name.push(c);
                self.advance();
            } else {
                break;
            }
        }
        let len = self.col.saturating_sub(start_col).max(1);
        let span = self.span(start_line, start_col, len);
        if name == "פלפול" {
            self.tokens.push(Token {
                kind: TokenKind::DirectivePilpul,
                span,
            });
        } else {
            self.errors.push(Diagnostic::lexer_error(
                format!("Unsupported preprocessor directive '#{name}'."),
                span,
                "unknown compiler directive",
                "Supported preprocessor directives: #פלפול.",
            ));
        }
    }

    fn lex_string(&mut self, start_line: usize, start_col: usize) {
        self.advance();
        let mut value = String::new();
        let mut closed = false;

        while let Some(c) = self.advance() {
            if is_bidi_control(c) {
                continue;
            }
            if c == '"' {
                closed = true;
                break;
            }
            if c == '\\' {
                match self.advance() {
                    Some('n') => value.push('\n'),
                    Some('r') => value.push('\r'),
                    Some('t') => value.push('\t'),
                    Some('\\') => value.push('\\'),
                    Some('"') => value.push('"'),
                    Some('0') => value.push('\0'),
                    Some(other) => {
                        let sp = self.span(self.line, self.col.saturating_sub(2).max(1), 2);
                        self.errors.push(Diagnostic::lexer_error(
                            format!("Unknown escape sequence '\\{other}' in string literal."),
                            sp,
                            "invalid escape sequence",
                            "Supported escape sequences: \\n, \\r, \\t, \\\\, \\\", \\0.",
                        ));
                    }
                    None => break,
                }
            } else {
                value.push(c);
            }
        }

        if !closed {
            let len = if self.line == start_line {
                self.col.saturating_sub(start_col).max(1)
            } else {
                1
            };
            let sp = self.span(start_line, start_col, len);
            self.errors.push(Diagnostic::lexer_error(
                format!("Unterminated string literal starting on line {start_line}."),
                sp,
                "expected closing '\"'",
                "Section 2.2: String literals MUST be terminated cleanly on source stream.",
            ));
            return;
        }

        let len = self.col.saturating_sub(start_col).max(1);
        let sp = self.span(start_line, start_col, len);
        self.tokens.push(Token {
            kind: TokenKind::StringLit(value),
            span: sp,
        });
    }

    fn lex_gematria(&mut self, start_line: usize, start_col: usize) {
        self.advance();
        let mut raw = String::new();
        let mut closed = false;

        while let Some(c) = self.peek() {
            if is_bidi_control(c) {
                self.pos += 1;
                continue;
            }
            if c == '\n' {
                break;
            }
            self.advance();
            if c == '\'' {
                closed = true;
                break;
            }
            raw.push(c);
        }

        let len = if self.line == start_line {
            self.col.saturating_sub(start_col).max(1)
        } else {
            1
        };
        let span = self.span(start_line, start_col, len);

        if !closed {
            self.errors.push(Diagnostic::lexer_error(
                format!("Unterminated Gematria literal starting on line {start_line}."),
                span,
                "expected closing '\''",
                "Section 2.2: Gematria literals MUST be closed with a single quotation mark.",
            ));
            return;
        }

        match eval_gematria(&raw) {
            Ok(value) => self.tokens.push(Token {
                kind: TokenKind::GematriaLit { raw, value },
                span,
            }),
            Err(msg) => self.errors.push(Diagnostic::lexer_error(
                msg,
                span,
                "invalid Gematria literal",
                "Section 2.2: Gematria literals MUST consist exclusively of Hebrew letters (U+05D0..U+05EA).",
            )),
        }
    }

    fn lex_number(&mut self, start_line: usize, start_col: usize) {
        let mut digits = String::new();
        let mut is_float = false;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                digits.push(c);
                self.advance();
            } else if c == '.'
                && !is_float
                && self
                    .peek_non_bidi_nth(1)
                    .map(|n| n.is_ascii_digit())
                    .unwrap_or(false)
            {
                is_float = true;
                digits.push('.');
                self.advance();
            } else {
                break;
            }
        }
        let len = self.col.saturating_sub(start_col).max(1);
        let span = self.span(start_line, start_col, len);
        if is_float {
            match digits.parse::<f64>() {
                Ok(v) if v.is_finite() => self.tokens.push(Token {
                    kind: TokenKind::FloatLit(digits),
                    span,
                }),
                _ => self.errors.push(Diagnostic::lexer_error(
                    format!("Invalid floating-point literal '{digits}'."),
                    span,
                    "invalid floating-point constant",
                    "Floating-point literals MUST represent finite IEEE 754 binary64 values.",
                )),
            }
        } else {
            match digits.parse::<i64>() {
                Ok(v) => self.tokens.push(Token {
                    kind: TokenKind::IntLit(v),
                    span,
                }),
                Err(_) => self.errors.push(Diagnostic::lexer_error(
                    format!("Integer literal '{digits}' exceeds 64-bit signed integer range."),
                    span,
                    "integer literal overflow",
                    "Integer literals MUST fit within 64-bit signed representation.",
                )),
            }
        }
    }

    fn lex_ident(&mut self, start_line: usize, start_col: usize) {
        let mut word = String::new();
        while let Some(c) = self.peek() {
            if is_bidi_control(c) {
                self.pos += 1;
                continue;
            }
            if is_ident_continue(c) {
                word.push(c);
                self.advance();
            } else {
                break;
            }
        }
        let len = self.col.saturating_sub(start_col).max(1);
        let span = self.span(start_line, start_col, len);
        self.tokens.push(Token {
            kind: keyword_or_ident(&word),
            span,
        });
    }
}

pub fn lex_with_file_id(source: &str, file_id: u32) -> Result<Vec<Token>, Vec<Diagnostic>> {
    Scanner::new_in_file(source, file_id).lex_all()
}

#[allow(dead_code)]
pub fn lex(source: &str) -> Result<Vec<Token>, Vec<Diagnostic>> {
    lex_with_file_id(source, 0)
}
