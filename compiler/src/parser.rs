use crate::ast::*;
use crate::diagnostics::{Diagnostic, Span};
use crate::lexer::{Token, TokenKind};

pub struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    errors: Vec<Diagnostic>,
    allow_struct_lit: bool,
    pending_gt: Option<Span>,
}

impl<'a> Parser<'a> {
    pub fn new(tokens: &'a [Token]) -> Self {
        Self {
            tokens,
            pos: 0,
            errors: Vec::new(),
            allow_struct_lit: true,
            pending_gt: None,
        }
    }

    pub fn parse_program(mut self) -> Result<Program, Vec<Diagnostic>> {
        let mut pilpul_enabled = false;
        let mut pilpul_span = None;
        let mut includes = Vec::new();
        let mut structs = Vec::new();
        let mut enums = Vec::new();
        let mut functions = Vec::new();

        while !self.is_eof() {
            match &self.peek().kind {
                TokenKind::DirectivePilpul => {
                    let tok = self.advance().clone();
                    pilpul_enabled = true;
                    if pilpul_span.is_none() {
                        pilpul_span = Some(tok.span);
                    }
                }
                TokenKind::KwInclude => {
                    if let Some(inc) = self.parse_include() {
                        includes.push(inc);
                    } else {
                        self.synchronize_top_level();
                    }
                }
                TokenKind::KwStruct => {
                    if let Some(st) = self.parse_struct() {
                        structs.push(st);
                    } else {
                        self.synchronize_top_level();
                    }
                }
                TokenKind::KwEnum => {
                    if let Some(en) = self.parse_enum() {
                        enums.push(en);
                    } else {
                        self.synchronize_top_level();
                    }
                }
                TokenKind::KwFunction => {
                    if let Some(func) = self.parse_function() {
                        functions.push(func);
                    } else {
                        self.synchronize_top_level();
                    }
                }
                _ => {
                    let tok = self.peek().clone();
                    self.errors.push(Diagnostic::syntax_error(
                        "Expected top-level directive (#פלפול), 'כלול', 'מבנה', 'מנה', or 'פונקציה' declaration.",
                        tok.span,
                        "unexpected top-level token",
                        "Section 2.2: Top-level declarations MUST appear inside a recognized module construct.",
                    ));
                    self.advance();
                    self.synchronize_top_level();
                }
            }
        }

        if self.errors.is_empty() {
            Ok(Program {
                pilpul_enabled,
                pilpul_span,
                includes,
                structs,
                enums,
                functions,
            })
        } else {
            Err(self.errors)
        }
    }

    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("lexer always emits Eof"))
    }

    fn peek_at(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.pos + offset)
    }

    fn prev_span(&self) -> Span {
        if self.pos > 0 {
            self.tokens[self.pos - 1].span
        } else {
            self.peek().span
        }
    }

    fn is_eof(&self) -> bool {
        matches!(self.peek().kind, TokenKind::Eof) && self.pending_gt.is_none()
    }

    fn advance(&mut self) -> &Token {
        self.pending_gt = None;
        if self.pos + 1 < self.tokens.len() && !matches!(self.peek().kind, TokenKind::Eof) {
            self.pos += 1;
            return &self.tokens[self.pos - 1];
        }
        self.peek()
    }

    fn check(&self, kind: &TokenKind) -> bool {
        if self.pending_gt.is_some() {
            return matches!(kind, TokenKind::Gt);
        }
        std::mem::discriminant(&self.peek().kind) == std::mem::discriminant(kind)
    }

    fn match_kind(&mut self, kind: &TokenKind) -> bool {
        if self.check(kind) {
            if self.pending_gt.take().is_some() {
                return true;
            }
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect_kind(&mut self, kind: &TokenKind, expected_desc: &str) -> Option<Token> {
        if matches!(kind, TokenKind::Gt) {
            return self.expect_type_gt();
        }
        if self.check(kind) {
            Some(self.advance().clone())
        } else {
            let span = self.peek().span;
            self.errors.push(Diagnostic::syntax_error(
                format!("Expected {expected_desc}."),
                span,
                format!("expected {expected_desc}"),
                "Section 2.2: Token sequence does not conform to grammar production.",
            ));
            None
        }
    }

    fn expect_type_gt(&mut self) -> Option<Token> {
        if let Some(sp) = self.pending_gt.take() {
            return Some(Token {
                kind: TokenKind::Gt,
                span: sp,
            });
        }
        match self.peek().kind {
            TokenKind::Gt => Some(self.advance().clone()),
            TokenKind::Shr => {
                let sp = self.peek().span;
                self.advance();
                self.pending_gt = Some(Span::new_in_file(sp.file_id, sp.line, sp.col + 1, 1));
                Some(Token {
                    kind: TokenKind::Gt,
                    span: Span::new_in_file(sp.file_id, sp.line, sp.col, 1),
                })
            }
            _ => {
                let span = self.peek().span;
                self.errors.push(Diagnostic::syntax_error(
                    "Expected '>' closing generic type parameter list.",
                    span,
                    "expected '>'",
                    "Section 2.2: Parameterized types MUST be closed with '>'.",
                ));
                None
            }
        }
    }

    fn expect_semicolon(&mut self) -> bool {
        if self.match_kind(&TokenKind::Semicolon) {
            true
        } else {
            let prev = self.prev_span();
            let caret_span = Span::new_in_file(prev.file_id, prev.line, prev.col + prev.len, 1);
            self.errors.push(Diagnostic::missing_semicolon(caret_span));
            false
        }
    }

    fn expect_ident(&mut self, what: &str) -> Option<(String, Span)> {
        if self.pending_gt.is_none() {
            if let TokenKind::Ident(name) = &self.peek().kind {
                let name = name.clone();
                let span = self.advance().span;
                return Some((name, span));
            }
        }
        let span = self.peek().span;
        self.errors.push(Diagnostic::syntax_error(
            format!("Expected {what} identifier."),
            span,
            format!("expected {what}"),
            "Section 2.2: Valid identifier required in this syntactic position.",
        ));
        None
    }

    fn synchronize_top_level(&mut self) {
        self.pending_gt = None;
        while !self.is_eof() {
            if matches!(
                self.peek().kind,
                TokenKind::DirectivePilpul
                    | TokenKind::KwInclude
                    | TokenKind::KwStruct
                    | TokenKind::KwEnum
                    | TokenKind::KwFunction
            ) {
                return;
            }
            if matches!(self.peek().kind, TokenKind::Semicolon | TokenKind::RBrace) {
                self.advance();
                return;
            }
            self.advance();
        }
    }

    fn synchronize_stmt(&mut self) {
        self.pending_gt = None;
        while !self.is_eof() {
            if matches!(self.peek().kind, TokenKind::Semicolon) {
                self.advance();
                return;
            }
            if matches!(self.peek().kind, TokenKind::RBrace) {
                return;
            }
            if matches!(
                self.peek().kind,
                TokenKind::KwFunction
                    | TokenKind::KwStruct
                    | TokenKind::KwEnum
                    | TokenKind::KwVar
                    | TokenKind::KwConst
                    | TokenKind::KwReturn
                    | TokenKind::KwIf
                    | TokenKind::KwWhile
                    | TokenKind::KwFor
                    | TokenKind::KwMatch
                    | TokenKind::KwNeder
                    | TokenKind::KwMinyan
                    | TokenKind::KwBreak
                    | TokenKind::KwContinue
                    | TokenKind::KwPrint
                    | TokenKind::KwClean
                    | TokenKind::KwShabbat
            ) {
                return;
            }
            self.advance();
        }
    }

    fn parse_include(&mut self) -> Option<IncludeDecl> {
        let start = self.advance().span;
        let (module, mod_span) = match &self.peek().kind {
            TokenKind::StringLit(s) => {
                let s = s.clone();
                let sp = self.advance().span;
                (s, sp)
            }
            TokenKind::Ident(s) => {
                let s = s.clone();
                let sp = self.advance().span;
                (s, sp)
            }
            _ => {
                let sp = self.peek().span;
                self.errors.push(Diagnostic::syntax_error(
                    "Expected module identifier or path string after 'כלול'.",
                    sp,
                    "expected module path",
                    "Example: כלול \"בית_כנסת\"; or כלול \"module.jpp\";.",
                ));
                return None;
            }
        };
        self.expect_semicolon();
        Some(IncludeDecl {
            module,
            span: start.merge(mod_span),
        })
    }

    fn parse_struct(&mut self) -> Option<StructDecl> {
        let start = self.advance().span;
        let (name, name_span) = self.expect_ident("struct name")?;
        self.expect_kind(&TokenKind::LBrace, "'{'")?;
        let mut fields = Vec::new();
        while !self.is_eof() && !self.check(&TokenKind::RBrace) {
            let (fname, fspan) = self.expect_ident("field name")?;
            self.expect_kind(&TokenKind::Colon, "':'")?;
            let fty = self.parse_type()?;
            let end_sp = self.prev_span();
            fields.push(StructField {
                name: fname,
                ty: fty,
                span: fspan.merge(end_sp),
            });
            if !self.match_kind(&TokenKind::Comma) && !self.match_kind(&TokenKind::Semicolon) {
                break;
            }
        }
        let close = self.expect_kind(&TokenKind::RBrace, "'}'")?;
        Some(StructDecl {
            name,
            name_span,
            fields,
            span: start.merge(close.span),
        })
    }

    fn parse_enum(&mut self) -> Option<EnumDecl> {
        let start = self.advance().span;
        let (name, name_span) = self.expect_ident("enum name")?;
        self.expect_kind(&TokenKind::LBrace, "'{'")?;
        let mut variants = Vec::new();
        while !self.is_eof() && !self.check(&TokenKind::RBrace) {
            let (vname, vspan) = self.expect_ident("variant name")?;
            let payload = if self.match_kind(&TokenKind::LParen) {
                let ty = self.parse_type()?;
                self.expect_kind(&TokenKind::RParen, "')'")?;
                Some(ty)
            } else {
                None
            };
            let end_sp = self.prev_span();
            variants.push(EnumVariant {
                name: vname,
                payload,
                span: vspan.merge(end_sp),
            });
            if !self.match_kind(&TokenKind::Comma) && !self.match_kind(&TokenKind::Semicolon) {
                break;
            }
        }
        let close = self.expect_kind(&TokenKind::RBrace, "'}'")?;
        Some(EnumDecl {
            name,
            name_span,
            variants,
            span: start.merge(close.span),
        })
    }

    fn parse_contract_clause(&mut self) -> Option<ContractClause> {
        let start = self.advance().span;
        self.expect_kind(&TokenKind::LParen, "'('")?;
        let cond = self.parse_expr()?;
        let message = if self.match_kind(&TokenKind::Comma) {
            match &self.peek().kind {
                TokenKind::StringLit(s) => {
                    let msg = s.clone();
                    self.advance();
                    Some(msg)
                }
                _ => {
                    let sp = self.peek().span;
                    self.errors.push(Diagnostic::syntax_error(
                        "Expected string literal message after ',' in נדר clause.",
                        sp,
                        "expected string literal",
                        "Section 2.2: Contract annotations require a diagnostic message string literal.",
                    ));
                    return None;
                }
            }
        } else {
            None
        };
        let close = self.expect_kind(&TokenKind::RParen, "')'")?;
        Some(ContractClause {
            cond,
            message,
            span: start.merge(close.span),
        })
    }

    fn parse_function(&mut self) -> Option<FunctionDecl> {
        let start = self.advance().span;
        let (name, name_span) = self.expect_ident("function name")?;
        self.expect_kind(&TokenKind::LParen, "'('")?;

        let mut params = Vec::new();
        if !self.check(&TokenKind::RParen) {
            loop {
                let (pname, pspan) = self.expect_ident("parameter name")?;
                self.expect_kind(&TokenKind::Colon, "':'")?;
                let pty = self.parse_type()?;
                let end_span = self.prev_span();
                params.push(Param {
                    name: pname,
                    ty: pty,
                    span: pspan.merge(end_span),
                });
                if !self.match_kind(&TokenKind::Comma) {
                    break;
                }
            }
        }
        self.expect_kind(&TokenKind::RParen, "')'")?;

        let return_type = if self.match_kind(&TokenKind::Arrow) {
            self.parse_type()?
        } else {
            TypeExpr::Void
        };

        let mut contracts = Vec::new();
        while self.check(&TokenKind::KwNeder) {
            contracts.push(self.parse_contract_clause()?);
        }

        let body = self.parse_block()?;
        let end_span = body.end_span;
        Some(FunctionDecl {
            name,
            name_span,
            params,
            return_type,
            contracts,
            body,
            span: start.merge(end_span),
        })
    }

    fn parse_type(&mut self) -> Option<TypeExpr> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::KwInt => {
                self.advance();
                Some(TypeExpr::Int)
            }
            TokenKind::KwFloat => {
                self.advance();
                Some(TypeExpr::Float)
            }
            TokenKind::KwShekel => {
                self.advance();
                Some(TypeExpr::Shekel)
            }
            TokenKind::KwString => {
                self.advance();
                Some(TypeExpr::String)
            }
            TokenKind::KwBytes => {
                self.advance();
                Some(TypeExpr::Bytes)
            }
            TokenKind::KwBool => {
                self.advance();
                Some(TypeExpr::Bool)
            }
            TokenKind::KwVoid => {
                self.advance();
                Some(TypeExpr::Void)
            }
            TokenKind::KwKosher => {
                self.advance();
                if self.match_kind(&TokenKind::Lt) {
                    let inner = self.parse_type()?;
                    self.expect_type_gt()?;
                    Some(TypeExpr::KosherBox(Box::new(inner)))
                } else if self.match_kind(&TokenKind::LBracket) {
                    let inner = self.parse_type()?;
                    self.expect_kind(&TokenKind::RBracket, "']'")?;
                    Some(TypeExpr::KosherBuffer(Box::new(inner)))
                } else {
                    let sp = self.peek().span;
                    self.errors.push(Diagnostic::syntax_error(
                        "Expected '<Type>' or '[Type]' after 'כשר' in type annotation.",
                        sp,
                        "expected '<Type>' or '[Type]'",
                        "Managed allocations MUST be typed as כשר<T> or כשר[T].",
                    ));
                    None
                }
            }
            TokenKind::KwTreifPtr => {
                self.advance();
                self.expect_kind(&TokenKind::Lt, "'<'")?;
                let inner = self.parse_type()?;
                self.expect_type_gt()?;
                Some(TypeExpr::TreifPtr(Box::new(inner)))
            }
            TokenKind::KwResult => {
                self.advance();
                self.expect_kind(&TokenKind::Lt, "'<'")?;
                let ok_ty = self.parse_type()?;
                self.expect_kind(&TokenKind::Comma, "','")?;
                let err_ty = self.parse_type()?;
                self.expect_type_gt()?;
                Some(TypeExpr::Result(Box::new(ok_ty), Box::new(err_ty)))
            }
            TokenKind::KwList => {
                self.advance();
                self.expect_kind(&TokenKind::Lt, "'<'")?;
                let inner = self.parse_type()?;
                self.expect_type_gt()?;
                Some(TypeExpr::List(Box::new(inner)))
            }
            TokenKind::KwMap => {
                self.advance();
                self.expect_kind(&TokenKind::Lt, "'<'")?;
                let k_ty = self.parse_type()?;
                self.expect_kind(&TokenKind::Comma, "','")?;
                let v_ty = self.parse_type()?;
                self.expect_type_gt()?;
                Some(TypeExpr::Map(Box::new(k_ty), Box::new(v_ty)))
            }
            TokenKind::Ident(name) => {
                self.advance();
                Some(TypeExpr::Named(name, tok.span))
            }
            _ => {
                self.errors.push(Diagnostic::syntax_error(
                    "Expected Jew++ type specification.",
                    tok.span,
                    "expected type identifier",
                    "Section 2.2: Valid types include מספר, שבר, שקל, מחרוזת, בתים, בוליאני, ריק, כשר, טרף_מצביע, תוצאה, רשימה, מפה.",
                ));
                None
            }
        }
    }

    fn parse_block(&mut self) -> Option<Block> {
        let open = self.expect_kind(&TokenKind::LBrace, "'{'")?;
        let mut stmts = Vec::new();

        while !self.is_eof() && !self.check(&TokenKind::RBrace) {
            if let Some(stmt) = self.parse_stmt() {
                stmts.push(stmt);
            } else {
                self.synchronize_stmt();
            }
        }

        let close = self.expect_kind(&TokenKind::RBrace, "'}'")?;
        Some(Block {
            stmts,
            span: open.span,
            end_span: close.span,
        })
    }

    fn looks_like_hechsher_stmt_block(&self) -> bool {
        if !matches!(self.peek_at(1).map(|t| &t.kind), Some(TokenKind::LBrace)) {
            return false;
        }
        let mut idx = self.pos + 2;
        let mut depth = 1usize;
        while let Some(t) = self.tokens.get(idx) {
            match t.kind {
                TokenKind::LBrace => depth += 1,
                TokenKind::RBrace => {
                    depth -= 1;
                    if depth == 0 {
                        return false;
                    }
                }
                TokenKind::Semicolon
                | TokenKind::KwVar
                | TokenKind::KwConst
                | TokenKind::KwReturn
                | TokenKind::KwIf
                | TokenKind::KwWhile
                | TokenKind::KwFor
                | TokenKind::KwClean => {
                    if depth == 1 {
                        return true;
                    }
                }
                TokenKind::Eof => return false,
                _ => {}
            }
            idx += 1;
        }
        false
    }

    fn parse_stmt(&mut self) -> Option<Stmt> {
        match self.peek().kind {
            TokenKind::KwVar => self.parse_var_decl(false),
            TokenKind::KwConst => self.parse_var_decl(true),
            TokenKind::KwIf => self.parse_if(),
            TokenKind::KwWhile => self.parse_while(),
            TokenKind::KwFor => self.parse_for(),
            TokenKind::KwMatch => self.parse_match(),
            TokenKind::KwNeder => self.parse_neder_stmt(),
            TokenKind::KwMinyan => self.parse_minyan(),
            TokenKind::KwHechsher if self.looks_like_hechsher_stmt_block() => {
                let start = self.advance().span;
                let body = self.parse_block()?;
                let end = body.end_span;
                Some(Stmt::HechsherBlock {
                    body,
                    span: start.merge(end),
                })
            }
            TokenKind::KwBreak => {
                let start = self.advance().span;
                self.expect_semicolon();
                Some(Stmt::Break { span: start })
            }
            TokenKind::KwContinue => {
                let start = self.advance().span;
                self.expect_semicolon();
                Some(Stmt::Continue { span: start })
            }
            TokenKind::KwReturn => self.parse_return(),
            TokenKind::KwPrint => self.parse_print(),
            TokenKind::KwClean => self.parse_clean(),
            TokenKind::KwShabbat => self.parse_shabbat(),
            TokenKind::LBrace => {
                let block = self.parse_block()?;
                Some(Stmt::Block(block))
            }
            _ => self.parse_assign_or_expr_stmt(),
        }
    }

    fn parse_var_decl(&mut self, is_const: bool) -> Option<Stmt> {
        let start = self.advance().span;
        let (name, name_span) = self.expect_ident("variable name")?;

        let ty = if self.match_kind(&TokenKind::Colon) {
            Some(self.parse_type()?)
        } else {
            None
        };

        let init = if self.match_kind(&TokenKind::Eq) {
            Some(self.parse_expr()?)
        } else {
            if is_const {
                self.errors.push(Diagnostic::syntax_error(
                    format!("Immutable קבוע binding '{name}' requires an initializer expression."),
                    name_span,
                    "missing '= <expr>' initializer",
                    "Section 2.2: Constant declarations MUST be initialized at point of declaration.",
                ));
                return None;
            }
            None
        };

        self.expect_semicolon();
        let end = self.prev_span();
        Some(Stmt::VarDecl {
            name,
            name_span,
            ty,
            init,
            is_const,
            span: start.merge(end),
        })
    }

    fn parse_expr_no_struct_lit(&mut self) -> Option<Expr> {
        let prev = self.allow_struct_lit;
        self.allow_struct_lit = false;
        let res = self.parse_expr();
        self.allow_struct_lit = prev;
        res
    }

    fn parse_if(&mut self) -> Option<Stmt> {
        let start = self.advance().span;
        let cond = self.parse_expr_no_struct_lit()?;
        let then_block = self.parse_block()?;
        let mut end = then_block.end_span;

        let else_branch = if self.match_kind(&TokenKind::KwElse) {
            if self.check(&TokenKind::KwIf) {
                let nested_if = self.parse_if()?;
                end = match &nested_if {
                    Stmt::If { span, .. } => *span,
                    _ => end,
                };
                Some(ElseBranch::If(Box::new(nested_if)))
            } else {
                let else_block = self.parse_block()?;
                end = else_block.end_span;
                Some(ElseBranch::Block(else_block))
            }
        } else {
            None
        };

        Some(Stmt::If {
            cond,
            then_block,
            else_branch,
            span: start.merge(end),
        })
    }

    fn parse_while(&mut self) -> Option<Stmt> {
        let start = self.advance().span;
        let cond = self.parse_expr_no_struct_lit()?;
        let body = self.parse_block()?;
        let end = body.end_span;
        Some(Stmt::While {
            cond,
            body,
            span: start.merge(end),
        })
    }

    fn parse_for(&mut self) -> Option<Stmt> {
        let start = self.advance().span;
        let (var_name, var_span) = self.expect_ident("loop variable")?;
        self.expect_kind(&TokenKind::KwIn, "'בתוך'")?;
        let iterable = self.parse_expr_no_struct_lit()?;
        let body = self.parse_block()?;
        let end = body.end_span;
        Some(Stmt::For {
            var_name,
            var_span,
            iterable,
            body,
            span: start.merge(end),
        })
    }

    fn parse_pattern(&mut self) -> Option<Pattern> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(ref s) if s == "_" => {
                self.advance();
                Some(Pattern::Wildcard(tok.span))
            }
            TokenKind::KwTrue => {
                self.advance();
                Some(Pattern::Bool(TriBoolLit::True, tok.span))
            }
            TokenKind::KwFalse => {
                self.advance();
                Some(Pattern::Bool(TriBoolLit::False, tok.span))
            }
            TokenKind::KwMaybe => {
                self.advance();
                Some(Pattern::Bool(TriBoolLit::Maybe, tok.span))
            }
            TokenKind::IntLit(v) => {
                self.advance();
                Some(Pattern::Int(v, tok.span))
            }
            TokenKind::GematriaLit { value, .. } => {
                self.advance();
                Some(Pattern::Int(value, tok.span))
            }
            TokenKind::Minus => {
                self.advance();
                let next = self.peek().clone();
                match next.kind {
                    TokenKind::IntLit(v) => {
                        self.advance();
                        Some(Pattern::Int(-v, tok.span.merge(next.span)))
                    }
                    _ => {
                        self.errors.push(Diagnostic::syntax_error(
                            "Expected integer literal after unary '-' in התאם pattern.",
                            next.span,
                            "expected integer",
                            "Negative pattern literals must be numeric.",
                        ));
                        None
                    }
                }
            }
            TokenKind::StringLit(s) => {
                self.advance();
                Some(Pattern::Str(s, tok.span))
            }
            TokenKind::KwOk => {
                self.advance();
                let binding = self.parse_optional_pattern_binding()?;
                let end = self.prev_span();
                Some(Pattern::ResultOk {
                    binding,
                    span: tok.span.merge(end),
                })
            }
            TokenKind::KwErr => {
                self.advance();
                let binding = self.parse_optional_pattern_binding()?;
                let end = self.prev_span();
                Some(Pattern::ResultErr {
                    binding,
                    span: tok.span.merge(end),
                })
            }
            TokenKind::Ident(first) => {
                self.advance();
                let (enum_name, variant) = if self.match_kind(&TokenKind::ColonColon) {
                    let (var_name, _) = self.expect_ident("enum variant")?;
                    (Some(first), var_name)
                } else {
                    (None, first)
                };
                let binding = if self.check(&TokenKind::LParen) {
                    self.parse_optional_pattern_binding()?
                } else {
                    None
                };
                let end = self.prev_span();
                Some(Pattern::EnumVariant {
                    enum_name,
                    variant,
                    binding,
                    span: tok.span.merge(end),
                })
            }
            _ => {
                self.errors.push(Diagnostic::syntax_error(
                    "Invalid pattern in התאם arm.",
                    tok.span,
                    "invalid pattern",
                    "Section 2.2: Pattern arms must match literals, Result variants, or Enum variants.",
                ));
                None
            }
        }
    }

    fn parse_optional_pattern_binding(&mut self) -> Option<Option<String>> {
        self.expect_kind(&TokenKind::LParen, "'('")?;
        let binding = if self.check(&TokenKind::RParen) {
            None
        } else {
            let (name, _) = self.expect_ident("pattern binding")?;
            if name == "_" {
                None
            } else {
                Some(name)
            }
        };
        self.expect_kind(&TokenKind::RParen, "')'")?;
        Some(binding)
    }

    fn parse_match(&mut self) -> Option<Stmt> {
        let start = self.advance().span;
        let scrutinee = self.parse_expr_no_struct_lit()?;
        self.expect_kind(&TokenKind::LBrace, "'{'")?;
        let mut arms = Vec::new();
        while !self.is_eof() && !self.check(&TokenKind::RBrace) {
            let pat = self.parse_pattern()?;
            let pat_span = match &pat {
                Pattern::Wildcard(s)
                | Pattern::Bool(_, s)
                | Pattern::Int(_, s)
                | Pattern::Str(_, s)
                | Pattern::ResultOk { span: s, .. }
                | Pattern::ResultErr { span: s, .. }
                | Pattern::EnumVariant { span: s, .. } => *s,
            };
            self.expect_kind(&TokenKind::FatArrow, "'=>'")?;
            let body = if self.check(&TokenKind::LBrace) {
                self.parse_block()?
            } else {
                let s = self.parse_stmt()?;
                let end_sp = self.prev_span();
                Block {
                    stmts: vec![s],
                    span: pat_span,
                    end_span: end_sp,
                }
            };
            let arm_end = body.end_span;
            arms.push(MatchArm {
                pattern: pat,
                body,
                span: pat_span.merge(arm_end),
            });
            let _ = self.match_kind(&TokenKind::Comma);
        }
        let close = self.expect_kind(&TokenKind::RBrace, "'}'")?;
        Some(Stmt::Match {
            scrutinee,
            arms,
            span: start.merge(close.span),
        })
    }

    fn parse_neder_stmt(&mut self) -> Option<Stmt> {
        let clause = self.parse_contract_clause()?;
        self.expect_semicolon();
        let end = self.prev_span();
        Some(Stmt::Neder {
            cond: clause.cond,
            message: clause.message,
            span: clause.span.merge(end),
        })
    }

    fn parse_minyan(&mut self) -> Option<Stmt> {
        let start = self.advance().span;
        self.expect_kind(&TokenKind::LBrace, "'{'")?;
        let mut tasks = Vec::new();
        while !self.is_eof() && !self.check(&TokenKind::RBrace) {
            if self.match_kind(&TokenKind::KwTask) || self.check(&TokenKind::LBrace) {
                tasks.push(self.parse_block()?);
            } else {
                let sp = self.peek().span;
                self.errors.push(Diagnostic::syntax_error(
                    "Expected 'משימה { ... }' task block inside מניין.",
                    sp,
                    "expected 'משימה' or '{'",
                    "Section 2.4: מניין blocks MUST contain task blocks.",
                ));
                self.advance();
                return None;
            }
        }
        let close = self.expect_kind(&TokenKind::RBrace, "'}'")?;
        Some(Stmt::Minyan {
            tasks,
            span: start.merge(close.span),
        })
    }

    fn parse_return(&mut self) -> Option<Stmt> {
        let start = self.advance().span;
        let value = if self.check(&TokenKind::Semicolon) {
            None
        } else {
            Some(self.parse_expr()?)
        };
        self.expect_semicolon();
        let end = self.prev_span();
        Some(Stmt::Return {
            value,
            span: start.merge(end),
        })
    }

    fn parse_print(&mut self) -> Option<Stmt> {
        let start = self.advance().span;
        self.expect_kind(&TokenKind::LParen, "'('")?;
        let mut args = Vec::new();
        if !self.check(&TokenKind::RParen) {
            loop {
                args.push(self.parse_expr()?);
                if !self.match_kind(&TokenKind::Comma) {
                    break;
                }
            }
        }
        self.expect_kind(&TokenKind::RParen, "')'")?;
        self.expect_semicolon();
        let end = self.prev_span();
        Some(Stmt::Print {
            args,
            span: start.merge(end),
        })
    }

    fn parse_clean(&mut self) -> Option<Stmt> {
        let start = self.advance().span;
        let has_parens = self.match_kind(&TokenKind::LParen);
        let (var_name, var_span) = self.expect_ident("variable to release")?;
        if has_parens {
            self.expect_kind(&TokenKind::RParen, "')'")?;
        }
        self.expect_semicolon();
        let end = self.prev_span();
        Some(Stmt::Clean {
            var_name,
            var_span,
            span: start.merge(end),
        })
    }

    fn parse_shabbat(&mut self) -> Option<Stmt> {
        let start = self.advance().span;
        self.expect_kind(&TokenKind::LParen, "'('")?;
        let duration_ms = self.parse_expr()?;
        self.expect_kind(&TokenKind::RParen, "')'")?;
        self.expect_semicolon();
        let end = self.prev_span();
        Some(Stmt::Shabbat {
            duration_ms,
            span: start.merge(end),
        })
    }

    fn parse_assign_or_expr_stmt(&mut self) -> Option<Stmt> {
        let expr = self.parse_expr()?;
        let assign_op = match self.peek().kind {
            TokenKind::Eq => Some(AssignOp::Assign),
            TokenKind::PlusEq => Some(AssignOp::AddAssign),
            TokenKind::MinusEq => Some(AssignOp::SubAssign),
            TokenKind::StarEq => Some(AssignOp::MulAssign),
            TokenKind::SlashEq => Some(AssignOp::DivAssign),
            _ => None,
        };

        if let Some(op) = assign_op {
            self.advance();
            let target = match expr_to_lvalue(expr) {
                Ok(lv) => lv,
                Err(span) => {
                    self.errors.push(Diagnostic::syntax_error(
                        "Invalid left-hand assignment target.",
                        span,
                        "non-assignable expression",
                        "Assignment requires an identifier, index, field, or dereference target.",
                    ));
                    return None;
                }
            };
            let value = self.parse_expr()?;
            self.expect_semicolon();
            let end = self.prev_span();
            let start = lvalue_span(&target);
            Some(Stmt::Assign {
                target,
                op,
                value,
                span: start.merge(end),
            })
        } else {
            self.expect_semicolon();
            let end = self.prev_span();
            let span = expr.span.merge(end);
            Some(Stmt::ExprStmt { expr, span })
        }
    }

    // Precedence climbing
    fn parse_expr(&mut self) -> Option<Expr> {
        self.parse_range()
    }

    fn parse_range(&mut self) -> Option<Expr> {
        let left = self.parse_or()?;
        if self.match_kind(&TokenKind::DotDot) {
            let right = self.parse_or()?;
            let span = left.span.merge(right.span);
            Some(Expr {
                kind: ExprKind::Range {
                    start: Box::new(left),
                    end: Box::new(right),
                },
                span,
            })
        } else {
            Some(left)
        }
    }

    fn parse_or(&mut self) -> Option<Expr> {
        let mut left = self.parse_and()?;
        while self.match_kind(&TokenKind::OrOr) {
            let right = self.parse_and()?;
            let span = left.span.merge(right.span);
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::Or,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Some(left)
    }

    fn parse_and(&mut self) -> Option<Expr> {
        let mut left = self.parse_bit_or()?;
        while self.match_kind(&TokenKind::AndAnd) {
            let right = self.parse_bit_or()?;
            let span = left.span.merge(right.span);
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::And,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Some(left)
    }

    fn parse_bit_or(&mut self) -> Option<Expr> {
        let mut left = self.parse_bit_xor()?;
        while self.match_kind(&TokenKind::Pipe) {
            let right = self.parse_bit_xor()?;
            let span = left.span.merge(right.span);
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::BitOr,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Some(left)
    }

    fn parse_bit_xor(&mut self) -> Option<Expr> {
        let mut left = self.parse_bit_and()?;
        while self.match_kind(&TokenKind::Caret) {
            let right = self.parse_bit_and()?;
            let span = left.span.merge(right.span);
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::BitXor,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Some(left)
    }

    fn parse_bit_and(&mut self) -> Option<Expr> {
        let mut left = self.parse_equality()?;
        while self.match_kind(&TokenKind::Amp) {
            let right = self.parse_equality()?;
            let span = left.span.merge(right.span);
            left = Expr {
                kind: ExprKind::Binary {
                    op: BinOp::BitAnd,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Some(left)
    }

    fn parse_equality(&mut self) -> Option<Expr> {
        let mut left = self.parse_comparison()?;
        loop {
            let op = if self.match_kind(&TokenKind::EqEq) {
                BinOp::Eq
            } else if self.match_kind(&TokenKind::BangEq) {
                BinOp::Neq
            } else {
                break;
            };
            let right = self.parse_comparison()?;
            let span = left.span.merge(right.span);
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Some(left)
    }

    fn parse_comparison(&mut self) -> Option<Expr> {
        let mut left = self.parse_shift()?;
        loop {
            let op = if self.match_kind(&TokenKind::Lt) {
                BinOp::Lt
            } else if self.match_kind(&TokenKind::LtEq) {
                BinOp::Le
            } else if self.match_kind(&TokenKind::Gt) {
                BinOp::Gt
            } else if self.match_kind(&TokenKind::GtEq) {
                BinOp::Ge
            } else {
                break;
            };
            let right = self.parse_shift()?;
            let span = left.span.merge(right.span);
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Some(left)
    }

    fn parse_shift(&mut self) -> Option<Expr> {
        let mut left = self.parse_term()?;
        loop {
            let op = if self.match_kind(&TokenKind::Shl) {
                BinOp::Shl
            } else if self.match_kind(&TokenKind::Shr) {
                BinOp::Shr
            } else {
                break;
            };
            let right = self.parse_term()?;
            let span = left.span.merge(right.span);
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Some(left)
    }

    fn parse_term(&mut self) -> Option<Expr> {
        let mut left = self.parse_factor()?;
        loop {
            let op = if self.match_kind(&TokenKind::Plus) {
                BinOp::Add
            } else if self.match_kind(&TokenKind::Minus) {
                BinOp::Sub
            } else {
                break;
            };
            let right = self.parse_factor()?;
            let span = left.span.merge(right.span);
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Some(left)
    }

    fn parse_factor(&mut self) -> Option<Expr> {
        let mut left = self.parse_unary()?;
        loop {
            let op = if self.match_kind(&TokenKind::Star) {
                BinOp::Mul
            } else if self.match_kind(&TokenKind::Slash) {
                BinOp::Div
            } else if self.match_kind(&TokenKind::Percent) {
                BinOp::Mod
            } else {
                break;
            };
            let right = self.parse_unary()?;
            let span = left.span.merge(right.span);
            left = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span,
            };
        }
        Some(left)
    }

    fn parse_unary(&mut self) -> Option<Expr> {
        let start = self.peek().span;
        if self.match_kind(&TokenKind::Minus) {
            let operand = self.parse_unary()?;
            let span = start.merge(operand.span);
            return Some(Expr {
                kind: ExprKind::Unary {
                    op: UnaryOp::Neg,
                    operand: Box::new(operand),
                },
                span,
            });
        }
        if self.match_kind(&TokenKind::Bang) {
            let operand = self.parse_unary()?;
            let span = start.merge(operand.span);
            return Some(Expr {
                kind: ExprKind::Unary {
                    op: UnaryOp::Not,
                    operand: Box::new(operand),
                },
                span,
            });
        }
        if self.match_kind(&TokenKind::Tilde) {
            let operand = self.parse_unary()?;
            let span = start.merge(operand.span);
            return Some(Expr {
                kind: ExprKind::Unary {
                    op: UnaryOp::BitNot,
                    operand: Box::new(operand),
                },
                span,
            });
        }
        if self.match_kind(&TokenKind::Star) {
            let operand = self.parse_unary()?;
            let span = start.merge(operand.span);
            return Some(Expr {
                kind: ExprKind::Unary {
                    op: UnaryOp::Deref,
                    operand: Box::new(operand),
                },
                span,
            });
        }
        if self.match_kind(&TokenKind::Amp) {
            let operand = self.parse_unary()?;
            let span = start.merge(operand.span);
            return Some(Expr {
                kind: ExprKind::Unary {
                    op: UnaryOp::AddrOf,
                    operand: Box::new(operand),
                },
                span,
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Option<Expr> {
        let mut expr = self.parse_primary()?;
        loop {
            if self.match_kind(&TokenKind::LBracket) {
                let prev = self.allow_struct_lit;
                self.allow_struct_lit = true;
                let index = self.parse_expr()?;
                self.allow_struct_lit = prev;
                let close = self.expect_kind(&TokenKind::RBracket, "']'")?;
                let span = expr.span.merge(close.span);
                expr = Expr {
                    kind: ExprKind::Index {
                        target: Box::new(expr),
                        index: Box::new(index),
                    },
                    span,
                };
            } else if self.match_kind(&TokenKind::Dot) {
                let (field, fspan) = self.expect_ident("field name")?;
                let span = expr.span.merge(fspan);
                expr = Expr {
                    kind: ExprKind::FieldAccess {
                        target: Box::new(expr),
                        field,
                        field_span: fspan,
                    },
                    span,
                };
            } else if let Some(q) = self.check(&TokenKind::Question).then(|| self.advance().clone())
            {
                let span = expr.span.merge(q.span);
                expr = Expr {
                    kind: ExprKind::TryPropagate {
                        expr: Box::new(expr),
                    },
                    span,
                };
            } else {
                break;
            }
        }
        Some(expr)
    }

    fn looks_like_struct_lit(&self) -> bool {
        if !self.allow_struct_lit || !self.check(&TokenKind::LBrace) {
            return false;
        }
        matches!(self.peek_at(1).map(|t| &t.kind), Some(TokenKind::RBrace))
            || (matches!(self.peek_at(1).map(|t| &t.kind), Some(TokenKind::Ident(_)))
                && matches!(self.peek_at(2).map(|t| &t.kind), Some(TokenKind::Colon)))
    }

    fn parse_kosher_alloc_expr(&mut self, is_reuse: bool, start_span: Span) -> Option<Expr> {
        if self.match_kind(&TokenKind::Lt) {
            let ty = self.parse_type()?;
            self.expect_type_gt()?;
            self.expect_kind(&TokenKind::LParen, "'('")?;
            let value = self.parse_expr()?;
            let close = self.expect_kind(&TokenKind::RParen, "')'")?;
            let kind = if is_reuse {
                ExprKind::ReuseKosherBoxAlloc {
                    elem_type: Some(ty),
                    value: Box::new(value),
                }
            } else {
                ExprKind::KosherBoxAlloc {
                    elem_type: Some(ty),
                    value: Box::new(value),
                }
            };
            Some(Expr {
                kind,
                span: start_span.merge(close.span),
            })
        } else if self.match_kind(&TokenKind::LBracket) {
            let ty = self.parse_type()?;
            let (size, close_span) = if self.match_kind(&TokenKind::Semicolon) {
                let sz = self.parse_expr()?;
                let c = self.expect_kind(&TokenKind::RBracket, "']'")?;
                (sz, c.span)
            } else {
                self.expect_kind(&TokenKind::RBracket, "']'")?;
                self.expect_kind(&TokenKind::LParen, "'('")?;
                let sz = self.parse_expr()?;
                let c = self.expect_kind(&TokenKind::RParen, "')'")?;
                (sz, c.span)
            };
            let kind = if is_reuse {
                ExprKind::ReuseKosherBufferAlloc {
                    elem_type: ty,
                    size: Box::new(size),
                }
            } else {
                ExprKind::KosherBufferAlloc {
                    elem_type: ty,
                    size: Box::new(size),
                }
            };
            Some(Expr {
                kind,
                span: start_span.merge(close_span),
            })
        } else {
            self.expect_kind(&TokenKind::LParen, "'('")?;
            let value = self.parse_expr()?;
            let close = self.expect_kind(&TokenKind::RParen, "')'")?;
            let kind = if is_reuse {
                ExprKind::ReuseKosherBoxAlloc {
                    elem_type: None,
                    value: Box::new(value),
                }
            } else {
                ExprKind::KosherBoxAlloc {
                    elem_type: None,
                    value: Box::new(value),
                }
            };
            Some(Expr {
                kind,
                span: start_span.merge(close.span),
            })
        }
    }

    fn parse_primary(&mut self) -> Option<Expr> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::IntLit(v) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::IntLit(v),
                    span: tok.span,
                })
            }
            TokenKind::FloatLit(s) => {
                self.advance();
                let v = s.parse::<f64>().unwrap_or(0.0);
                Some(Expr {
                    kind: ExprKind::FloatLit(v),
                    span: tok.span,
                })
            }
            TokenKind::GematriaLit { raw, value } => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::GematriaLit { raw, value },
                    span: tok.span,
                })
            }
            TokenKind::StringLit(s) => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::StringLit(s),
                    span: tok.span,
                })
            }
            TokenKind::KwTrue => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::BoolLit(TriBoolLit::True),
                    span: tok.span,
                })
            }
            TokenKind::KwFalse => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::BoolLit(TriBoolLit::False),
                    span: tok.span,
                })
            }
            TokenKind::KwMaybe => {
                self.advance();
                Some(Expr {
                    kind: ExprKind::BoolLit(TriBoolLit::Maybe),
                    span: tok.span,
                })
            }
            TokenKind::LBracket => {
                self.advance();
                let prev = self.allow_struct_lit;
                self.allow_struct_lit = true;
                let mut elements = Vec::new();
                if !self.check(&TokenKind::RBracket) {
                    loop {
                        elements.push(self.parse_expr()?);
                        if !self.match_kind(&TokenKind::Comma) {
                            break;
                        }
                        if self.check(&TokenKind::RBracket) {
                            break;
                        }
                    }
                }
                self.allow_struct_lit = prev;
                let close = self.expect_kind(&TokenKind::RBracket, "']'")?;
                Some(Expr {
                    kind: ExprKind::ListLit { elements },
                    span: tok.span.merge(close.span),
                })
            }
            TokenKind::KwList => {
                self.advance();
                self.expect_kind(&TokenKind::Lt, "'<'")?;
                let elem_type = self.parse_type()?;
                self.expect_type_gt()?;
                self.expect_kind(&TokenKind::LParen, "'('")?;
                let close = self.expect_kind(&TokenKind::RParen, "')'")?;
                Some(Expr {
                    kind: ExprKind::ListNew { elem_type },
                    span: tok.span.merge(close.span),
                })
            }
            TokenKind::KwMap => {
                self.advance();
                self.expect_kind(&TokenKind::Lt, "'<'")?;
                let key_type = self.parse_type()?;
                self.expect_kind(&TokenKind::Comma, "','")?;
                let val_type = self.parse_type()?;
                self.expect_type_gt()?;
                self.expect_kind(&TokenKind::LParen, "'('")?;
                let close = self.expect_kind(&TokenKind::RParen, "')'")?;
                Some(Expr {
                    kind: ExprKind::MapNew { key_type, val_type },
                    span: tok.span.merge(close.span),
                })
            }
            TokenKind::KwOk => {
                self.advance();
                self.expect_kind(&TokenKind::LParen, "'('")?;
                let value = self.parse_expr()?;
                let close = self.expect_kind(&TokenKind::RParen, "')'")?;
                Some(Expr {
                    kind: ExprKind::ResultOk {
                        value: Box::new(value),
                    },
                    span: tok.span.merge(close.span),
                })
            }
            TokenKind::KwErr => {
                self.advance();
                self.expect_kind(&TokenKind::LParen, "'('")?;
                let error = self.parse_expr()?;
                let close = self.expect_kind(&TokenKind::RParen, "')'")?;
                Some(Expr {
                    kind: ExprKind::ResultErr {
                        error: Box::new(error),
                    },
                    span: tok.span.merge(close.span),
                })
            }
            TokenKind::KwComptime => {
                self.advance();
                let (expr, close_span) = if self.match_kind(&TokenKind::LBrace) {
                    let prev = self.allow_struct_lit;
                    self.allow_struct_lit = true;
                    let e = self.parse_expr()?;
                    self.allow_struct_lit = prev;
                    let c = self.expect_kind(&TokenKind::RBrace, "'}'")?;
                    (e, c.span)
                } else {
                    self.expect_kind(&TokenKind::LParen, "'(' or '{'")?;
                    let prev = self.allow_struct_lit;
                    self.allow_struct_lit = true;
                    let e = self.parse_expr()?;
                    self.allow_struct_lit = prev;
                    let c = self.expect_kind(&TokenKind::RParen, "')'")?;
                    (e, c.span)
                };
                Some(Expr {
                    kind: ExprKind::Comptime {
                        expr: Box::new(expr),
                    },
                    span: tok.span.merge(close_span),
                })
            }
            TokenKind::Ident(name) => {
                self.advance();
                if self.match_kind(&TokenKind::ColonColon) {
                    let (variant, mut end_sp) = self.expect_ident("enum variant")?;
                    let payload = if self.match_kind(&TokenKind::LParen) {
                        let p = self.parse_expr()?;
                        let close = self.expect_kind(&TokenKind::RParen, "')'")?;
                        end_sp = close.span;
                        Some(Box::new(p))
                    } else {
                        None
                    };
                    Some(Expr {
                        kind: ExprKind::EnumInit {
                            enum_name: name,
                            variant,
                            payload,
                        },
                        span: tok.span.merge(end_sp),
                    })
                } else if self.match_kind(&TokenKind::LParen) {
                    let prev = self.allow_struct_lit;
                    self.allow_struct_lit = true;
                    let mut args = Vec::new();
                    if !self.check(&TokenKind::RParen) {
                        loop {
                            args.push(self.parse_expr()?);
                            if !self.match_kind(&TokenKind::Comma) {
                                break;
                            }
                        }
                    }
                    self.allow_struct_lit = prev;
                    let close = self.expect_kind(&TokenKind::RParen, "')'")?;
                    Some(Expr {
                        kind: ExprKind::Call {
                            callee: name,
                            callee_span: tok.span,
                            args,
                        },
                        span: tok.span.merge(close.span),
                    })
                } else if self.looks_like_struct_lit() {
                    self.advance();
                    let mut fields = Vec::new();
                    while !self.is_eof() && !self.check(&TokenKind::RBrace) {
                        let (fname, fspan) = self.expect_ident("field name")?;
                        self.expect_kind(&TokenKind::Colon, "':'")?;
                        let val = self.parse_expr()?;
                        fields.push((fname, fspan, val));
                        if !self.match_kind(&TokenKind::Comma) {
                            break;
                        }
                    }
                    let close = self.expect_kind(&TokenKind::RBrace, "'}'")?;
                    Some(Expr {
                        kind: ExprKind::StructInit { name, fields },
                        span: tok.span.merge(close.span),
                    })
                } else {
                    Some(Expr {
                        kind: ExprKind::Ident(name),
                        span: tok.span,
                    })
                }
            }
            TokenKind::KwKosher => {
                self.advance();
                self.parse_kosher_alloc_expr(false, tok.span)
            }
            TokenKind::KwReuseKosher => {
                self.advance();
                self.parse_kosher_alloc_expr(true, tok.span)
            }
            TokenKind::KwTreifPtr => {
                self.advance();
                let elem_type = if self.match_kind(&TokenKind::Lt) {
                    let ty = self.parse_type()?;
                    self.expect_type_gt()?;
                    Some(ty)
                } else {
                    None
                };
                self.expect_kind(&TokenKind::LParen, "'('")?;
                let arg = self.parse_expr()?;
                let close = self.expect_kind(&TokenKind::RParen, "')'")?;
                Some(Expr {
                    kind: ExprKind::TreifPtrMake {
                        elem_type,
                        arg: Box::new(arg),
                    },
                    span: tok.span.merge(close.span),
                })
            }
            TokenKind::KwHechsher => {
                self.advance();
                let (expr, close_span) = if self.match_kind(&TokenKind::LBrace) {
                    let e = self.parse_expr()?;
                    let c = self.expect_kind(&TokenKind::RBrace, "'}'")?;
                    (e, c.span)
                } else {
                    self.expect_kind(&TokenKind::LParen, "'(' or '{'")?;
                    let e = self.parse_expr()?;
                    let c = self.expect_kind(&TokenKind::RParen, "')'")?;
                    (e, c.span)
                };
                Some(Expr {
                    kind: ExprKind::HechsherCast {
                        expr: Box::new(expr),
                    },
                    span: tok.span.merge(close_span),
                })
            }
            TokenKind::KwTzedakah => {
                self.advance();
                self.expect_kind(&TokenKind::LParen, "'('")?;
                let arg = self.parse_expr()?;
                let close = self.expect_kind(&TokenKind::RParen, "')'")?;
                Some(Expr {
                    kind: ExprKind::Tzedakah { arg: Box::new(arg) },
                    span: tok.span.merge(close.span),
                })
            }
            TokenKind::KwShekel | TokenKind::KwInt | TokenKind::KwFloat => {
                let target = match tok.kind {
                    TokenKind::KwShekel => TypeExpr::Shekel,
                    TokenKind::KwFloat => TypeExpr::Float,
                    _ => TypeExpr::Int,
                };
                self.advance();
                self.expect_kind(&TokenKind::LParen, "'('")?;
                let expr = self.parse_expr()?;
                let close = self.expect_kind(&TokenKind::RParen, "')'")?;
                Some(Expr {
                    kind: ExprKind::TypeCast {
                        target,
                        expr: Box::new(expr),
                    },
                    span: tok.span.merge(close.span),
                })
            }
            TokenKind::LParen => {
                self.advance();
                let prev = self.allow_struct_lit;
                self.allow_struct_lit = true;
                let inner = self.parse_expr()?;
                self.allow_struct_lit = prev;
                let close = self.expect_kind(&TokenKind::RParen, "')'")?;
                Some(Expr {
                    kind: inner.kind,
                    span: tok.span.merge(close.span),
                })
            }
            _ => {
                self.errors.push(Diagnostic::syntax_error(
                    "Expected expression.",
                    tok.span,
                    "unexpected token in expression",
                    "Section 2.2: Token does not begin a valid primary expression.",
                ));
                self.advance();
                None
            }
        }
    }
}

fn lvalue_span(lv: &LValue) -> Span {
    match lv {
        LValue::Ident { span, .. }
        | LValue::Index { span, .. }
        | LValue::Field { span, .. }
        | LValue::Deref { span, .. } => *span,
    }
}

fn expr_to_lvalue(expr: Expr) -> Result<LValue, Span> {
    let span = expr.span;
    match expr.kind {
        ExprKind::Ident(name) => Ok(LValue::Ident { name, span }),
        ExprKind::Index { target, index } => match target.kind {
            ExprKind::Ident(name) => Ok(LValue::Index {
                name,
                name_span: target.span,
                index: *index,
                span,
            }),
            _ => Err(span),
        },
        ExprKind::FieldAccess {
            target,
            field,
            field_span,
        } => match target.kind {
            ExprKind::Ident(name) => Ok(LValue::Field {
                target: name,
                target_span: target.span,
                field,
                field_span,
                span,
            }),
            _ => Err(span),
        },
        ExprKind::Unary {
            op: UnaryOp::Deref,
            operand,
        } => match operand.kind {
            ExprKind::Ident(name) => Ok(LValue::Deref {
                name,
                name_span: operand.span,
                span,
            }),
            _ => Err(span),
        },
        _ => Err(span),
    }
}
