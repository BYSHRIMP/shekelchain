use std::collections::{HashMap, HashSet};

use crate::ast::*;
use crate::diagnostics::{Diagnostic, Span};

const MAX_REUSE_CYCLES: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    Int,
    Float,
    Shekel,
    String,
    Bytes,
    Bool,
    Void,
    UntypedInt,
    KosherBox(Box<Type>),
    KosherBuffer(Box<Type>),
    TreifPtr(Box<Type>),
    Result(Box<Type>, Box<Type>),
    ResultOkOnly(Box<Type>),
    ResultErrOnly(Box<Type>),
    List(Box<Type>),
    EmptyList,
    Map(Box<Type>, Box<Type>),
    Range,
    Struct(String),
    Enum(String),
    Error,
}

impl Type {
    pub fn display_hebrew(&self) -> String {
        match self {
            Type::Int | Type::UntypedInt => "מספר".to_string(),
            Type::Float => "שבר".to_string(),
            Type::Shekel => "שקל".to_string(),
            Type::String => "מחרוזת".to_string(),
            Type::Bytes => "בתים".to_string(),
            Type::Bool => "בוליאני".to_string(),
            Type::Void => "ריק".to_string(),
            Type::KosherBox(inner) => format!("כשר<{}>", inner.display_hebrew()),
            Type::KosherBuffer(inner) => format!("כשר[{}]", inner.display_hebrew()),
            Type::TreifPtr(inner) => format!("טרף_מצביע<{}>", inner.display_hebrew()),
            Type::Result(ok, err) => {
                format!("תוצאה<{}, {}>", ok.display_hebrew(), err.display_hebrew())
            }
            Type::ResultOkOnly(ok) => format!("תוצאה<{}, _>", ok.display_hebrew()),
            Type::ResultErrOnly(err) => format!("תוצאה<_, {}>", err.display_hebrew()),
            Type::List(inner) => format!("רשימה<{}>", inner.display_hebrew()),
            Type::EmptyList => "רשימה<_>".to_string(),
            Type::Map(k, v) => format!("מפה<{}, {}>", k.display_hebrew(), v.display_hebrew()),
            Type::Range => "טווח".to_string(),
            Type::Struct(name) | Type::Enum(name) => name.clone(),
            Type::Error => "<error>".to_string(),
        }
    }

    pub fn is_numeric(&self) -> bool {
        matches!(self, Type::Int | Type::Float | Type::Shekel | Type::UntypedInt)
    }

    pub fn is_integer(&self) -> bool {
        matches!(self, Type::Int | Type::UntypedInt)
    }

    pub fn is_kosher_managed(&self) -> bool {
        matches!(self, Type::KosherBox(_) | Type::KosherBuffer(_))
    }

    pub fn is_hashable_map_key(&self) -> bool {
        matches!(
            self,
            Type::Int | Type::UntypedInt | Type::Shekel | Type::String | Type::Bool | Type::Error
        )
    }

    pub fn resolve_default(&self) -> Type {
        match self {
            Type::UntypedInt => Type::Int,
            Type::EmptyList => Type::List(Box::new(Type::Int)),
            Type::ResultOkOnly(ok) => {
                Type::Result(Box::new(ok.resolve_default()), Box::new(Type::String))
            }
            Type::ResultErrOnly(err) => {
                Type::Result(Box::new(Type::Int), Box::new(err.resolve_default()))
            }
            Type::KosherBox(inner) => Type::KosherBox(Box::new(inner.resolve_default())),
            Type::KosherBuffer(inner) => Type::KosherBuffer(Box::new(inner.resolve_default())),
            Type::TreifPtr(inner) => Type::TreifPtr(Box::new(inner.resolve_default())),
            Type::Result(ok, err) => Type::Result(
                Box::new(ok.resolve_default()),
                Box::new(err.resolve_default()),
            ),
            Type::List(inner) => Type::List(Box::new(inner.resolve_default())),
            Type::Map(k, v) => {
                Type::Map(Box::new(k.resolve_default()), Box::new(v.resolve_default()))
            }
            other => other.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct StructInfo {
    pub fields: Vec<(String, Type)>,
    pub field_map: HashMap<String, Type>,
    #[allow(dead_code)]
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct EnumInfo {
    pub variants: Vec<(String, Option<Type>)>,
    pub variant_map: HashMap<String, Option<Type>>,
    #[allow(dead_code)]
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum ComptimeVal {
    Int(i64),
    Float(f64),
    Bool(TriBoolLit),
    Str(String),
}

#[derive(Debug, Clone, Copy, Default)]
struct Purity {
    has_kosher: bool,
    has_treif: bool,
}

impl Purity {
    fn combine(self, other: Purity) -> Purity {
        Purity {
            has_kosher: self.has_kosher || other.has_kosher,
            has_treif: self.has_treif || other.has_treif,
        }
    }

    fn is_mixed(self) -> bool {
        self.has_kosher && self.has_treif
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KosherAllocState {
    Alive { alloc_span: Span },
    Cleaned { clean_span: Span },
    MaybeCleaned { alloc_span: Span, clean_span: Span },
}

pub type PoolKey = (String, usize);

#[derive(Debug, Clone)]
struct VarInfo {
    ty: Type,
    is_const: bool,
    initialized: bool,
    kosher_state: Option<KosherAllocState>,
    pool_key: Option<PoolKey>,
    remaining_reuses: u32,
    is_treif_ptr: bool,
    decl_span: Span,
    reported_leak: bool,
}

#[derive(Debug, Clone, Default)]
struct Scope {
    vars: HashMap<String, VarInfo>,
    order: Vec<String>,
}

#[derive(Debug, Clone)]
struct FunctionSig {
    param_names: Vec<String>,
    params: Vec<Type>,
    return_type: Type,
    contracts: Vec<ContractClause>,
    span: Span,
}

pub type SpanKey = (u32, usize, usize, usize);

#[derive(Debug, Clone)]
pub struct SemanticInfo {
    pub var_types: HashMap<SpanKey, Type>,
    pub fn_sigs: HashMap<String, (Vec<Type>, Type)>,
    pub structs: HashMap<String, StructInfo>,
    pub enums: HashMap<String, EnumInfo>,
    pub comptime_values: HashMap<SpanKey, ComptimeVal>,
}

pub fn span_key(span: Span) -> SpanKey {
    (span.file_id, span.line, span.col, span.len)
}

pub fn resolve_type_with_defs(
    t: &TypeExpr,
    structs: &HashMap<String, StructInfo>,
    enums: &HashMap<String, EnumInfo>,
) -> Type {
    match t {
        TypeExpr::Int => Type::Int,
        TypeExpr::Float => Type::Float,
        TypeExpr::Shekel => Type::Shekel,
        TypeExpr::String => Type::String,
        TypeExpr::Bytes => Type::Bytes,
        TypeExpr::Bool => Type::Bool,
        TypeExpr::Void => Type::Void,
        TypeExpr::KosherBox(inner) => {
            Type::KosherBox(Box::new(resolve_type_with_defs(inner, structs, enums)))
        }
        TypeExpr::KosherBuffer(inner) => {
            Type::KosherBuffer(Box::new(resolve_type_with_defs(inner, structs, enums)))
        }
        TypeExpr::TreifPtr(inner) => {
            Type::TreifPtr(Box::new(resolve_type_with_defs(inner, structs, enums)))
        }
        TypeExpr::Result(ok, err) => Type::Result(
            Box::new(resolve_type_with_defs(ok, structs, enums)),
            Box::new(resolve_type_with_defs(err, structs, enums)),
        ),
        TypeExpr::List(inner) => {
            Type::List(Box::new(resolve_type_with_defs(inner, structs, enums)))
        }
        TypeExpr::Map(k, v) => Type::Map(
            Box::new(resolve_type_with_defs(k, structs, enums)),
            Box::new(resolve_type_with_defs(v, structs, enums)),
        ),
        TypeExpr::Named(name, _) => {
            if structs.contains_key(name) {
                Type::Struct(name.clone())
            } else if enums.contains_key(name) {
                Type::Enum(name.clone())
            } else {
                Type::Error
            }
        }
    }
}

fn types_compatible(expected: &Type, actual: &Type) -> bool {
    if *expected == Type::Error || *actual == Type::Error {
        return true;
    }
    match (expected, actual) {
        (Type::Int, Type::Int)
        | (Type::Int, Type::UntypedInt)
        | (Type::Float, Type::Float)
        | (Type::Shekel, Type::Shekel)
        | (Type::Shekel, Type::UntypedInt)
        | (Type::UntypedInt, Type::Int)
        | (Type::UntypedInt, Type::Shekel)
        | (Type::UntypedInt, Type::UntypedInt)
        | (Type::String, Type::String)
        | (Type::Bytes, Type::Bytes)
        | (Type::Bool, Type::Bool)
        | (Type::Void, Type::Void)
        | (Type::Range, Type::Range) => true,
        (Type::KosherBox(e), Type::KosherBox(a)) => types_compatible(e, a),
        (Type::KosherBuffer(e), Type::KosherBuffer(a)) => types_compatible(e, a),
        (Type::TreifPtr(e), Type::TreifPtr(a)) => types_compatible(e, a),
        (Type::List(e), Type::List(a)) => types_compatible(e, a),
        (Type::List(_), Type::EmptyList) | (Type::EmptyList, Type::List(_)) => true,
        (Type::EmptyList, Type::EmptyList) => true,
        (Type::Map(ek, ev), Type::Map(ak, av)) => {
            types_compatible(ek, ak) && types_compatible(ev, av)
        }
        (Type::Result(eo, ee), Type::Result(ao, ae)) => {
            types_compatible(eo, ao) && types_compatible(ee, ae)
        }
        (Type::Result(eo, _), Type::ResultOkOnly(ao)) => types_compatible(eo, ao),
        (Type::Result(_, ee), Type::ResultErrOnly(ae)) => types_compatible(ee, ae),
        (Type::ResultOkOnly(eo), Type::Result(ao, _)) => types_compatible(eo, ao),
        (Type::ResultErrOnly(ee), Type::Result(_, ae)) => types_compatible(ee, ae),
        (Type::Struct(a), Type::Struct(b)) => a == b,
        (Type::Enum(a), Type::Enum(b)) => a == b,
        _ => false,
    }
}

fn arithmetic_compatible(a: &Type, b: &Type) -> bool {
    if *a == Type::Error || *b == Type::Error {
        return true;
    }
    match (a, b) {
        (Type::Float, Type::Float) => true,
        (Type::Float, _) | (_, Type::Float) => false,
        _ => types_compatible(a, b),
    }
}

fn pool_size_class(requested: i64) -> usize {
    let req = if requested > 0 { requested as usize } else { 0 };
    let cap = req.max(16);
    let mut pow2 = 16usize;
    while pow2 < cap && pow2 <= (1usize << 28) {
        pow2 <<= 1;
    }
    if pow2 < cap {
        cap
    } else {
        pow2
    }
}

#[derive(Debug, Clone)]
enum ConstEval {
    Int(i64),
    Float(f64),
    Bool(TriBoolLit),
    Str(String),
}

fn const_eval(expr: &Expr, bindings: &HashMap<String, ConstEval>) -> Option<ConstEval> {
    match &expr.kind {
        ExprKind::IntLit(v) | ExprKind::GematriaLit { value: v, .. } => Some(ConstEval::Int(*v)),
        ExprKind::FloatLit(f) => Some(ConstEval::Float(*f)),
        ExprKind::StringLit(s) => Some(ConstEval::Str(s.clone())),
        ExprKind::BoolLit(b) => Some(ConstEval::Bool(*b)),
        ExprKind::Ident(name) => bindings.get(name).cloned(),
        ExprKind::TypeCast { target, expr: inner } => match (target, const_eval(inner, bindings)?) {
            (TypeExpr::Int | TypeExpr::Shekel, ConstEval::Int(v)) => Some(ConstEval::Int(v)),
            (TypeExpr::Float, ConstEval::Int(v)) => Some(ConstEval::Float(v as f64)),
            (TypeExpr::Float, ConstEval::Float(f)) => Some(ConstEval::Float(f)),
            (TypeExpr::Int | TypeExpr::Shekel, ConstEval::Float(f)) => {
                Some(ConstEval::Int(f as i64))
            }
            _ => None,
        },
        ExprKind::Unary { op, operand } => match (op, const_eval(operand, bindings)?) {
            (UnaryOp::Neg, ConstEval::Int(v)) => v.checked_neg().map(ConstEval::Int),
            (UnaryOp::Neg, ConstEval::Float(f)) => Some(ConstEval::Float(-f)),
            (UnaryOp::BitNot, ConstEval::Int(v)) => Some(ConstEval::Int(!v)),
            (UnaryOp::Not, ConstEval::Bool(TriBoolLit::True)) => {
                Some(ConstEval::Bool(TriBoolLit::False))
            }
            (UnaryOp::Not, ConstEval::Bool(TriBoolLit::False)) => {
                Some(ConstEval::Bool(TriBoolLit::True))
            }
            (UnaryOp::Not, ConstEval::Bool(TriBoolLit::Maybe)) => {
                Some(ConstEval::Bool(TriBoolLit::Maybe))
            }
            _ => None,
        },
        ExprKind::Binary { op, left, right } => {
            let l = const_eval(left, bindings)?;
            let r = const_eval(right, bindings)?;
            match (op, l, r) {
                (BinOp::Add, ConstEval::Int(a), ConstEval::Int(b)) => {
                    a.checked_add(b).map(ConstEval::Int)
                }
                (BinOp::Sub, ConstEval::Int(a), ConstEval::Int(b)) => {
                    a.checked_sub(b).map(ConstEval::Int)
                }
                (BinOp::Mul, ConstEval::Int(a), ConstEval::Int(b)) => {
                    a.checked_mul(b).map(ConstEval::Int)
                }
                (BinOp::Div, ConstEval::Int(a), ConstEval::Int(b)) if b != 0 => {
                    a.checked_div(b).map(ConstEval::Int)
                }
                (BinOp::Mod, ConstEval::Int(a), ConstEval::Int(b)) if b != 0 => {
                    a.checked_rem(b).map(ConstEval::Int)
                }
                (BinOp::BitAnd, ConstEval::Int(a), ConstEval::Int(b)) => Some(ConstEval::Int(a & b)),
                (BinOp::BitOr, ConstEval::Int(a), ConstEval::Int(b)) => Some(ConstEval::Int(a | b)),
                (BinOp::BitXor, ConstEval::Int(a), ConstEval::Int(b)) => Some(ConstEval::Int(a ^ b)),
                (BinOp::Shl, ConstEval::Int(a), ConstEval::Int(b)) if (0..64).contains(&b) => {
                    Some(ConstEval::Int(a.wrapping_shl(b as u32)))
                }
                (BinOp::Shr, ConstEval::Int(a), ConstEval::Int(b)) if (0..64).contains(&b) => {
                    Some(ConstEval::Int(a.wrapping_shr(b as u32)))
                }
                (BinOp::Eq, ConstEval::Int(a), ConstEval::Int(b)) => {
                    Some(ConstEval::Bool(bool_lit(a == b)))
                }
                (BinOp::Neq, ConstEval::Int(a), ConstEval::Int(b)) => {
                    Some(ConstEval::Bool(bool_lit(a != b)))
                }
                (BinOp::Lt, ConstEval::Int(a), ConstEval::Int(b)) => {
                    Some(ConstEval::Bool(bool_lit(a < b)))
                }
                (BinOp::Le, ConstEval::Int(a), ConstEval::Int(b)) => {
                    Some(ConstEval::Bool(bool_lit(a <= b)))
                }
                (BinOp::Gt, ConstEval::Int(a), ConstEval::Int(b)) => {
                    Some(ConstEval::Bool(bool_lit(a > b)))
                }
                (BinOp::Ge, ConstEval::Int(a), ConstEval::Int(b)) => {
                    Some(ConstEval::Bool(bool_lit(a >= b)))
                }
                (BinOp::Lt, ConstEval::Float(a), ConstEval::Float(b)) => {
                    Some(ConstEval::Bool(bool_lit(a < b)))
                }
                (BinOp::Le, ConstEval::Float(a), ConstEval::Float(b)) => {
                    Some(ConstEval::Bool(bool_lit(a <= b)))
                }
                (BinOp::Gt, ConstEval::Float(a), ConstEval::Float(b)) => {
                    Some(ConstEval::Bool(bool_lit(a > b)))
                }
                (BinOp::Ge, ConstEval::Float(a), ConstEval::Float(b)) => {
                    Some(ConstEval::Bool(bool_lit(a >= b)))
                }
                (BinOp::And, ConstEval::Bool(TriBoolLit::False), _)
                | (BinOp::And, _, ConstEval::Bool(TriBoolLit::False)) => {
                    Some(ConstEval::Bool(TriBoolLit::False))
                }
                (
                    BinOp::And,
                    ConstEval::Bool(TriBoolLit::True),
                    ConstEval::Bool(TriBoolLit::True),
                ) => Some(ConstEval::Bool(TriBoolLit::True)),
                (BinOp::Or, ConstEval::Bool(TriBoolLit::True), _)
                | (BinOp::Or, _, ConstEval::Bool(TriBoolLit::True)) => {
                    Some(ConstEval::Bool(TriBoolLit::True))
                }
                (
                    BinOp::Or,
                    ConstEval::Bool(TriBoolLit::False),
                    ConstEval::Bool(TriBoolLit::False),
                ) => Some(ConstEval::Bool(TriBoolLit::False)),
                (BinOp::Eq, ConstEval::Str(a), ConstEval::Str(b)) => {
                    Some(ConstEval::Bool(bool_lit(a == b)))
                }
                (BinOp::Neq, ConstEval::Str(a), ConstEval::Str(b)) => {
                    Some(ConstEval::Bool(bool_lit(a != b)))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn bool_lit(b: bool) -> TriBoolLit {
    if b {
        TriBoolLit::True
    } else {
        TriBoolLit::False
    }
}

fn const_eval_bool(expr: &Expr, bindings: &HashMap<String, ConstEval>) -> Option<bool> {
    match const_eval(expr, bindings) {
        Some(ConstEval::Bool(TriBoolLit::True)) => Some(true),
        Some(ConstEval::Bool(TriBoolLit::False)) => Some(false),
        _ => None,
    }
}

type AllocMeta = Option<(PoolKey, u32)>;

struct Analyzer {
    structs: HashMap<String, StructInfo>,
    enums: HashMap<String, EnumInfo>,
    functions: HashMap<String, FunctionSig>,
    scopes: Vec<Scope>,
    loop_scope_starts: Vec<usize>,
    local_pool: HashMap<PoolKey, Vec<u32>>,
    current_return: Type,
    inside_hechsher: bool,
    branch_depth: usize,
    var_types: HashMap<SpanKey, Type>,
    comptime_values: HashMap<SpanKey, ComptimeVal>,
    errors: Vec<Diagnostic>,
    fn_error_ranges: Vec<(std::ops::Range<usize>, String)>,
}

impl Analyzer {
    fn new() -> Self {
        Self {
            structs: HashMap::new(),
            enums: HashMap::new(),
            functions: HashMap::new(),
            scopes: Vec::new(),
            loop_scope_starts: Vec::new(),
            local_pool: HashMap::new(),
            current_return: Type::Void,
            inside_hechsher: false,
            branch_depth: 0,
            var_types: HashMap::new(),
            comptime_values: HashMap::new(),
            errors: Vec::new(),
            fn_error_ranges: Vec::new(),
        }
    }

    fn resolve_type(&mut self, te: &TypeExpr) -> Type {
        match te {
            TypeExpr::Named(name, span) => {
                if self.structs.contains_key(name) {
                    Type::Struct(name.clone())
                } else if self.enums.contains_key(name) {
                    Type::Enum(name.clone())
                } else {
                    self.errors.push(Diagnostic::semantic_error(
                        format!("Undefined type identifier '{name}'."),
                        *span,
                        "unknown type",
                        "Types MUST be declared prior to or within the translation unit.",
                    ));
                    Type::Error
                }
            }
            TypeExpr::KosherBox(inner) => Type::KosherBox(Box::new(self.resolve_type(inner))),
            TypeExpr::KosherBuffer(inner) => {
                Type::KosherBuffer(Box::new(self.resolve_type(inner)))
            }
            TypeExpr::TreifPtr(inner) => Type::TreifPtr(Box::new(self.resolve_type(inner))),
            TypeExpr::Result(ok, err) => Type::Result(
                Box::new(self.resolve_type(ok)),
                Box::new(self.resolve_type(err)),
            ),
            TypeExpr::List(inner) => Type::List(Box::new(self.resolve_type(inner))),
            TypeExpr::Map(k, v) => {
                let kt = self.resolve_type(k);
                if !kt.is_hashable_map_key() {
                    self.errors.push(Diagnostic::type_error(
                        format!(
                            "Map key type '{}' does not implement deterministic hashing.",
                            kt.display_hebrew()
                        ),
                        Span::new(1, 1, 1),
                        "non-hashable map key",
                        "Supported map keys: מספר, שקל, מחרוזת, בוליאני.",
                    ));
                }
                let vt = self.resolve_type(v);
                Type::Map(Box::new(kt), Box::new(vt))
            }
            _ => resolve_type_with_defs(te, &self.structs, &self.enums),
        }
    }

    fn push_scope(&mut self) {
        self.scopes.push(Scope::default());
    }

    fn pop_scope(&mut self, scope_end: Span) {
        if let Some(scope) = self.scopes.pop() {
            for name in &scope.order {
                if let Some(info) = scope.vars.get(name) {
                    if !info.reported_leak {
                        match info.kosher_state {
                            Some(KosherAllocState::Alive { alloc_span })
                            | Some(KosherAllocState::MaybeCleaned { alloc_span, .. }) => {
                                self.errors.push(Diagnostic::memory_leak(
                                    name,
                                    scope_end,
                                    alloc_span,
                                ));
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    fn check_all_leaks_on_return(&mut self, return_span: Span) {
        for scope in &mut self.scopes {
            for name in &scope.order {
                if let Some(info) = scope.vars.get_mut(name) {
                    if !info.reported_leak {
                        match info.kosher_state {
                            Some(KosherAllocState::Alive { alloc_span })
                            | Some(KosherAllocState::MaybeCleaned { alloc_span, .. }) => {
                                self.errors.push(Diagnostic::memory_leak(
                                    name,
                                    return_span,
                                    alloc_span,
                                ));
                                info.reported_leak = true;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }

    fn check_leaks_on_loop_jump(&mut self, jump_span: Span) {
        if let Some(&loop_start) = self.loop_scope_starts.last() {
            if let Some(loop_scopes) = self.scopes.get_mut(loop_start..) {
                for scope in loop_scopes {
                    for name in &scope.order {
                        if let Some(info) = scope.vars.get_mut(name) {
                            if !info.reported_leak {
                                match info.kosher_state {
                                    Some(KosherAllocState::Alive { alloc_span })
                                    | Some(KosherAllocState::MaybeCleaned { alloc_span, .. }) => {
                                        self.errors.push(Diagnostic::memory_leak(
                                            name,
                                            jump_span,
                                            alloc_span,
                                        ));
                                        info.reported_leak = true;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn lookup_var(&self, name: &str) -> Option<&VarInfo> {
        for scope in self.scopes.iter().rev() {
            if let Some(info) = scope.vars.get(name) {
                return Some(info);
            }
        }
        None
    }

    fn lookup_var_with_depth(&self, name: &str) -> Option<(usize, &VarInfo)> {
        for (idx, scope) in self.scopes.iter().enumerate().rev() {
            if let Some(info) = scope.vars.get(name) {
                return Some((idx, info));
            }
        }
        None
    }

    fn lookup_var_mut(&mut self, name: &str) -> Option<&mut VarInfo> {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(info) = scope.vars.get_mut(name) {
                return Some(info);
            }
        }
        None
    }

    fn insert_var(&mut self, name: String, info: VarInfo) {
        let scope = self.scopes.last_mut().expect("active lexical scope");
        if scope.vars.contains_key(&name) {
            self.errors.push(Diagnostic::semantic_error(
                format!("Duplicate binding '{name}' in lexical scope."),
                info.decl_span,
                "redeclared identifier",
                "Identifiers within the same lexical block MUST be distinct.",
            ));
            return;
        }
        scope.order.push(name.clone());
        scope.vars.insert(name, info);
    }

    fn analyze_program(&mut self, program: &Program) {
        for inc in &program.includes {
            if inc.module != "בית_כנסת"
                && inc.module != "beit_knesset"
                && !inc.module.ends_with(".jpp")
            {
                self.errors.push(Diagnostic::semantic_error(
                    format!("Unknown module '{}' in כלול directive.", inc.module),
                    inc.span,
                    "unresolved module import",
                    "Specify either \"בית_כנסת\" or a valid relative '.jpp' source file.",
                ));
            }
        }

        for st in &program.structs {
            if self.structs.contains_key(&st.name) || self.enums.contains_key(&st.name) {
                self.errors.push(Diagnostic::semantic_error(
                    format!("Duplicate nominal type definition '{}'.", st.name),
                    st.name_span,
                    "duplicate type identifier",
                    "Type names MUST be globally unique across included modules.",
                ));
                continue;
            }
            self.structs.insert(
                st.name.clone(),
                StructInfo {
                    fields: Vec::new(),
                    field_map: HashMap::new(),
                    span: st.name_span,
                },
            );
        }

        for en in &program.enums {
            if self.structs.contains_key(&en.name) || self.enums.contains_key(&en.name) {
                self.errors.push(Diagnostic::semantic_error(
                    format!("Duplicate nominal type definition '{}'.", en.name),
                    en.name_span,
                    "duplicate type identifier",
                    "Type names MUST be globally unique across included modules.",
                ));
                continue;
            }
            self.enums.insert(
                en.name.clone(),
                EnumInfo {
                    variants: Vec::new(),
                    variant_map: HashMap::new(),
                    span: en.name_span,
                },
            );
        }

        for st in &program.structs {
            let mut fields = Vec::new();
            let mut field_map = HashMap::new();
            for f in &st.fields {
                if field_map.contains_key(&f.name) {
                    self.errors.push(Diagnostic::semantic_error(
                        format!("Duplicate field '{}' in struct '{}'.", f.name, st.name),
                        f.span,
                        "duplicate field identifier",
                        "Struct fields MUST have unique identifiers.",
                    ));
                    continue;
                }
                let ty = self.resolve_type(&f.ty);
                field_map.insert(f.name.clone(), ty.clone());
                fields.push((f.name.clone(), ty));
            }
            if let Some(info) = self.structs.get_mut(&st.name) {
                info.fields = fields;
                info.field_map = field_map;
            }
        }

        for en in &program.enums {
            let mut variants = Vec::new();
            let mut variant_map = HashMap::new();
            for v in &en.variants {
                if variant_map.contains_key(&v.name) {
                    self.errors.push(Diagnostic::semantic_error(
                        format!("Duplicate variant '{}' in enum '{}'.", v.name, en.name),
                        v.span,
                        "duplicate variant identifier",
                        "Enum variants MUST have unique identifiers.",
                    ));
                    continue;
                }
                let payload_ty = v.payload.as_ref().map(|p| self.resolve_type(p));
                variant_map.insert(v.name.clone(), payload_ty.clone());
                variants.push((v.name.clone(), payload_ty));
            }
            if let Some(info) = self.enums.get_mut(&en.name) {
                info.variants = variants;
                info.variant_map = variant_map;
            }
        }

        for func in &program.functions {
            if let Some(prev) = self.functions.get(&func.name) {
                let err_idx = self.errors.len();
                self.errors.push(Diagnostic::semantic_error(
                    format!(
                        "Duplicate function declaration '{}' (previously defined on line {}).",
                        func.name, prev.span.line
                    ),
                    func.name_span,
                    "duplicate function symbol",
                    "Function symbols MUST be unique within the linked program.",
                ));
                self.fn_error_ranges
                    .push((err_idx..(err_idx + 1), func.name.clone()));
                continue;
            }
            let param_names = func.params.iter().map(|p| p.name.clone()).collect();
            let params = func.params.iter().map(|p| self.resolve_type(&p.ty)).collect();
            let return_type = self.resolve_type(&func.return_type);
            self.functions.insert(
                func.name.clone(),
                FunctionSig {
                    param_names,
                    params,
                    return_type,
                    contracts: func.contracts.clone(),
                    span: func.name_span,
                },
            );
        }

        let has_entry =
            self.functions.contains_key("ראשי") || self.functions.contains_key("main");
        let has_tests = self.functions.keys().any(|k| k.starts_with("בדיקה_"));
        if !has_entry && !has_tests {
            let fallback_span = program
                .functions
                .first()
                .map(|f| f.span)
                .unwrap_or_else(|| Span::new(1, 1, 1));
            self.errors.push(Diagnostic::semantic_error(
                "Program lacks mandatory entry point function 'ראשי' (or 'main').",
                fallback_span,
                "missing entry point",
                "Executable targets MUST define 'פונקציה ראשי() -> מספר'.",
            ));
        }

        for func in &program.functions {
            let start = self.errors.len();
            self.analyze_function(func);
            let end = self.errors.len();
            if end > start {
                self.fn_error_ranges.push((start..end, func.name.clone()));
            }
        }
    }

    fn analyze_function(&mut self, func: &FunctionDecl) {
        self.local_pool.clear();
        let ret_ty = self.resolve_type(&func.return_type);
        self.current_return = ret_ty;
        self.push_scope();
        for p in &func.params {
            let ty = self.resolve_type(&p.ty);
            self.var_types.insert(span_key(p.span), ty.clone());
            self.insert_var(
                p.name.clone(),
                VarInfo {
                    ty,
                    is_const: false,
                    initialized: true,
                    kosher_state: None,
                    pool_key: None,
                    remaining_reuses: 0,
                    is_treif_ptr: matches!(p.ty, TypeExpr::TreifPtr(_)),
                    decl_span: p.span,
                    reported_leak: false,
                },
            );
        }

        for contract in &func.contracts {
            let (cty, purity) = self.analyze_expr(&contract.cond);
            self.check_purity(purity, contract.span, "נדר contract");
            if cty != Type::Bool && cty != Type::Error {
                self.errors.push(Diagnostic::type_mismatch(
                    "בוליאני",
                    &cty.display_hebrew(),
                    contract.cond.span,
                    "נדר precondition",
                ));
            }
            if const_eval_bool(&contract.cond, &HashMap::new()) == Some(false) {
                self.errors.push(Diagnostic::contract_violation(
                    format!(
                        "Precondition נדר on function '{}' evaluates statically to false.",
                        func.name
                    ),
                    contract.span,
                    "unsatisfiable contract",
                ));
            }
        }

        self.analyze_block(&func.body, false);
        self.pop_scope(func.body.end_span);
        self.local_pool.clear();
    }

    fn analyze_block(&mut self, block: &Block, create_scope: bool) {
        if create_scope {
            self.push_scope();
        }
        for stmt in &block.stmts {
            self.analyze_stmt(stmt);
        }
        if create_scope {
            self.pop_scope(block.end_span);
        }
    }

    fn analyze_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::VarDecl {
                name,
                name_span,
                ty,
                init,
                is_const,
                span,
            } => {
                let declared_ty = ty.as_ref().map(|t| self.resolve_type(t));
                let mut kosher_state = None;
                let mut pool_key = None;
                let mut remaining_reuses = 0;
                let mut is_treif_ptr = matches!(declared_ty, Some(Type::TreifPtr(_)));
                let mut initialized = false;

                let final_ty = if let Some(init_expr) = init {
                    let (inferred_ty, purity, alloc_meta) = self.analyze_expr_full(init_expr);
                    self.check_purity(purity, init_expr.span, "variable initialization");
                    initialized = true;

                    let resolved = match (&declared_ty, &inferred_ty) {
                        (Some(exp), act) => {
                            if !types_compatible(exp, act) {
                                self.errors.push(Diagnostic::type_mismatch(
                                    &exp.display_hebrew(),
                                    &act.display_hebrew(),
                                    init_expr.span,
                                    &format!("initializing '{name}'"),
                                ));
                            }
                            exp.clone()
                        }
                        (None, act) => act.resolve_default(),
                    };

                    if resolved.is_kosher_managed() {
                        if let Some((pkey, rem)) = alloc_meta {
                            kosher_state = Some(KosherAllocState::Alive {
                                alloc_span: init_expr.span,
                            });
                            pool_key = Some(pkey);
                            remaining_reuses = rem;
                        }
                    }
                    if matches!(resolved, Type::TreifPtr(_)) {
                        is_treif_ptr = true;
                    }
                    resolved
                } else if let Some(exp) = declared_ty {
                    exp
                } else {
                    self.errors.push(Diagnostic::type_error(
                        format!("Declaration '{name}' requires an explicit type annotation or initializer."),
                        *span,
                        "cannot infer variable type",
                        "Section 2.1: Uninitialized bindings MUST specify an explicit type.",
                    ));
                    Type::Error
                };

                self.var_types.insert(span_key(*name_span), final_ty.clone());
                self.insert_var(
                    name.clone(),
                    VarInfo {
                        ty: final_ty,
                        is_const: *is_const,
                        initialized,
                        kosher_state,
                        pool_key,
                        remaining_reuses,
                        is_treif_ptr,
                        decl_span: *name_span,
                        reported_leak: false,
                    },
                );
            }

            Stmt::Assign {
                target,
                op,
                value,
                span,
            } => {
                let (rhs_ty, rhs_purity, alloc_meta) = self.analyze_expr_full(value);

                match target {
                    LValue::Ident { name, span: tspan } => {
                        let existing = self.lookup_var(name).cloned();
                        let Some(info) = existing else {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Assignment to undeclared identifier '{name}'."),
                                *tspan,
                                "undeclared identifier",
                                "Declare bindings with משתנה prior to assignment.",
                            ));
                            return;
                        };

                        if info.is_const {
                            self.errors
                                .push(Diagnostic::const_mutation(name, *tspan, info.decl_span));
                            return;
                        }

                        if *op != AssignOp::Assign && !info.initialized {
                            self.errors.push(Diagnostic::uninitialized_var(name, *tspan));
                        }

                        if *op != AssignOp::Assign && !info.ty.is_numeric() && info.ty != Type::Error {
                            self.errors.push(Diagnostic::type_error(
                                format!(
                                    "Compound arithmetic assignment requires numeric operand, found '{}'.",
                                    info.ty.display_hebrew()
                                ),
                                *span,
                                "non-numeric compound assignment",
                                "Section 2.2: Compound arithmetic operators accept numeric operands.",
                            ));
                        }

                        if !types_compatible(&info.ty, &rhs_ty) {
                            self.errors.push(Diagnostic::type_mismatch(
                                &info.ty.display_hebrew(),
                                &rhs_ty.display_hebrew(),
                                value.span,
                                &format!("assigning to '{name}'"),
                            ));
                        }

                        let target_purity = Purity {
                            has_kosher: info.ty.is_kosher_managed(),
                            has_treif: info.is_treif_ptr,
                        };
                        self.check_purity(
                            target_purity.combine(rhs_purity),
                            *span,
                            &format!("assigning to '{name}'"),
                        );

                        if *op == AssignOp::Assign {
                            if let Some(KosherAllocState::Alive { alloc_span })
                            | Some(KosherAllocState::MaybeCleaned { alloc_span, .. }) =
                                info.kosher_state
                            {
                                self.errors.push(Diagnostic::kashrut_error(
                                    format!(
                                        "Overwrite of live כשר resource '{name}' allocated on line {} prior to לנקות release.",
                                        alloc_span.line
                                    ),
                                    *span,
                                    "overwrites live כשר allocation",
                                    Some((
                                        alloc_span,
                                        format!("allocated on line {}", alloc_span.line),
                                    )),
                                    "Release managed resources via לנקות prior to reassignment.",
                                ));
                            }
                            if let Some(v) = self.lookup_var_mut(name) {
                                v.initialized = true;
                                if info.ty.is_kosher_managed() {
                                    if let Some((pkey, rem)) = alloc_meta {
                                        v.kosher_state = Some(KosherAllocState::Alive {
                                            alloc_span: value.span,
                                        });
                                        v.pool_key = Some(pkey);
                                        v.remaining_reuses = rem;
                                    }
                                }
                            }
                        }
                    }

                    LValue::Index {
                        name,
                        name_span,
                        index,
                        span: lspan,
                    } => {
                        let (idx_ty, idx_purity) = self.analyze_expr(index);
                        let existing = self.lookup_var(name).cloned();
                        let Some(info) = existing else {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Undeclared collection '{name}'."),
                                *name_span,
                                "undeclared identifier",
                                "Declare collection bindings prior to indexed mutation.",
                            ));
                            return;
                        };
                        if info.is_const {
                            self.errors.push(Diagnostic::const_mutation(
                                name,
                                *name_span,
                                info.decl_span,
                            ));
                        }
                        self.check_var_readable(name, &info, *name_span);
                        let elem_ty = match &info.ty {
                            Type::KosherBuffer(inner) | Type::List(inner) => {
                                if !matches!(idx_ty, Type::Int | Type::UntypedInt | Type::Error) {
                                    self.errors.push(Diagnostic::type_mismatch(
                                        "מספר",
                                        &idx_ty.display_hebrew(),
                                        index.span,
                                        "collection index",
                                    ));
                                }
                                (**inner).clone()
                            }
                            Type::Map(k, v) => {
                                if !types_compatible(k, &idx_ty) {
                                    self.errors.push(Diagnostic::type_mismatch(
                                        &k.display_hebrew(),
                                        &idx_ty.display_hebrew(),
                                        index.span,
                                        &format!("map key for '{name}'"),
                                    ));
                                }
                                (**v).clone()
                            }
                            Type::Error => Type::Error,
                            other => {
                                self.errors.push(Diagnostic::type_error(
                                    format!(
                                        "Type '{}' does not support indexed assignment.",
                                        other.display_hebrew()
                                    ),
                                    *lspan,
                                    "non-indexable target",
                                    "Indexed assignment applies to רשימה, מפה, and כשר[T].",
                                ));
                                Type::Error
                            }
                        };
                        if !types_compatible(&elem_ty, &rhs_ty) {
                            self.errors.push(Diagnostic::type_mismatch(
                                &elem_ty.display_hebrew(),
                                &rhs_ty.display_hebrew(),
                                value.span,
                                &format!("indexed write into '{name}'"),
                            ));
                        }
                        let target_purity = Purity {
                            has_kosher: info.ty.is_kosher_managed(),
                            has_treif: info.is_treif_ptr,
                        };
                        self.check_purity(
                            target_purity.combine(idx_purity).combine(rhs_purity),
                            *span,
                            &format!("indexed assignment to '{name}'"),
                        );
                    }

                    LValue::Field {
                        target,
                        target_span,
                        field,
                        field_span,
                        span: lspan,
                    } => {
                        let existing = self.lookup_var(target).cloned();
                        let Some(info) = existing else {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Undeclared struct binding '{target}'."),
                                *target_span,
                                "undeclared identifier",
                                "Declare struct instances prior to field mutation.",
                            ));
                            return;
                        };
                        if info.is_const {
                            self.errors.push(Diagnostic::const_mutation(
                                target,
                                *target_span,
                                info.decl_span,
                            ));
                        }
                        self.check_var_readable(target, &info, *target_span);
                        let field_ty = match &info.ty {
                            Type::Struct(sname) => {
                                if let Some(sinfo) = self.structs.get(sname) {
                                    if let Some(fty) = sinfo.field_map.get(field) {
                                        fty.clone()
                                    } else {
                                        self.errors.push(Diagnostic::semantic_error(
                                            format!("Struct '{sname}' defines no field named '{field}'."),
                                            *field_span,
                                            "unknown struct field",
                                            "Verify struct declaration fields.",
                                        ));
                                        Type::Error
                                    }
                                } else {
                                    Type::Error
                                }
                            }
                            Type::Error => Type::Error,
                            other => {
                                self.errors.push(Diagnostic::type_error(
                                    format!(
                                        "Field access '.{field}' is invalid on non-struct type '{}'.",
                                        other.display_hebrew()
                                    ),
                                    *lspan,
                                    "non-struct receiver",
                                    "Field access requires a מבנה struct operand.",
                                ));
                                Type::Error
                            }
                        };
                        if !types_compatible(&field_ty, &rhs_ty) {
                            self.errors.push(Diagnostic::type_mismatch(
                                &field_ty.display_hebrew(),
                                &rhs_ty.display_hebrew(),
                                value.span,
                                &format!("assigning field '{target}.{field}'"),
                            ));
                        }
                        self.check_purity(rhs_purity, *span, "field assignment");
                    }

                    LValue::Deref {
                        name,
                        name_span,
                        span: lspan,
                    } => {
                        let existing = self.lookup_var(name).cloned();
                        let Some(info) = existing else {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Undeclared pointer binding '{name}'."),
                                *name_span,
                                "undeclared identifier",
                                "Declare pointer prior to dereference.",
                            ));
                            return;
                        };
                        self.check_var_readable(name, &info, *name_span);
                        let inner_ty = match &info.ty {
                            Type::KosherBox(inner) | Type::TreifPtr(inner) => (**inner).clone(),
                            Type::Error => Type::Error,
                            other => {
                                self.errors.push(Diagnostic::type_error(
                                    format!(
                                        "Cannot dereference non-pointer type '{}'.",
                                        other.display_hebrew()
                                    ),
                                    *lspan,
                                    "non-pointer dereference",
                                    "Dereference operator '*' requires כשר<T> or טרף_מצביע<T>.",
                                ));
                                Type::Error
                            }
                        };
                        if !types_compatible(&inner_ty, &rhs_ty) {
                            self.errors.push(Diagnostic::type_mismatch(
                                &inner_ty.display_hebrew(),
                                &rhs_ty.display_hebrew(),
                                value.span,
                                &format!("assigning dereference '*{name}'"),
                            ));
                        }
                        let target_purity = Purity {
                            has_kosher: info.ty.is_kosher_managed(),
                            has_treif: info.is_treif_ptr,
                        };
                        self.check_purity(
                            target_purity.combine(rhs_purity),
                            *span,
                            &format!("dereference assignment to '*{name}'"),
                        );
                    }
                }
            }

            Stmt::If {
                cond,
                then_block,
                else_branch,
                ..
            } => {
                let (cond_ty, cond_purity) = self.analyze_expr(cond);
                self.check_purity(cond_purity, cond.span, "אם condition");
                if cond_ty != Type::Bool && cond_ty != Type::Error {
                    self.errors.push(Diagnostic::type_mismatch(
                        "בוליאני",
                        &cond_ty.display_hebrew(),
                        cond.span,
                        "אם condition",
                    ));
                }

                let snapshot = self.scopes.clone();
                let pool_snapshot = self.local_pool.clone();
                self.branch_depth += 1;
                self.analyze_block(then_block, true);
                let then_scopes = self.scopes.clone();
                let then_pool = self.local_pool.clone();

                self.scopes = snapshot.clone();
                self.local_pool = pool_snapshot;
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::Block(b) => self.analyze_block(b, true),
                        ElseBranch::If(nested) => self.analyze_stmt(nested),
                    }
                }
                self.branch_depth -= 1;
                let else_scopes = self.scopes.clone();
                let else_pool = self.local_pool.clone();

                let then_term = block_always_terminates(then_block);
                let else_term = match else_branch {
                    Some(ElseBranch::Block(b)) => block_always_terminates(b),
                    Some(ElseBranch::If(s)) => stmt_always_terminates(s),
                    None => false,
                };

                self.scopes = match (then_term, else_term) {
                    (true, false) => else_scopes,
                    (false, true) => then_scopes,
                    _ => merge_branch_scopes(&then_scopes, &else_scopes),
                };
                self.local_pool = match (then_term, else_term) {
                    (true, false) => else_pool,
                    (false, true) => then_pool,
                    _ => intersect_pools(&then_pool, &else_pool),
                };
            }

            Stmt::While { cond, body, .. } => {
                let (cond_ty, cond_purity) = self.analyze_expr(cond);
                self.check_purity(cond_purity, cond.span, "כל_עוד condition");
                if cond_ty != Type::Bool && cond_ty != Type::Error {
                    self.errors.push(Diagnostic::type_mismatch(
                        "בוליאני",
                        &cond_ty.display_hebrew(),
                        cond.span,
                        "כל_עוד condition",
                    ));
                }

                let before_scopes = self.scopes.clone();
                let loop_scope_start = self.scopes.len();
                self.loop_scope_starts.push(loop_scope_start);
                self.branch_depth += 1;
                self.analyze_block(body, true);
                self.branch_depth -= 1;
                self.loop_scope_starts.pop();

                self.check_loop_outer_frees(&before_scopes);
            }

            Stmt::For {
                var_name,
                var_span,
                iterable,
                body,
                ..
            } => {
                let (iter_ty, iter_purity) = self.analyze_expr(iterable);
                self.check_purity(iter_purity, iterable.span, "עבור iterable");
                let elem_ty = match iter_ty {
                    Type::Range => Type::Int,
                    Type::List(inner) | Type::KosherBuffer(inner) => *inner,
                    Type::EmptyList => Type::Int,
                    Type::Error => Type::Error,
                    other => {
                        self.errors.push(Diagnostic::type_error(
                            format!(
                                "Expression of type '{}' is not iterable in עבור loop.",
                                other.display_hebrew()
                            ),
                            iterable.span,
                            "non-iterable expression",
                            "Supported iterables: range a..b, רשימה<T>, כשר[T].",
                        ));
                        Type::Error
                    }
                };

                let before_scopes = self.scopes.clone();
                let loop_scope_start = self.scopes.len();
                self.loop_scope_starts.push(loop_scope_start);
                self.push_scope();
                self.var_types.insert(span_key(*var_span), elem_ty.clone());
                self.insert_var(
                    var_name.clone(),
                    VarInfo {
                        ty: elem_ty,
                        is_const: false,
                        initialized: true,
                        kosher_state: None,
                        pool_key: None,
                        remaining_reuses: 0,
                        is_treif_ptr: false,
                        decl_span: *var_span,
                        reported_leak: false,
                    },
                );
                self.branch_depth += 1;
                self.analyze_block(body, false);
                self.branch_depth -= 1;
                self.pop_scope(body.end_span);
                self.loop_scope_starts.pop();

                self.check_loop_outer_frees(&before_scopes);
            }

            Stmt::Match {
                scrutinee,
                arms,
                span,
            } => {
                let (scrut_ty, scrut_purity) = self.analyze_expr(scrutinee);
                self.check_purity(scrut_purity, scrutinee.span, "התאם scrutinee");

                let mut has_wildcard = false;
                let mut covered_true = false;
                let mut covered_false = false;
                let mut covered_maybe = false;
                let mut covered_ok = false;
                let mut covered_err = false;
                let mut covered_variants: HashSet<String> = HashSet::new();

                let snapshot = self.scopes.clone();
                let pool_snapshot = self.local_pool.clone();
                let mut non_term_arm_scopes: Vec<Vec<Scope>> = Vec::new();
                let mut non_term_arm_pools: Vec<HashMap<PoolKey, Vec<u32>>> = Vec::new();

                for arm in arms {
                    self.scopes = snapshot.clone();
                    self.local_pool = pool_snapshot.clone();
                    self.push_scope();
                    let pat_span = match &arm.pattern {
                        Pattern::Wildcard(s)
                        | Pattern::Bool(_, s)
                        | Pattern::Int(_, s)
                        | Pattern::Str(_, s)
                        | Pattern::ResultOk { span: s, .. }
                        | Pattern::ResultErr { span: s, .. }
                        | Pattern::EnumVariant { span: s, .. } => *s,
                    };

                    match &arm.pattern {
                        Pattern::Wildcard(_) => has_wildcard = true,
                        Pattern::Bool(lit, s) => {
                            if !matches!(scrut_ty, Type::Bool | Type::Error) {
                                self.errors.push(Diagnostic::type_mismatch(
                                    &scrut_ty.display_hebrew(),
                                    "בוליאני",
                                    *s,
                                    "התאם pattern",
                                ));
                            }
                            match lit {
                                TriBoolLit::True => covered_true = true,
                                TriBoolLit::False => covered_false = true,
                                TriBoolLit::Maybe => covered_maybe = true,
                            }
                        }
                        Pattern::Int(_, s) => {
                            if !scrut_ty.is_numeric() && scrut_ty != Type::Error {
                                self.errors.push(Diagnostic::type_mismatch(
                                    &scrut_ty.display_hebrew(),
                                    "מספר",
                                    *s,
                                    "התאם pattern",
                                ));
                            }
                        }
                        Pattern::Str(_, s) => {
                            if !matches!(scrut_ty, Type::String | Type::Error) {
                                self.errors.push(Diagnostic::type_mismatch(
                                    &scrut_ty.display_hebrew(),
                                    "מחרוזת",
                                    *s,
                                    "התאם pattern",
                                ));
                            }
                        }
                        Pattern::ResultOk { binding, span: s } => {
                            covered_ok = true;
                            match &scrut_ty {
                                Type::Result(ok_ty, _) | Type::ResultOkOnly(ok_ty) => {
                                    if let Some(bname) = binding {
                                        self.var_types.insert(span_key(*s), (**ok_ty).clone());
                                        self.insert_var(
                                            bname.clone(),
                                            VarInfo {
                                                ty: (**ok_ty).clone(),
                                                is_const: false,
                                                initialized: true,
                                                kosher_state: None,
                                                pool_key: None,
                                                remaining_reuses: 0,
                                                is_treif_ptr: false,
                                                decl_span: *s,
                                                reported_leak: false,
                                            },
                                        );
                                    }
                                }
                                Type::Error => {}
                                other => {
                                    self.errors.push(Diagnostic::type_mismatch(
                                        &other.display_hebrew(),
                                        "הצלחה(...)",
                                        *s,
                                        "התאם pattern",
                                    ));
                                }
                            }
                        }
                        Pattern::ResultErr { binding, span: s } => {
                            covered_err = true;
                            match &scrut_ty {
                                Type::Result(_, err_ty) | Type::ResultErrOnly(err_ty) => {
                                    if let Some(bname) = binding {
                                        self.var_types.insert(span_key(*s), (**err_ty).clone());
                                        self.insert_var(
                                            bname.clone(),
                                            VarInfo {
                                                ty: (**err_ty).clone(),
                                                is_const: false,
                                                initialized: true,
                                                kosher_state: None,
                                                pool_key: None,
                                                remaining_reuses: 0,
                                                is_treif_ptr: false,
                                                decl_span: *s,
                                                reported_leak: false,
                                            },
                                        );
                                    }
                                }
                                Type::Error => {}
                                other => {
                                    self.errors.push(Diagnostic::type_mismatch(
                                        &other.display_hebrew(),
                                        "שגיאה(...)",
                                        *s,
                                        "התאם pattern",
                                    ));
                                }
                            }
                        }
                        Pattern::EnumVariant {
                            enum_name,
                            variant,
                            binding,
                            span: s,
                        } => match &scrut_ty {
                            Type::Enum(ename) => {
                                if let Some(explicit_en) = enum_name {
                                    if explicit_en != ename {
                                        self.errors.push(Diagnostic::type_mismatch(
                                            ename,
                                            explicit_en,
                                            *s,
                                            "enum pattern",
                                        ));
                                    }
                                }
                                if let Some(einfo) = self.enums.get(ename).cloned() {
                                    if let Some(payload_opt) = einfo.variant_map.get(variant) {
                                        covered_variants.insert(variant.clone());
                                        match (payload_opt, binding) {
                                            (Some(pty), Some(bname)) => {
                                                self.var_types.insert(span_key(*s), pty.clone());
                                                self.insert_var(
                                                    bname.clone(),
                                                    VarInfo {
                                                        ty: pty.clone(),
                                                        is_const: false,
                                                        initialized: true,
                                                        kosher_state: None,
                                                        pool_key: None,
                                                        remaining_reuses: 0,
                                                        is_treif_ptr: false,
                                                        decl_span: *s,
                                                        reported_leak: false,
                                                    },
                                                );
                                            }
                                            (None, Some(bname)) => {
                                                self.errors.push(Diagnostic::semantic_error(
                                                    format!(
                                                        "Unit variant '{ename}::{variant}' defines no payload for binding '{bname}'."
                                                    ),
                                                    *s,
                                                    "unexpected variant payload",
                                                    "Remove payload binding on zero-argument enum variant.",
                                                ));
                                            }
                                            _ => {}
                                        }
                                    } else {
                                        self.errors.push(Diagnostic::semantic_error(
                                            format!("Enum '{ename}' has no variant '{variant}'."),
                                            *s,
                                            "unknown variant",
                                            "Verify enum variant identifier.",
                                        ));
                                    }
                                }
                            }
                            Type::Error => {}
                            other => {
                                self.errors.push(Diagnostic::type_mismatch(
                                    &other.display_hebrew(),
                                    variant,
                                    pat_span,
                                    "התאם pattern",
                                ));
                            }
                        },
                    }

                    self.branch_depth += 1;
                    self.analyze_block(&arm.body, false);
                    self.branch_depth -= 1;
                    self.pop_scope(arm.body.end_span);
                    if !block_always_terminates(&arm.body) {
                        non_term_arm_scopes.push(self.scopes.clone());
                        non_term_arm_pools.push(self.local_pool.clone());
                    }
                }

                if !has_wildcard {
                    match &scrut_ty {
                        Type::Enum(ename) => {
                            if let Some(einfo) = self.enums.get(ename) {
                                let missing: Vec<String> = einfo
                                    .variants
                                    .iter()
                                    .filter(|(v, _)| !covered_variants.contains(v))
                                    .map(|(v, _)| format!("{ename}::{v}"))
                                    .collect();
                                if !missing.is_empty() {
                                    self.errors.push(Diagnostic::non_exhaustive_match(
                                        &missing.join(", "),
                                        *span,
                                    ));
                                }
                            }
                        }
                        Type::Result(_, _) => {
                            let mut missing = Vec::new();
                            if !covered_ok {
                                missing.push("הצלחה(...)");
                            }
                            if !covered_err {
                                missing.push("שגיאה(...)");
                            }
                            if !missing.is_empty() {
                                self.errors.push(Diagnostic::non_exhaustive_match(
                                    &missing.join(", "),
                                    *span,
                                ));
                            }
                        }
                        Type::Bool => {
                            let mut missing = Vec::new();
                            if !covered_true {
                                missing.push("אמת");
                            }
                            if !covered_false {
                                missing.push("שקר");
                            }
                            if !covered_maybe {
                                missing.push("אולי");
                            }
                            if !missing.is_empty() {
                                self.errors.push(Diagnostic::non_exhaustive_match(
                                    &missing.join(", "),
                                    *span,
                                ));
                            }
                        }
                        Type::Error => {}
                        _ => {
                            self.errors.push(Diagnostic::non_exhaustive_match(
                                "_ (wildcard)",
                                *span,
                            ));
                        }
                    }
                }

                if non_term_arm_scopes.is_empty() {
                    self.scopes = snapshot;
                    self.local_pool = pool_snapshot;
                } else {
                    let mut merged = non_term_arm_scopes[0].clone();
                    for other in &non_term_arm_scopes[1..] {
                        merged = merge_branch_scopes(&merged, other);
                    }
                    self.scopes = merged;
                    let mut mp = non_term_arm_pools[0].clone();
                    for other in &non_term_arm_pools[1..] {
                        mp = intersect_pools(&mp, other);
                    }
                    self.local_pool = mp;
                }
            }

            Stmt::Neder { cond, span, .. } => {
                let (cty, purity) = self.analyze_expr(cond);
                self.check_purity(purity, *span, "נדר assertion");
                if cty != Type::Bool && cty != Type::Error {
                    self.errors.push(Diagnostic::type_mismatch(
                        "בוליאני",
                        &cty.display_hebrew(),
                        cond.span,
                        "נדר assertion",
                    ));
                }
                if self.branch_depth == 0 && const_eval_bool(cond, &HashMap::new()) == Some(false) {
                    self.errors.push(Diagnostic::contract_violation(
                        "Static נדר assertion evaluates unconditionally to false.",
                        *span,
                        "unsatisfiable invariant",
                    ));
                }
            }

            Stmt::Minyan { tasks, .. } => {
                let outer_depth = self.scopes.len();
                let snapshot = self.scopes.clone();
                let mut task_infos = Vec::with_capacity(tasks.len());

                for task in tasks {
                    self.scopes = snapshot.clone();
                    self.analyze_block(task, true);

                    let mut inspector = MinyanTaskInspector {
                        analyzer: self,
                        outer_depth,
                        declared_local: HashSet::new(),
                        shabbat_span: None,
                        outer_mutations: Vec::new(),
                    };
                    inspector.inspect_block(task);
                    task_infos.push((inspector.shabbat_span, inspector.outer_mutations));
                }

                self.scopes = snapshot;

                for (i, (sh_opt, _)) in task_infos.iter().enumerate() {
                    if let Some(sh_span) = sh_opt {
                        for (j, (_, muts)) in task_infos.iter().enumerate() {
                            if i != j {
                                if let Some((mut_span, var_name)) = muts.first() {
                                    self.errors.push(Diagnostic::shabbat_violation(
                                        format!(
                                            "Concurrent task mutates shared binding '{var_name}' while sibling task suspends under שבת."
                                        ),
                                        *mut_span,
                                        Some((
                                            *sh_span,
                                            "concurrent שבת suspension here".to_string(),
                                        )),
                                    ));
                                }
                            }
                        }
                    }
                }
            }

            Stmt::HechsherBlock { body, .. } => {
                let prev = self.inside_hechsher;
                self.inside_hechsher = true;
                self.analyze_block(body, true);
                self.inside_hechsher = prev;
            }

            Stmt::Break { span } => {
                if self.loop_scope_starts.is_empty() {
                    self.errors.push(Diagnostic::semantic_error(
                        "Control statement 'שבור' is permitted only inside כל_עוד or עבור loops.",
                        *span,
                        "break outside loop",
                        "Place 'שבור' within an enclosing loop body.",
                    ));
                } else {
                    self.check_leaks_on_loop_jump(*span);
                }
            }

            Stmt::Continue { span } => {
                if self.loop_scope_starts.is_empty() {
                    self.errors.push(Diagnostic::semantic_error(
                        "Control statement 'המשך' is permitted only inside כל_עוד or עבור loops.",
                        *span,
                        "continue outside loop",
                        "Place 'המשך' within an enclosing loop body.",
                    ));
                } else {
                    self.check_leaks_on_loop_jump(*span);
                }
            }

            Stmt::Return { value, span } => {
                let ret_ty = self.current_return.clone();
                if let Some(val_expr) = value {
                    let (actual_ty, purity) = self.analyze_expr(val_expr);
                    self.check_purity(purity, val_expr.span, "return value");
                    if !types_compatible(&ret_ty, &actual_ty) {
                        self.errors.push(Diagnostic::type_mismatch(
                            &ret_ty.display_hebrew(),
                            &actual_ty.display_hebrew(),
                            val_expr.span,
                            "return expression",
                        ));
                    }
                } else if ret_ty != Type::Void && ret_ty != Type::Error {
                    self.errors.push(Diagnostic::type_error(
                        format!(
                            "Return statement omits value required by signature '{}'.",
                            ret_ty.display_hebrew()
                        ),
                        *span,
                        "missing return expression",
                        "Non-void functions MUST return a value on all exit paths.",
                    ));
                }
                self.check_all_leaks_on_return(*span);
            }

            Stmt::Print { args, .. } => {
                for arg in args {
                    let (_, purity) = self.analyze_expr(arg);
                    self.check_purity(purity, arg.span, "הדפס argument");
                }
            }

            Stmt::Clean {
                var_name,
                var_span,
                span,
            } => {
                let existing = self.lookup_var(var_name).cloned();
                let Some(info) = existing else {
                    self.errors.push(Diagnostic::semantic_error(
                        format!("Cannot release undeclared identifier '{var_name}'."),
                        *var_span,
                        "undeclared identifier",
                        "Only declared כשר bindings may be released via לנקות.",
                    ));
                    return;
                };

                if !info.initialized {
                    self.errors
                        .push(Diagnostic::uninitialized_var(var_name, *var_span));
                    return;
                }

                if !info.ty.is_kosher_managed() && info.ty != Type::Error {
                    self.errors.push(Diagnostic::invalid_clean(
                        var_name,
                        &format!("type '{}' is not כשר-managed", info.ty.display_hebrew()),
                        *span,
                    ));
                    return;
                }

                match info.kosher_state {
                    Some(KosherAllocState::Cleaned { clean_span })
                    | Some(KosherAllocState::MaybeCleaned { clean_span, .. }) => {
                        self.errors
                            .push(Diagnostic::double_free(var_name, *span, clean_span));
                    }
                    Some(KosherAllocState::Alive { .. }) => {
                        let pkey_opt = info.pool_key.clone();
                        let rem = info.remaining_reuses;
                        if let Some(v) = self.lookup_var_mut(var_name) {
                            v.kosher_state = Some(KosherAllocState::Cleaned { clean_span: *span });
                        }
                        if let Some(pkey) = pkey_opt {
                            if rem > 0 {
                                self.local_pool.entry(pkey).or_default().push(rem);
                            }
                        }
                    }
                    None => {
                        self.errors.push(Diagnostic::invalid_clean(
                            var_name,
                            "cannot release borrowed parameter owned by caller",
                            *span,
                        ));
                    }
                }
            }

            Stmt::Shabbat { duration_ms, .. } => {
                let (ty, purity) = self.analyze_expr(duration_ms);
                self.check_purity(purity, duration_ms.span, "שבת duration");
                if !types_compatible(&Type::Int, &ty) {
                    self.errors.push(Diagnostic::type_mismatch(
                        "מספר",
                        &ty.display_hebrew(),
                        duration_ms.span,
                        "שבת suspension duration (ms)",
                    ));
                }
            }

            Stmt::ExprStmt { expr, .. } => {
                let (_, purity) = self.analyze_expr(expr);
                self.check_purity(purity, expr.span, "expression statement");
            }

            Stmt::Block(block) => {
                self.analyze_block(block, true);
            }
        }
    }

    fn check_loop_outer_frees(&mut self, before_scopes: &[Scope]) {
        for (scope_idx, before_scope) in before_scopes.iter().enumerate() {
            if let Some(after_scope) = self.scopes.get(scope_idx) {
                for name in &before_scope.order {
                    if let (Some(b), Some(a)) =
                        (before_scope.vars.get(name), after_scope.vars.get(name))
                    {
                        if matches!(b.kosher_state, Some(KosherAllocState::Alive { .. })) {
                            if let Some(KosherAllocState::Cleaned { clean_span })
                            | Some(KosherAllocState::MaybeCleaned { clean_span, .. }) =
                                a.kosher_state
                            {
                                self.errors.push(Diagnostic::kashrut_error(
                                    format!("Releasing outer binding '{name}' via לנקות inside loop introduces double-free risk."),
                                    clean_span,
                                    "loop-invariant release violation",
                                    Some((b.decl_span, format!("'{name}' allocated outside loop"))),
                                    "Release loop-outer managed bindings after loop termination.",
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    fn check_var_readable(&mut self, name: &str, info: &VarInfo, span: Span) -> bool {
        if !info.initialized {
            self.errors.push(Diagnostic::uninitialized_var(name, span));
            return false;
        }
        match info.kosher_state {
            Some(KosherAllocState::Cleaned { clean_span })
            | Some(KosherAllocState::MaybeCleaned { clean_span, .. }) => {
                self.errors
                    .push(Diagnostic::use_after_free(name, span, clean_span));
                false
            }
            _ => true,
        }
    }

    fn check_purity(&mut self, purity: Purity, span: Span, detail: &str) -> Purity {
        if !self.inside_hechsher && purity.is_mixed() {
            self.errors
                .push(Diagnostic::ffi_isolation_violation(span, detail));
            Purity::default()
        } else {
            purity
        }
    }

    fn analyze_expr(&mut self, expr: &Expr) -> (Type, Purity) {
        let (ty, p, _) = self.analyze_expr_full(expr);
        (ty, p)
    }

    fn analyze_expr_full(&mut self, expr: &Expr) -> (Type, Purity, AllocMeta) {
        match &expr.kind {
            ExprKind::IntLit(_) | ExprKind::GematriaLit { .. } => {
                (Type::UntypedInt, Purity::default(), None)
            }
            ExprKind::FloatLit(_) => (Type::Float, Purity::default(), None),
            ExprKind::StringLit(_) => (Type::String, Purity::default(), None),
            ExprKind::BoolLit(_) => (Type::Bool, Purity::default(), None),

            ExprKind::Ident(name) => {
                let existing = self.lookup_var(name).cloned();
                let Some(info) = existing else {
                    self.errors.push(Diagnostic::semantic_error(
                        format!("Undeclared identifier '{name}'."),
                        expr.span,
                        "undeclared identifier",
                        "Verify spelling or declare binding before reference.",
                    ));
                    return (Type::Error, Purity::default(), None);
                };
                self.check_var_readable(name, &info, expr.span);
                let purity = Purity {
                    has_kosher: info.ty.is_kosher_managed(),
                    has_treif: info.is_treif_ptr,
                };
                (info.ty, purity, None)
            }

            ExprKind::Range { start, end } => {
                let (st, sp) = self.analyze_expr(start);
                let (et, ep) = self.analyze_expr(end);
                let p = self.check_purity(sp.combine(ep), expr.span, "range expression");
                if !types_compatible(&Type::Int, &st) {
                    self.errors.push(Diagnostic::type_mismatch(
                        "מספר",
                        &st.display_hebrew(),
                        start.span,
                        "range start bound",
                    ));
                }
                if !types_compatible(&Type::Int, &et) {
                    self.errors.push(Diagnostic::type_mismatch(
                        "מספר",
                        &et.display_hebrew(),
                        end.span,
                        "range end bound",
                    ));
                }
                (Type::Range, p, None)
            }

            ExprKind::ListLit { elements } => {
                if elements.is_empty() {
                    return (Type::EmptyList, Purity::default(), None);
                }
                let (mut first_ty, mut combined) = self.analyze_expr(&elements[0]);
                for el in &elements[1..] {
                    let (et, ep) = self.analyze_expr(el);
                    combined = combined.combine(ep);
                    if !types_compatible(&first_ty, &et) {
                        self.errors.push(Diagnostic::type_mismatch(
                            &first_ty.display_hebrew(),
                            &et.display_hebrew(),
                            el.span,
                            "list literal element",
                        ));
                    } else if first_ty == Type::UntypedInt && et != Type::UntypedInt {
                        first_ty = et;
                    }
                }
                let p = self.check_purity(combined, expr.span, "list literal");
                (Type::List(Box::new(first_ty)), p, None)
            }

            ExprKind::ListNew { elem_type } => {
                let inner = self.resolve_type(elem_type);
                (Type::List(Box::new(inner)), Purity::default(), None)
            }

            ExprKind::MapNew { key_type, val_type } => {
                let k = self.resolve_type(key_type);
                if !k.is_hashable_map_key() {
                    self.errors.push(Diagnostic::type_error(
                        format!("Map key type '{}' is not hashable.", k.display_hebrew()),
                        expr.span,
                        "non-hashable map key",
                        "Supported map keys: מספר, שקל, מחרוזת, בוליאני.",
                    ));
                }
                let v = self.resolve_type(val_type);
                (Type::Map(Box::new(k), Box::new(v)), Purity::default(), None)
            }

            ExprKind::StructInit { name, fields } => {
                let mut combined = Purity::default();
                let sinfo = self.structs.get(name).cloned();
                let mut vals = Vec::new();
                for (fname, fspan, fexpr) in fields {
                    let (vt, vp) = self.analyze_expr(fexpr);
                    combined = combined.combine(vp);
                    vals.push((fname.clone(), *fspan, vt, fexpr.span));
                }
                let p = self.check_purity(combined, expr.span, &format!("struct '{name}' init"));
                let Some(sinfo) = sinfo else {
                    self.errors.push(Diagnostic::semantic_error(
                        format!("Undefined struct type '{name}'."),
                        expr.span,
                        "undefined struct",
                        "Declare struct with מבנה prior to instantiation.",
                    ));
                    return (Type::Error, p, None);
                };
                let mut provided = HashSet::new();
                for (fname, fspan, vty, vspan) in vals {
                    if !provided.insert(fname.clone()) {
                        self.errors.push(Diagnostic::semantic_error(
                            format!("Duplicate field '{fname}' in '{name}' literal."),
                            fspan,
                            "duplicate field",
                            "Specify each struct field exactly once.",
                        ));
                    }
                    if let Some(exp_ty) = sinfo.field_map.get(&fname) {
                        if !types_compatible(exp_ty, &vty) {
                            self.errors.push(Diagnostic::type_mismatch(
                                &exp_ty.display_hebrew(),
                                &vty.display_hebrew(),
                                vspan,
                                &format!("field '{fname}' of '{name}'"),
                            ));
                        }
                    } else {
                        self.errors.push(Diagnostic::semantic_error(
                            format!("Struct '{name}' has no field '{fname}'."),
                            fspan,
                            "unknown field",
                            "Verify field name against struct declaration.",
                        ));
                    }
                }
                for (req_name, _) in &sinfo.fields {
                    if !provided.contains(req_name) {
                        self.errors.push(Diagnostic::semantic_error(
                            format!("Missing required field '{req_name}' in '{name}' initializer."),
                            expr.span,
                            format!("missing field '{req_name}'"),
                            "All declared struct fields MUST be explicitly initialized.",
                        ));
                    }
                }
                (Type::Struct(name.clone()), p, None)
            }

            ExprKind::EnumInit {
                enum_name,
                variant,
                payload,
            } => {
                let mut combined = Purity::default();
                let pay_info = payload.as_ref().map(|p| {
                    let (t, pu) = self.analyze_expr(p);
                    combined = combined.combine(pu);
                    (t, p.span)
                });
                let p = self.check_purity(combined, expr.span, "enum constructor");
                let Some(einfo) = self.enums.get(enum_name).cloned() else {
                    self.errors.push(Diagnostic::semantic_error(
                        format!("Undefined enum type '{enum_name}'."),
                        expr.span,
                        "undefined enum",
                        "Declare enum with מנה prior to instantiation.",
                    ));
                    return (Type::Error, p, None);
                };
                match einfo.variant_map.get(variant) {
                    None => {
                        self.errors.push(Diagnostic::semantic_error(
                            format!("Enum '{enum_name}' has no variant '{variant}'."),
                            expr.span,
                            "unknown enum variant",
                            "Verify variant identifier.",
                        ));
                    }
                    Some(Some(exp_ty)) => match pay_info {
                        Some((act_ty, pspan)) => {
                            if !types_compatible(exp_ty, &act_ty) {
                                self.errors.push(Diagnostic::type_mismatch(
                                    &exp_ty.display_hebrew(),
                                    &act_ty.display_hebrew(),
                                    pspan,
                                    &format!("payload of {enum_name}::{variant}"),
                                ));
                            }
                        }
                        None => {
                            self.errors.push(Diagnostic::semantic_error(
                                format!(
                                    "Variant '{enum_name}::{variant}' requires payload of type '{}'.",
                                    exp_ty.display_hebrew()
                                ),
                                expr.span,
                                "missing variant payload",
                                "Provide constructor argument.",
                            ));
                        }
                    },
                    Some(None) => {
                        if let Some((_, pspan)) = pay_info {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Unit variant '{enum_name}::{variant}' accepts no payload."),
                                pspan,
                                "unexpected payload",
                                "Omit payload argument for unit variant.",
                            ));
                        }
                    }
                }
                (Type::Enum(enum_name.clone()), p, None)
            }

            ExprKind::ResultOk { value } => {
                let (vt, vp) = self.analyze_expr(value);
                let p = self.check_purity(vp, expr.span, "הצלחה(...)");
                (Type::ResultOkOnly(Box::new(vt.resolve_default())), p, None)
            }

            ExprKind::ResultErr { error } => {
                let (et, ep) = self.analyze_expr(error);
                let p = self.check_purity(ep, expr.span, "שגיאה(...)");
                (Type::ResultErrOnly(Box::new(et.resolve_default())), p, None)
            }

            ExprKind::FieldAccess {
                target,
                field,
                field_span,
            } => {
                let (tt, tp) = self.analyze_expr(target);
                let p = self.check_purity(tp, expr.span, "field access");
                match tt {
                    Type::Struct(sname) => {
                        if let Some(sinfo) = self.structs.get(&sname) {
                            if let Some(fty) = sinfo.field_map.get(field) {
                                (fty.clone(), p, None)
                            } else {
                                self.errors.push(Diagnostic::semantic_error(
                                    format!("Struct '{sname}' defines no field '{field}'."),
                                    *field_span,
                                    "unknown field",
                                    "Verify field identifier against struct definition.",
                                ));
                                (Type::Error, p, None)
                            }
                        } else {
                            (Type::Error, p, None)
                        }
                    }
                    Type::Error => (Type::Error, p, None),
                    other => {
                        self.errors.push(Diagnostic::type_error(
                            format!(
                                "Field access '.{field}' is invalid on non-struct type '{}'.",
                                other.display_hebrew()
                            ),
                            *field_span,
                            "non-struct receiver",
                            "Only מבנה structs expose named fields.",
                        ));
                        (Type::Error, p, None)
                    }
                }
            }

            ExprKind::TryPropagate { expr: inner } => {
                let (it, ip) = self.analyze_expr(inner);
                let p = self.check_purity(ip, expr.span, "error propagation '?'");
                let cur_ret = self.current_return.clone();
                match it {
                    Type::Result(ok_ty, err_ty) => {
                        match cur_ret {
                            Type::Result(_, fn_err_ty) => {
                                if !types_compatible(&fn_err_ty, &err_ty) {
                                    self.errors.push(Diagnostic::type_mismatch(
                                        &fn_err_ty.display_hebrew(),
                                        &err_ty.display_hebrew(),
                                        expr.span,
                                        "propagated error type",
                                    ));
                                }
                            }
                            Type::Error => {}
                            other => {
                                self.errors.push(Diagnostic::type_error(
                                    format!(
                                        "Operator '?' requires enclosing function return type תוצאה<..., E>, found '{}'.",
                                        other.display_hebrew()
                                    ),
                                    expr.span,
                                    "incompatible enclosing return type",
                                    "Function MUST return תוצאה<T, E> to use '?' propagation.",
                                ));
                            }
                        }
                        self.check_all_leaks_on_return(expr.span);
                        (*ok_ty, p, None)
                    }
                    Type::Error => (Type::Error, p, None),
                    other => {
                        self.errors.push(Diagnostic::type_error(
                            format!(
                                "Operator '?' requires תוצאה<T, E> operand, found '{}'.",
                                other.display_hebrew()
                            ),
                            expr.span,
                            "expected תוצאה<T, E>",
                            "Apply '?' only to Result values.",
                        ));
                        (Type::Error, p, None)
                    }
                }
            }

            ExprKind::Comptime { expr: inner } => {
                let (it, ip) = self.analyze_expr(inner);
                let p = self.check_purity(ip, expr.span, "בזמן_קומפילציה expression");
                match const_eval(inner, &HashMap::new()) {
                    Some(ConstEval::Int(v)) => {
                        self.comptime_values
                            .insert(span_key(expr.span), ComptimeVal::Int(v));
                    }
                    Some(ConstEval::Float(f)) => {
                        self.comptime_values
                            .insert(span_key(expr.span), ComptimeVal::Float(f));
                    }
                    Some(ConstEval::Str(s)) => {
                        self.comptime_values
                            .insert(span_key(expr.span), ComptimeVal::Str(s));
                    }
                    Some(ConstEval::Bool(b)) => {
                        self.comptime_values
                            .insert(span_key(expr.span), ComptimeVal::Bool(b));
                    }
                    None => {
                        self.errors.push(Diagnostic::semantic_error(
                            "Expression inside בזמן_קומפילציה is not a compile-time constant.",
                            expr.span,
                            "non-constant expression",
                            "בזמן_קומפילציה requires pure constant expressions without I/O or runtime state.",
                        ));
                    }
                }
                (it, p, None)
            }

            ExprKind::Binary { op, left, right } => {
                let (lt, lp) = self.analyze_expr(left);
                let (rt, rp) = self.analyze_expr(right);
                let combined = self.check_purity(lp.combine(rp), expr.span, "binary expression");

                if lt == Type::Error || rt == Type::Error {
                    return (Type::Error, combined, None);
                }

                let res_ty = match op {
                    BinOp::Add => {
                        if lt == Type::String && rt == Type::String {
                            Type::String
                        } else if lt.is_numeric()
                            && rt.is_numeric()
                            && arithmetic_compatible(&lt, &rt)
                        {
                            merge_numeric_type(lt, rt)
                        } else {
                            self.errors.push(Diagnostic::type_mismatch(
                                &lt.display_hebrew(),
                                &rt.display_hebrew(),
                                expr.span,
                                "binary '+'",
                            ));
                            Type::Error
                        }
                    }
                    BinOp::Sub | BinOp::Mul | BinOp::Div => {
                        if lt.is_numeric() && rt.is_numeric() && arithmetic_compatible(&lt, &rt) {
                            merge_numeric_type(lt, rt)
                        } else {
                            self.errors.push(Diagnostic::type_mismatch(
                                &lt.display_hebrew(),
                                &rt.display_hebrew(),
                                expr.span,
                                "arithmetic binary operator",
                            ));
                            Type::Error
                        }
                    }
                    BinOp::Mod => {
                        if lt.is_numeric()
                            && rt.is_numeric()
                            && lt != Type::Float
                            && rt != Type::Float
                            && arithmetic_compatible(&lt, &rt)
                        {
                            merge_numeric_type(lt, rt)
                        } else {
                            self.errors.push(Diagnostic::type_mismatch(
                                "מספר",
                                if lt == Type::Float || rt == Type::Float {
                                    "שבר"
                                } else {
                                    "incompatible type"
                                },
                                expr.span,
                                "modulo '%'",
                            ));
                            Type::Error
                        }
                    }
                    BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor | BinOp::Shl | BinOp::Shr => {
                        if lt.is_integer() && rt.is_integer() {
                            merge_numeric_type(lt, rt)
                        } else {
                            self.errors.push(Diagnostic::type_mismatch(
                                "מספר",
                                if !lt.is_integer() { &lt } else { &rt }
                                    .display_hebrew()
                                    .as_str(),
                                expr.span,
                                "bitwise integer operator",
                            ));
                            Type::Error
                        }
                    }
                    BinOp::Eq | BinOp::Neq => {
                        if types_compatible(&lt, &rt) {
                            Type::Bool
                        } else {
                            self.errors.push(Diagnostic::type_mismatch(
                                &lt.display_hebrew(),
                                &rt.display_hebrew(),
                                expr.span,
                                "equality comparison",
                            ));
                            Type::Error
                        }
                    }
                    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        if lt.is_numeric() && rt.is_numeric() && arithmetic_compatible(&lt, &rt) {
                            Type::Bool
                        } else {
                            self.errors.push(Diagnostic::type_mismatch(
                                &lt.display_hebrew(),
                                &rt.display_hebrew(),
                                expr.span,
                                "ordering comparison",
                            ));
                            Type::Error
                        }
                    }
                    BinOp::And | BinOp::Or => {
                        if lt == Type::Bool && rt == Type::Bool {
                            Type::Bool
                        } else {
                            self.errors.push(Diagnostic::type_mismatch(
                                "בוליאני",
                                if lt != Type::Bool { &lt } else { &rt }
                                    .display_hebrew()
                                    .as_str(),
                                expr.span,
                                "logical operator",
                            ));
                            Type::Error
                        }
                    }
                };
                (res_ty, combined, None)
            }

            ExprKind::Unary { op, operand } => {
                let (ot, op_purity) = self.analyze_expr(operand);
                match op {
                    UnaryOp::Neg => {
                        if ot == Type::Shekel {
                            self.errors.push(Diagnostic::type_error(
                                "Unary negation '-' is invalid on unsigned שקל (uint64_t) fixed-point currency.",
                                expr.span,
                                "unsigned currency negation",
                                "Section 2.2: שקל represents unsigned Agorot integers.",
                            ));
                            (Type::Error, op_purity, None)
                        } else if ot.is_numeric() || ot == Type::Error {
                            (ot, op_purity, None)
                        } else {
                            self.errors.push(Diagnostic::type_mismatch(
                                "מספר",
                                &ot.display_hebrew(),
                                expr.span,
                                "unary '-'",
                            ));
                            (Type::Error, op_purity, None)
                        }
                    }
                    UnaryOp::Not => {
                        if ot == Type::Bool || ot == Type::Error {
                            (Type::Bool, op_purity, None)
                        } else {
                            self.errors.push(Diagnostic::type_mismatch(
                                "בוליאני",
                                &ot.display_hebrew(),
                                expr.span,
                                "unary '!'",
                            ));
                            (Type::Error, op_purity, None)
                        }
                    }
                    UnaryOp::BitNot => {
                        if ot.is_integer() || ot == Type::Error {
                            (ot, op_purity, None)
                        } else {
                            self.errors.push(Diagnostic::type_mismatch(
                                "מספר",
                                &ot.display_hebrew(),
                                expr.span,
                                "bitwise '~'",
                            ));
                            (Type::Error, op_purity, None)
                        }
                    }
                    UnaryOp::Deref => match ot {
                        Type::KosherBox(inner) => (
                            *inner,
                            Purity {
                                has_kosher: true,
                                has_treif: op_purity.has_treif,
                            },
                            None,
                        ),
                        Type::TreifPtr(inner) => (
                            *inner,
                            Purity {
                                has_kosher: op_purity.has_kosher,
                                has_treif: true,
                            },
                            None,
                        ),
                        Type::Error => (Type::Error, op_purity, None),
                        other => {
                            self.errors.push(Diagnostic::type_error(
                                format!(
                                    "Cannot dereference non-pointer type '{}'.",
                                    other.display_hebrew()
                                ),
                                expr.span,
                                "invalid dereference operand",
                                "Dereference requires כשר<T> or טרף_מצביע<T>.",
                            ));
                            (Type::Error, op_purity, None)
                        }
                    },
                    UnaryOp::AddrOf => {
                        let treif_purity = self.check_purity(
                            Purity {
                                has_kosher: op_purity.has_kosher,
                                has_treif: true,
                            },
                            expr.span,
                            "address-of '&'",
                        );
                        match &operand.kind {
                            ExprKind::Ident(_) => (
                                Type::TreifPtr(Box::new(ot.resolve_default())),
                                treif_purity,
                                None,
                            ),
                            _ => {
                                self.errors.push(Diagnostic::semantic_error(
                                    "Address-of operator '&' requires a named variable operand.",
                                    expr.span,
                                    "non-lvalue address-of",
                                    "Take the address of an initialized variable binding.",
                                ));
                                (Type::Error, treif_purity, None)
                            }
                        }
                    }
                }
            }

            ExprKind::Call {
                callee,
                callee_span,
                args,
            } => {
                let sig = self.functions.get(callee).cloned();
                let mut combined_purity = Purity::default();
                let mut arg_types = Vec::new();
                for arg in args {
                    let (at, ap) = self.analyze_expr(arg);
                    combined_purity = combined_purity.combine(ap);
                    arg_types.push((at, arg.span));
                }
                let combined_purity = self.check_purity(
                    combined_purity,
                    expr.span,
                    &format!("call to '{callee}'"),
                );

                match callee.as_str() {
                    "קרא" => {
                        if !arg_types.is_empty() {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Builtin 'קרא()' accepts 0 arguments, got {}.", arg_types.len()),
                                expr.span,
                                "unexpected arguments",
                                "Signature: קרא() -> מחרוזת.",
                            ));
                        }
                        return (Type::String, combined_purity, None);
                    }
                    "קרא_מספר" => {
                        if !arg_types.is_empty() {
                            self.errors.push(Diagnostic::semantic_error(
                                format!(
                                    "Builtin 'קרא_מספר()' accepts 0 arguments, got {}.",
                                    arg_types.len()
                                ),
                                expr.span,
                                "unexpected arguments",
                                "Signature: קרא_מספר() -> מספר.",
                            ));
                        }
                        return (Type::Int, combined_purity, None);
                    }
                    "ארגומנטים" => {
                        if !arg_types.is_empty() {
                            self.errors.push(Diagnostic::semantic_error(
                                format!(
                                    "Builtin 'ארגומנטים()' accepts 0 arguments, got {}.",
                                    arg_types.len()
                                ),
                                expr.span,
                                "unexpected arguments",
                                "Signature: ארגומנטים() -> רשימה<מחרוזת>.",
                            ));
                        }
                        return (Type::List(Box::new(Type::String)), combined_purity, None);
                    }
                    "אורך" => {
                        if arg_types.len() != 1 {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Builtin 'אורך(x)' requires 1 argument, got {}.", arg_types.len()),
                                expr.span,
                                "arity mismatch",
                                "Pass single string, byte vector, buffer, list, or map operand.",
                            ));
                            return (Type::Int, combined_purity, None);
                        }
                        let (at, arg_span) = &arg_types[0];
                        if !matches!(
                            at,
                            Type::String
                                | Type::Bytes
                                | Type::KosherBuffer(_)
                                | Type::List(_)
                                | Type::EmptyList
                                | Type::Map(_, _)
                                | Type::Error
                        ) {
                            self.errors.push(Diagnostic::type_error(
                                format!(
                                    "Builtin 'אורך' expects string, בתים, כשר[T], רשימה<T>, or מפה<K, V>, found '{}'.",
                                    at.display_hebrew()
                                ),
                                *arg_span,
                                "unsupported type for אורך",
                                "Verify operand type.",
                            ));
                        }
                        return (Type::Int, combined_purity, None);
                    }
                    "למחרוזת" => {
                        if arg_types.len() != 1 {
                            self.errors.push(Diagnostic::semantic_error(
                                format!(
                                    "Builtin 'למחרוזת(x)' requires 1 argument, got {}.",
                                    arg_types.len()
                                ),
                                expr.span,
                                "arity mismatch",
                                "Signature: למחרוזת(x) -> מחרוזת.",
                            ));
                            return (Type::String, combined_purity, None);
                        }
                        let (at, arg_span) = &arg_types[0];
                        if !matches!(
                            at,
                            Type::Int
                                | Type::UntypedInt
                                | Type::Float
                                | Type::Shekel
                                | Type::Bool
                                | Type::String
                                | Type::Error
                        ) {
                            self.errors.push(Diagnostic::type_error(
                                format!(
                                    "Builtin 'למחרוזת' does not accept type '{}'.",
                                    at.display_hebrew()
                                ),
                                *arg_span,
                                "unsupported conversion operand",
                                "Use numeric, currency, boolean, or string operand.",
                            ));
                        }
                        return (Type::String, combined_purity, None);
                    }
                    "דחוף" => {
                        if arg_types.len() != 2 {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Builtin 'דחוף(list, item)' requires 2 arguments, got {}.", arg_types.len()),
                                expr.span,
                                "arity mismatch",
                                "Signature: דחוף(רשימה<T>, T) -> ריק.",
                            ));
                            return (Type::Void, combined_purity, None);
                        }
                        if let ExprKind::Ident(lname) = &args[0].kind {
                            if let Some(info) = self.lookup_var(lname) {
                                if info.is_const {
                                    self.errors.push(Diagnostic::const_mutation(
                                        lname,
                                        args[0].span,
                                        info.decl_span,
                                    ));
                                }
                            }
                        }
                        match &arg_types[0].0 {
                            Type::List(elem_ty) => {
                                if !types_compatible(elem_ty, &arg_types[1].0) {
                                    self.errors.push(Diagnostic::type_mismatch(
                                        &elem_ty.display_hebrew(),
                                        &arg_types[1].0.display_hebrew(),
                                        arg_types[1].1,
                                        "דחוף item",
                                    ));
                                }
                            }
                            Type::Error => {}
                            other => {
                                self.errors.push(Diagnostic::type_mismatch(
                                    "רשימה<T>",
                                    &other.display_hebrew(),
                                    arg_types[0].1,
                                    "דחוף target",
                                ));
                            }
                        }
                        return (Type::Void, combined_purity, None);
                    }
                    "שלוף" => {
                        if arg_types.len() != 1 {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Builtin 'שלוף(list)' requires 1 argument, got {}.", arg_types.len()),
                                expr.span,
                                "arity mismatch",
                                "Signature: שלוף(רשימה<T>) -> T.",
                            ));
                            return (Type::Error, combined_purity, None);
                        }
                        if let ExprKind::Ident(lname) = &args[0].kind {
                            if let Some(info) = self.lookup_var(lname) {
                                if info.is_const {
                                    self.errors.push(Diagnostic::const_mutation(
                                        lname,
                                        args[0].span,
                                        info.decl_span,
                                    ));
                                }
                            }
                        }
                        return match &arg_types[0].0 {
                            Type::List(elem_ty) => ((**elem_ty).clone(), combined_purity, None),
                            Type::Error => (Type::Error, combined_purity, None),
                            other => {
                                self.errors.push(Diagnostic::type_mismatch(
                                    "רשימה<T>",
                                    &other.display_hebrew(),
                                    arg_types[0].1,
                                    "שלוף target",
                                ));
                                (Type::Error, combined_purity, None)
                            }
                        };
                    }
                    "מכיל" => {
                        if arg_types.len() != 2 {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Builtin 'מכיל(map, key)' requires 2 arguments, got {}.", arg_types.len()),
                                expr.span,
                                "arity mismatch",
                                "Signature: מכיל(מפה<K, V>, K) -> בוליאני.",
                            ));
                            return (Type::Bool, combined_purity, None);
                        }
                        match &arg_types[0].0 {
                            Type::Map(k_ty, _) => {
                                if !types_compatible(k_ty, &arg_types[1].0) {
                                    self.errors.push(Diagnostic::type_mismatch(
                                        &k_ty.display_hebrew(),
                                        &arg_types[1].0.display_hebrew(),
                                        arg_types[1].1,
                                        "מכיל key",
                                    ));
                                }
                            }
                            Type::Error => {}
                            other => {
                                self.errors.push(Diagnostic::type_mismatch(
                                    "מפה<K, V>",
                                    &other.display_hebrew(),
                                    arg_types[0].1,
                                    "מכיל target",
                                ));
                            }
                        }
                        return (Type::Bool, combined_purity, None);
                    }
                    "קרא_קובץ" => {
                        if arg_types.len() != 1 {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Builtin 'קרא_קובץ(path)' requires 1 argument, got {}.", arg_types.len()),
                                expr.span,
                                "arity mismatch",
                                "Signature: קרא_קובץ(מחרוזת) -> תוצאה<מחרוזת, מחרוזת>.",
                            ));
                        } else if !types_compatible(&Type::String, &arg_types[0].0) {
                            self.errors.push(Diagnostic::type_mismatch(
                                "מחרוזת",
                                &arg_types[0].0.display_hebrew(),
                                arg_types[0].1,
                                "קרא_קובץ path",
                            ));
                        }
                        return (
                            Type::Result(Box::new(Type::String), Box::new(Type::String)),
                            combined_purity,
                            None,
                        );
                    }
                    "כתוב_קובץ" => {
                        if arg_types.len() != 2 {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Builtin 'כתוב_קובץ(path, data)' requires 2 arguments, got {}.", arg_types.len()),
                                expr.span,
                                "arity mismatch",
                                "Signature: כתוב_קובץ(מחרוזת, מחרוזת) -> תוצאה<מספר, מחרוזת>.",
                            ));
                        } else {
                            if !types_compatible(&Type::String, &arg_types[0].0) {
                                self.errors.push(Diagnostic::type_mismatch(
                                    "מחרוזת",
                                    &arg_types[0].0.display_hebrew(),
                                    arg_types[0].1,
                                    "כתוב_קובץ path",
                                ));
                            }
                            if !types_compatible(&Type::String, &arg_types[1].0) {
                                self.errors.push(Diagnostic::type_mismatch(
                                    "מחרוזת",
                                    &arg_types[1].0.display_hebrew(),
                                    arg_types[1].1,
                                    "כתוב_קובץ content",
                                ));
                            }
                        }
                        return (
                            Type::Result(Box::new(Type::Int), Box::new(Type::String)),
                            combined_purity,
                            None,
                        );
                    }
                    "מחק" => {
                        if arg_types.len() != 2 {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Builtin 'מחק(map, key)' requires 2 arguments, got {}.", arg_types.len()),
                                expr.span,
                                "arity mismatch",
                                "Signature: מחק(מפה<K, V>, K) -> בוליאני.",
                            ));
                            return (Type::Bool, combined_purity, None);
                        }
                        if let ExprKind::Ident(mname) = &args[0].kind {
                            if let Some(info) = self.lookup_var(mname) {
                                if info.is_const {
                                    self.errors.push(Diagnostic::const_mutation(
                                        mname,
                                        args[0].span,
                                        info.decl_span,
                                    ));
                                }
                            }
                        }
                        match &arg_types[0].0 {
                            Type::Map(k_ty, _) => {
                                if !types_compatible(k_ty, &arg_types[1].0) {
                                    self.errors.push(Diagnostic::type_mismatch(
                                        &k_ty.display_hebrew(),
                                        &arg_types[1].0.display_hebrew(),
                                        arg_types[1].1,
                                        "מחק key",
                                    ));
                                }
                            }
                            Type::Error => {}
                            other => {
                                self.errors.push(Diagnostic::type_mismatch(
                                    "מפה<K, V>",
                                    &other.display_hebrew(),
                                    arg_types[0].1,
                                    "מחק target",
                                ));
                            }
                        }
                        return (Type::Bool, combined_purity, None);
                    }
                    "מפתחות" => {
                        if arg_types.len() != 1 {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Builtin 'מפתחות(map)' requires 1 argument, got {}.", arg_types.len()),
                                expr.span,
                                "arity mismatch",
                                "Signature: מפתחות(מפה<K, V>) -> רשימה<K>.",
                            ));
                            return (Type::Error, combined_purity, None);
                        }
                        return match &arg_types[0].0 {
                            Type::Map(k_ty, _) => (Type::List(k_ty.clone()), combined_purity, None),
                            Type::Error => (Type::Error, combined_purity, None),
                            other => {
                                self.errors.push(Diagnostic::type_mismatch(
                                    "מפה<K, V>",
                                    &other.display_hebrew(),
                                    arg_types[0].1,
                                    "מפתחות target",
                                ));
                                (Type::Error, combined_purity, None)
                            }
                        };
                    }
                    "רוקן" => {
                        if arg_types.len() != 1 {
                            self.errors.push(Diagnostic::semantic_error(
                                format!("Builtin 'רוקן(list)' requires 1 argument, got {}.", arg_types.len()),
                                expr.span,
                                "arity mismatch",
                                "Signature: רוקן(רשימה<T>) -> ריק.",
                            ));
                            return (Type::Void, combined_purity, None);
                        }
                        if let ExprKind::Ident(lname) = &args[0].kind {
                            if let Some(info) = self.lookup_var(lname) {
                                if info.is_const {
                                    self.errors.push(Diagnostic::const_mutation(
                                        lname,
                                        args[0].span,
                                        info.decl_span,
                                    ));
                                }
                            }
                        }
                        if !matches!(
                            &arg_types[0].0,
                            Type::List(_) | Type::EmptyList | Type::Error
                        ) {
                            self.errors.push(Diagnostic::type_mismatch(
                                "רשימה<T>",
                                &arg_types[0].0.display_hebrew(),
                                arg_types[0].1,
                                "רוקן target",
                            ));
                        }
                        return (Type::Void, combined_purity, None);
                    }
                    other_name => {
                        if let Some((expected_params, ret_ty)) = builtin_fixed_sig(other_name) {
                            if expected_params.len() != arg_types.len() {
                                self.errors.push(Diagnostic::semantic_error(
                                    format!(
                                        "Builtin '{other_name}' expects {} argument(s), got {}.",
                                        expected_params.len(),
                                        arg_types.len()
                                    ),
                                    expr.span,
                                    "arity mismatch",
                                    "Verify stdlib builtin signature.",
                                ));
                            } else {
                                for (idx, (exp_ty, (act_ty, arg_span))) in
                                    expected_params.iter().zip(arg_types.iter()).enumerate()
                                {
                                    if !types_compatible(exp_ty, act_ty) {
                                        self.errors.push(Diagnostic::type_mismatch(
                                            &exp_ty.display_hebrew(),
                                            &act_ty.display_hebrew(),
                                            *arg_span,
                                            &format!("argument {} of '{other_name}'", idx + 1),
                                        ));
                                    }
                                }
                            }
                            return (ret_ty, combined_purity, None);
                        }
                    }
                }

                let Some(sig) = sig else {
                    self.errors.push(Diagnostic::semantic_error(
                        format!("Call to undefined function '{callee}'."),
                        *callee_span,
                        "undefined function",
                        "Verify function identifier or import module via כלול.",
                    ));
                    return (Type::Error, combined_purity, None);
                };

                if sig.params.len() != arg_types.len() {
                    self.errors.push(Diagnostic::semantic_error(
                        format!(
                            "Function '{callee}' expects {} argument(s), got {}.",
                            sig.params.len(),
                            arg_types.len()
                        ),
                        expr.span,
                        "arity mismatch",
                        "Argument count MUST match function signature.",
                    ));
                } else {
                    for (idx, (exp_ty, (act_ty, arg_span))) in
                        sig.params.iter().zip(arg_types.iter()).enumerate()
                    {
                        if !types_compatible(exp_ty, act_ty) {
                            self.errors.push(Diagnostic::type_mismatch(
                                &exp_ty.display_hebrew(),
                                &act_ty.display_hebrew(),
                                *arg_span,
                                &format!("argument {} of '{callee}'", idx + 1),
                            ));
                        }
                    }

                    if !sig.contracts.is_empty() {
                        let mut const_bindings = HashMap::new();
                        for (pname, arg) in sig.param_names.iter().zip(args.iter()) {
                            if let Some(cv) = const_eval(arg, &HashMap::new()) {
                                const_bindings.insert(pname.clone(), cv);
                            }
                        }
                        for contract in &sig.contracts {
                            if const_eval_bool(&contract.cond, &const_bindings) == Some(false) {
                                let detail = contract
                                    .message
                                    .as_deref()
                                    .unwrap_or("precondition violated");
                                self.errors.push(Diagnostic::contract_violation(
                                    format!(
                                        "Call to '{callee}' statically violates נדר contract ({detail})."
                                    ),
                                    expr.span,
                                    "static precondition violation",
                                ));
                            }
                        }
                    }
                }

                (sig.return_type, combined_purity, None)
            }

            ExprKind::Index { target, index } => {
                let (tt, tp) = self.analyze_expr(target);
                let (it, ip) = self.analyze_expr(index);
                let combined = self.check_purity(tp.combine(ip), expr.span, "indexing");

                match tt {
                    Type::KosherBuffer(inner) => {
                        if !it.is_numeric() && it != Type::Error {
                            self.errors.push(Diagnostic::type_mismatch(
                                "מספר",
                                &it.display_hebrew(),
                                index.span,
                                "buffer index",
                            ));
                        }
                        (
                            *inner,
                            Purity {
                                has_kosher: true,
                                has_treif: combined.has_treif,
                            },
                            None,
                        )
                    }
                    Type::List(inner) => {
                        if !it.is_numeric() && it != Type::Error {
                            self.errors.push(Diagnostic::type_mismatch(
                                "מספר",
                                &it.display_hebrew(),
                                index.span,
                                "list index",
                            ));
                        }
                        (*inner, combined, None)
                    }
                    Type::Map(k, v) => {
                        if !types_compatible(&k, &it) {
                            self.errors.push(Diagnostic::type_mismatch(
                                &k.display_hebrew(),
                                &it.display_hebrew(),
                                index.span,
                                "map lookup key",
                            ));
                        }
                        (*v, combined, None)
                    }
                    Type::Error => (Type::Error, combined, None),
                    other => {
                        self.errors.push(Diagnostic::type_error(
                            format!("Type '{}' is not indexable.", other.display_hebrew()),
                            expr.span,
                            "non-indexable expression",
                            "Indexing requires כשר[T], רשימה<T>, or מפה<K, V>.",
                        ));
                        (Type::Error, combined, None)
                    }
                }
            }

            ExprKind::KosherBoxAlloc { elem_type, value } => {
                let (vt, vp) = self.analyze_expr(value);
                let purity = self.check_purity(
                    Purity {
                        has_kosher: true,
                        has_treif: vp.has_treif,
                    },
                    expr.span,
                    "כשר box allocation",
                );

                let inner = if let Some(ast_ty) = elem_type {
                    let expected = self.resolve_type(ast_ty);
                    if !types_compatible(&expected, &vt) {
                        self.errors.push(Diagnostic::type_mismatch(
                            &expected.display_hebrew(),
                            &vt.display_hebrew(),
                            value.span,
                            "כשר allocation value",
                        ));
                    }
                    expected
                } else {
                    vt.resolve_default()
                };

                let pkey = (format!("BOX:{}", inner.display_hebrew()), 0usize);
                if let Some(stack) = self.local_pool.get(&pkey) {
                    if let Some(&rem) = stack.last() {
                        if rem > 0 {
                            self.errors.push(Diagnostic::wasteful_allocation(
                                &format!("כשר<{}>", inner.display_hebrew()),
                                rem,
                                expr.span,
                            ));
                        }
                    }
                }
                let rem = MAX_REUSE_CYCLES.saturating_sub(1);
                (
                    Type::KosherBox(Box::new(inner)),
                    purity,
                    Some((pkey, rem)),
                )
            }

            ExprKind::ReuseKosherBoxAlloc { elem_type, value } => {
                let (vt, vp) = self.analyze_expr(value);
                let purity = self.check_purity(
                    Purity {
                        has_kosher: true,
                        has_treif: vp.has_treif,
                    },
                    expr.span,
                    "מחזר_כשר box allocation",
                );

                let inner = if let Some(ast_ty) = elem_type {
                    let expected = self.resolve_type(ast_ty);
                    if !types_compatible(&expected, &vt) {
                        self.errors.push(Diagnostic::type_mismatch(
                            &expected.display_hebrew(),
                            &vt.display_hebrew(),
                            value.span,
                            "מחזר_כשר allocation value",
                        ));
                    }
                    expected
                } else {
                    vt.resolve_default()
                };

                let pkey = (format!("BOX:{}", inner.display_hebrew()), 0usize);
                let rem = if let Some(stack) = self.local_pool.get_mut(&pkey) {
                    if let Some(avail) = stack.pop() {
                        avail.saturating_sub(1)
                    } else {
                        MAX_REUSE_CYCLES.saturating_sub(1)
                    }
                } else {
                    MAX_REUSE_CYCLES.saturating_sub(1)
                };
                (
                    Type::KosherBox(Box::new(inner)),
                    purity,
                    Some((pkey, rem)),
                )
            }

            ExprKind::KosherBufferAlloc { elem_type, size } => {
                let (st, sp) = self.analyze_expr(size);
                let purity = self.check_purity(
                    Purity {
                        has_kosher: true,
                        has_treif: sp.has_treif,
                    },
                    expr.span,
                    "כשר buffer allocation",
                );
                if !types_compatible(&Type::Int, &st) {
                    self.errors.push(Diagnostic::type_mismatch(
                        "מספר",
                        &st.display_hebrew(),
                        size.span,
                        "כשר buffer capacity",
                    ));
                }
                let inner = self.resolve_type(elem_type);
                let sc = match const_eval(size, &HashMap::new()) {
                    Some(ConstEval::Int(n)) => pool_size_class(n),
                    _ => usize::MAX,
                };
                let pkey = (format!("BUF:{}", inner.display_hebrew()), sc);
                if let Some(stack) = self.local_pool.get(&pkey) {
                    if let Some(&rem) = stack.last() {
                        if rem > 0 {
                            self.errors.push(Diagnostic::wasteful_allocation(
                                &format!("כשר[{}](class={})", inner.display_hebrew(), sc),
                                rem,
                                expr.span,
                            ));
                        }
                    }
                }
                let rem = MAX_REUSE_CYCLES.saturating_sub(1);
                (
                    Type::KosherBuffer(Box::new(inner)),
                    purity,
                    Some((pkey, rem)),
                )
            }

            ExprKind::ReuseKosherBufferAlloc { elem_type, size } => {
                let (st, sp) = self.analyze_expr(size);
                let purity = self.check_purity(
                    Purity {
                        has_kosher: true,
                        has_treif: sp.has_treif,
                    },
                    expr.span,
                    "מחזר_כשר buffer allocation",
                );
                if !types_compatible(&Type::Int, &st) {
                    self.errors.push(Diagnostic::type_mismatch(
                        "מספר",
                        &st.display_hebrew(),
                        size.span,
                        "מחזר_כשר buffer capacity",
                    ));
                }
                let inner = self.resolve_type(elem_type);
                let sc = match const_eval(size, &HashMap::new()) {
                    Some(ConstEval::Int(n)) => pool_size_class(n),
                    _ => usize::MAX,
                };
                let pkey = (format!("BUF:{}", inner.display_hebrew()), sc);
                let rem = if let Some(stack) = self.local_pool.get_mut(&pkey) {
                    if let Some(avail) = stack.pop() {
                        avail.saturating_sub(1)
                    } else {
                        MAX_REUSE_CYCLES.saturating_sub(1)
                    }
                } else {
                    MAX_REUSE_CYCLES.saturating_sub(1)
                };
                (
                    Type::KosherBuffer(Box::new(inner)),
                    purity,
                    Some((pkey, rem)),
                )
            }

            ExprKind::TreifPtrMake { elem_type, arg } => {
                let (at, ap) = self.analyze_expr(arg);
                let purity = self.check_purity(
                    Purity {
                        has_kosher: ap.has_kosher,
                        has_treif: true,
                    },
                    expr.span,
                    "טרף_מצביע construction",
                );

                let inner = match (elem_type, at) {
                    (Some(ast_ty), Type::TreifPtr(inner_at))
                    | (Some(ast_ty), Type::KosherBox(inner_at)) => {
                        let expected = self.resolve_type(ast_ty);
                        if !types_compatible(&expected, &inner_at) {
                            self.errors.push(Diagnostic::type_mismatch(
                                &expected.display_hebrew(),
                                &inner_at.display_hebrew(),
                                arg.span,
                                "טרף_מצביע pointee type",
                            ));
                        }
                        expected
                    }
                    (Some(ast_ty), other) => {
                        if !other.is_numeric() && other != Type::Error {
                            self.errors.push(Diagnostic::type_error(
                                format!(
                                    "Cannot construct טרף_מצביע from '{}'.",
                                    other.display_hebrew()
                                ),
                                arg.span,
                                "invalid pointer initializer",
                                "Expected pointer or integer address operand.",
                            ));
                        }
                        self.resolve_type(ast_ty)
                    }
                    (None, Type::TreifPtr(inner_at)) | (None, Type::KosherBox(inner_at)) => {
                        *inner_at
                    }
                    (None, other) => {
                        if !other.is_numeric() && other != Type::Error {
                            self.errors.push(Diagnostic::type_error(
                                format!(
                                    "Cannot infer pointee type for טרף_מצביע from '{}'.",
                                    other.display_hebrew()
                                ),
                                arg.span,
                                "missing pointer type parameter",
                                "Annotate type via טרף_מצביע<Type>(expr).",
                            ));
                        }
                        Type::Int
                    }
                };

                (Type::TreifPtr(Box::new(inner)), purity, None)
            }

            ExprKind::HechsherCast { expr: inner } => {
                let prev = self.inside_hechsher;
                self.inside_hechsher = true;
                let (ty, _) = self.analyze_expr(inner);
                self.inside_hechsher = prev;
                (ty, Purity::default(), None)
            }

            ExprKind::Tzedakah { arg } => {
                let (at, ap) = self.analyze_expr(arg);
                let ap = self.check_purity(ap, expr.span, "צדקה argument");

                match &arg.kind {
                    ExprKind::Ident(name) => {
                        if let Some(info) = self.lookup_var(name).cloned() {
                            if info.is_const && info.ty.is_numeric() {
                                self.errors.push(Diagnostic::const_mutation(
                                    name,
                                    arg.span,
                                    info.decl_span,
                                ));
                            }
                        }
                        match at {
                            Type::Int | Type::UntypedInt => (Type::Int, ap, None),
                            Type::Shekel => (Type::Shekel, ap, None),
                            Type::KosherBuffer(_) => (Type::Int, ap, None),
                            Type::Error => (Type::Error, ap, None),
                            other => {
                                self.errors.push(Diagnostic::type_error(
                                    format!(
                                        "צדקה accepts מספר, שקל, or כשר[T], found '{}'.",
                                        other.display_hebrew()
                                    ),
                                    arg.span,
                                    "invalid צדקה operand",
                                    "Section 2.2: צדקה requires numeric, currency, or buffer argument.",
                                ));
                                (Type::Error, ap, None)
                            }
                        }
                    }
                    _ => {
                        if at.is_numeric() && at != Type::Float {
                            (at.resolve_default(), ap, None)
                        } else if at == Type::Error {
                            (Type::Error, ap, None)
                        } else {
                            self.errors.push(Diagnostic::type_error(
                                format!(
                                    "צדקה accepts מספר, שקל, or כשר[T], found '{}'.",
                                    at.display_hebrew()
                                ),
                                arg.span,
                                "invalid צדקה operand",
                                "Section 2.2: צדקה requires numeric, currency, or buffer argument.",
                            ));
                            (Type::Error, ap, None)
                        }
                    }
                }
            }

            ExprKind::TypeCast { target, expr: inner } => {
                let (it, ip) = self.analyze_expr(inner);
                let target_ty = self.resolve_type(target);
                if it != Type::Error && !it.is_numeric() {
                    self.errors.push(Diagnostic::type_mismatch(
                        &target_ty.display_hebrew(),
                        &it.display_hebrew(),
                        inner.span,
                        "explicit numeric conversion",
                    ));
                }
                (target_ty, ip, None)
            }
        }
    }
}

fn intersect_pools(
    a: &HashMap<PoolKey, Vec<u32>>,
    b: &HashMap<PoolKey, Vec<u32>>,
) -> HashMap<PoolKey, Vec<u32>> {
    let mut out = HashMap::new();
    for (k, sa) in a {
        if let Some(sb) = b.get(k) {
            let n = sa.len().min(sb.len());
            if n > 0 {
                let mut merged = Vec::with_capacity(n);
                for i in 0..n {
                    merged.push(sa[i].max(sb[i]));
                }
                out.insert(k.clone(), merged);
            }
        }
    }
    out
}

struct MinyanTaskInspector<'a> {
    analyzer: &'a mut Analyzer,
    outer_depth: usize,
    declared_local: HashSet<String>,
    shabbat_span: Option<Span>,
    outer_mutations: Vec<(Span, String)>,
}

impl<'a> MinyanTaskInspector<'a> {
    fn is_outer_var(&self, name: &str) -> bool {
        if self.declared_local.contains(name) {
            return false;
        }
        if let Some((depth, _)) = self.analyzer.lookup_var_with_depth(name) {
            depth < self.outer_depth
        } else {
            false
        }
    }

    fn inspect_block(&mut self, block: &Block) {
        for s in &block.stmts {
            self.inspect_stmt(s);
        }
    }

    fn inspect_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::VarDecl { name, init, .. } => {
                if let Some(e) = init {
                    self.inspect_expr(e);
                }
                self.declared_local.insert(name.clone());
            }
            Stmt::Assign {
                target,
                value,
                span,
                ..
            } => {
                self.inspect_expr(value);
                let tname = match target {
                    LValue::Ident { name, .. }
                    | LValue::Index { name, .. }
                    | LValue::Deref { name, .. } => name,
                    LValue::Field { target, .. } => target,
                };
                if self.is_outer_var(tname) {
                    self.outer_mutations.push((*span, tname.clone()));
                }
            }
            Stmt::If {
                cond,
                then_block,
                else_branch,
                ..
            } => {
                self.inspect_expr(cond);
                self.inspect_block(then_block);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::Block(b) => self.inspect_block(b),
                        ElseBranch::If(nested) => self.inspect_stmt(nested),
                    }
                }
            }
            Stmt::While { cond, body, .. } => {
                self.inspect_expr(cond);
                self.inspect_block(body);
            }
            Stmt::For {
                var_name,
                iterable,
                body,
                ..
            } => {
                self.inspect_expr(iterable);
                self.declared_local.insert(var_name.clone());
                self.inspect_block(body);
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                self.inspect_expr(scrutinee);
                for a in arms {
                    self.inspect_block(&a.body);
                }
            }
            Stmt::Neder { cond, .. } => self.inspect_expr(cond),
            Stmt::Minyan { tasks, .. } => {
                for t in tasks {
                    self.inspect_block(t);
                }
            }
            Stmt::HechsherBlock { body, .. } => self.inspect_block(body),
            Stmt::Return { value, .. } => {
                if let Some(e) = value {
                    self.inspect_expr(e);
                }
            }
            Stmt::Print { args, .. } => {
                for a in args {
                    self.inspect_expr(a);
                }
            }
            Stmt::Clean { var_name, span, .. } => {
                if self.is_outer_var(var_name) {
                    self.outer_mutations.push((*span, var_name.clone()));
                    self.analyzer.errors.push(Diagnostic::kashrut_error(
                        format!(
                            "Cannot release parent-scope resource '{var_name}' inside concurrent משימה."
                        ),
                        *span,
                        "concurrent resource release",
                        None,
                        "Release owned כשר allocations within their originating task.",
                    ));
                }
            }
            Stmt::Shabbat {
                duration_ms, span, ..
            } => {
                if self.shabbat_span.is_none() {
                    self.shabbat_span = Some(*span);
                }
                self.inspect_expr(duration_ms);
            }
            Stmt::ExprStmt { expr, .. } => self.inspect_expr(expr),
            Stmt::Block(b) => self.inspect_block(b),
            Stmt::Break { .. } | Stmt::Continue { .. } => {}
        }
    }

    fn inspect_expr(&mut self, expr: &Expr) {
        match &expr.kind {
            ExprKind::Tzedakah { arg } => {
                if let ExprKind::Ident(name) = &arg.kind {
                    if self.is_outer_var(name) {
                        self.outer_mutations.push((expr.span, name.clone()));
                    }
                }
                self.inspect_expr(arg);
            }
            ExprKind::Call { callee, args, .. } => {
                if (callee == "דחוף"
                    || callee == "שלוף"
                    || callee == "מחק"
                    || callee == "רוקן"
                    || callee == "דחוף_בית")
                    && !args.is_empty()
                {
                    if let ExprKind::Ident(name) = &args[0].kind {
                        if self.is_outer_var(name) {
                            self.outer_mutations.push((expr.span, name.clone()));
                        }
                    }
                }
                for a in args {
                    self.inspect_expr(a);
                }
            }
            ExprKind::Binary { left, right, .. } | ExprKind::Range { start: left, end: right } => {
                self.inspect_expr(left);
                self.inspect_expr(right);
            }
            ExprKind::Unary { operand, .. }
            | ExprKind::FieldAccess { target: operand, .. }
            | ExprKind::TryPropagate { expr: operand }
            | ExprKind::Comptime { expr: operand }
            | ExprKind::KosherBoxAlloc { value: operand, .. }
            | ExprKind::ReuseKosherBoxAlloc { value: operand, .. }
            | ExprKind::KosherBufferAlloc { size: operand, .. }
            | ExprKind::ReuseKosherBufferAlloc { size: operand, .. }
            | ExprKind::TreifPtrMake { arg: operand, .. }
            | ExprKind::HechsherCast { expr: operand }
            | ExprKind::TypeCast { expr: operand, .. }
            | ExprKind::ResultOk { value: operand }
            | ExprKind::ResultErr { error: operand } => self.inspect_expr(operand),
            ExprKind::Index { target, index } => {
                self.inspect_expr(target);
                self.inspect_expr(index);
            }
            ExprKind::ListLit { elements } => {
                for e in elements {
                    self.inspect_expr(e);
                }
            }
            ExprKind::StructInit { fields, .. } => {
                for (_, _, e) in fields {
                    self.inspect_expr(e);
                }
            }
            ExprKind::EnumInit { payload, .. } => {
                if let Some(p) = payload {
                    self.inspect_expr(p);
                }
            }
            ExprKind::IntLit(_)
            | ExprKind::FloatLit(_)
            | ExprKind::GematriaLit { .. }
            | ExprKind::StringLit(_)
            | ExprKind::BoolLit(_)
            | ExprKind::Ident(_)
            | ExprKind::ListNew { .. }
            | ExprKind::MapNew { .. } => {}
        }
    }
}

fn block_always_terminates(block: &Block) -> bool {
    block.stmts.iter().any(stmt_always_terminates)
}

fn stmt_always_terminates(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Return { .. } | Stmt::Break { .. } | Stmt::Continue { .. } => true,
        Stmt::Block(b) | Stmt::HechsherBlock { body: b, .. } => block_always_terminates(b),
        Stmt::If {
            then_block,
            else_branch: Some(eb),
            ..
        } => {
            let else_term = match eb {
                ElseBranch::Block(b) => block_always_terminates(b),
                ElseBranch::If(s) => stmt_always_terminates(s),
            };
            block_always_terminates(then_block) && else_term
        }
        _ => false,
    }
}

fn merge_numeric_type(a: Type, b: Type) -> Type {
    match (a, b) {
        (Type::Float, _) | (_, Type::Float) => Type::Float,
        (Type::Shekel, _) | (_, Type::Shekel) => Type::Shekel,
        (Type::Int, _) | (_, Type::Int) => Type::Int,
        (Type::UntypedInt, Type::UntypedInt) => Type::UntypedInt,
        _ => Type::Int,
    }
}

fn merge_branch_scopes(then_scopes: &[Scope], else_scopes: &[Scope]) -> Vec<Scope> {
    let mut merged = Vec::with_capacity(then_scopes.len());
    for (idx, t_scope) in then_scopes.iter().enumerate() {
        let Some(e_scope) = else_scopes.get(idx) else {
            merged.push(t_scope.clone());
            continue;
        };
        let mut out_scope = Scope {
            vars: HashMap::new(),
            order: t_scope.order.clone(),
        };
        for name in &t_scope.order {
            if let (Some(tv), Some(ev)) = (t_scope.vars.get(name), e_scope.vars.get(name)) {
                let mut mv = tv.clone();
                mv.initialized = tv.initialized && ev.initialized;
                mv.reported_leak = tv.reported_leak && ev.reported_leak;
                mv.remaining_reuses = tv.remaining_reuses.min(ev.remaining_reuses);
                mv.kosher_state = match (tv.kosher_state, ev.kosher_state) {
                    (
                        Some(KosherAllocState::Alive { alloc_span }),
                        Some(KosherAllocState::Alive { .. }),
                    ) => Some(KosherAllocState::Alive { alloc_span }),
                    (
                        Some(KosherAllocState::Cleaned { clean_span }),
                        Some(KosherAllocState::Cleaned { .. }),
                    ) => Some(KosherAllocState::Cleaned { clean_span }),
                    (
                        Some(KosherAllocState::Alive { alloc_span }),
                        Some(KosherAllocState::Cleaned { clean_span }),
                    )
                    | (
                        Some(KosherAllocState::Cleaned { clean_span }),
                        Some(KosherAllocState::Alive { alloc_span }),
                    ) => Some(KosherAllocState::MaybeCleaned {
                        alloc_span,
                        clean_span,
                    }),
                    (Some(KosherAllocState::MaybeCleaned { alloc_span, clean_span }), _)
                    | (_, Some(KosherAllocState::MaybeCleaned { alloc_span, clean_span })) => {
                        Some(KosherAllocState::MaybeCleaned {
                            alloc_span,
                            clean_span,
                        })
                    }
                    (Some(KosherAllocState::Alive { alloc_span }), None)
                    | (None, Some(KosherAllocState::Alive { alloc_span })) => {
                        Some(KosherAllocState::Alive { alloc_span })
                    }
                    (Some(s), None) | (None, Some(s)) => Some(s),
                    (None, None) => None,
                };
                out_scope.vars.insert(name.clone(), mv);
            }
        }
        merged.push(out_scope);
    }
    merged
}

#[allow(dead_code)]
pub fn analyze(program: &Program) -> Result<SemanticInfo, Vec<Diagnostic>> {
    match analyze_with_origins(program, &HashMap::new()) {
        Ok(sem) => Ok(sem),
        Err(list) => Err(list.into_iter().map(|(_, d)| d).collect()),
    }
}

pub fn analyze_with_origins(
    program: &Program,
    fn_files: &HashMap<String, String>,
) -> Result<SemanticInfo, Vec<(Option<String>, Diagnostic)>> {
    let mut analyzer = Analyzer::new();
    analyzer.analyze_program(program);

    if !analyzer.errors.is_empty() {
        let mut tagged: Vec<(Option<String>, Diagnostic)> = analyzer
            .errors
            .into_iter()
            .map(|d| (None, d))
            .collect();
        for (range, fn_name) in analyzer.fn_error_ranges {
            if let Some(file) = fn_files.get(&fn_name) {
                for item in tagged.get_mut(range).into_iter().flatten() {
                    item.0 = Some(file.clone());
                }
            }
        }
        return Err(tagged);
    }

    let fn_sigs = analyzer
        .functions
        .into_iter()
        .map(|(k, v)| (k, (v.params, v.return_type)))
        .collect();
    Ok(SemanticInfo {
        var_types: analyzer.var_types,
        fn_sigs,
        structs: analyzer.structs,
        enums: analyzer.enums,
        comptime_values: analyzer.comptime_values,
    })
}

fn builtin_fixed_sig(name: &str) -> Option<(Vec<Type>, Type)> {
    let str_list = || Type::List(Box::new(Type::String));
    let int_list = || Type::List(Box::new(Type::Int));
    let res_int = || Type::Result(Box::new(Type::Int), Box::new(Type::String));
    let res_str = || Type::Result(Box::new(Type::String), Box::new(Type::String));
    let res_str_list = || Type::Result(Box::new(str_list()), Box::new(Type::String));

    match name {
        // Cryptography, hashing & Gematria digest proofs
        "בלייק3" => Some((vec![Type::String], Type::String)),
        "בלייק3_בתים" => Some((vec![Type::Bytes], Type::Bytes)),
        "בלייק3_מחרוזת_לבתים" => Some((vec![Type::String], Type::Bytes)),
        "שא256" => Some((vec![Type::String], Type::String)),
        "שא256_בתים" => Some((vec![Type::Bytes], Type::Bytes)),
        "סכום_גימטריה_גיבוב" => Some((vec![Type::String], Type::Int)),
        "צור_מפתח" => Some((vec![], Type::String)),
        "מפתח_מזרע" => Some((vec![Type::String], Type::String)),
        "מפתח_ציבורי" => Some((vec![Type::String], Type::String)),
        "כתובת_מפתח" => Some((vec![Type::String], Type::String)),
        "אמת_כתובת" => Some((vec![Type::String], Type::Bool)),
        "חתום" => Some((vec![Type::String, Type::String], Type::String)),
        "אמת_חתימה" => Some((
            vec![Type::String, Type::String, Type::String],
            Type::Bool,
        )),
        "בדוק_קושי" => Some((vec![Type::String, Type::Int], Type::Bool)),
        // Byte vectors & fixed-point Shekel conversions
        "בתים_ריקים" => Some((vec![], Type::Bytes)),
        "בתים_ממחרוזת" => Some((vec![Type::String], Type::Bytes)),
        "בתים_למחרוזת" => Some((vec![Type::Bytes], Type::String)),
        "בתים_מהקס" => Some((vec![Type::String], Type::Bytes)),
        "בתים_להקס" => Some((vec![Type::Bytes], Type::String)),
        "סכום_בתים" => Some((vec![Type::Bytes], Type::Int)),
        "דחוף_בית" => Some((vec![Type::Bytes, Type::Int], Type::Void)),
        "בית_במקום" => Some((vec![Type::Bytes, Type::Int], Type::Int)),
        "ערך_שקל" => Some((vec![Type::Shekel], Type::Int)),
        "צור_שקל" => Some((vec![Type::Int], Type::Shekel)),
        // Tea-Bag Object Pool telemetry & Host Hardware Telemetry
        "סטטיסטיקת_מאגר" => Some((vec![], int_list())),
        "טמפרטורת_מעבד_עשיריות" => Some((vec![], Type::Int)),
        "עומס_מעבד_עשיריות" => Some((vec![], Type::Int)),
        // Binary Codec & Non-Blocking TCP P2P
        "ארוז_בינארי" => Some((vec![str_list()], Type::String)),
        "פרוק_בינארי" => Some((vec![Type::String], res_str_list())),
        "האזן_רשת" => Some((vec![Type::String, Type::Int], res_int())),
        "קבל_חיבור" => Some((vec![Type::Int, Type::Int], res_int())),
        "התחבר_רשת" => Some((vec![Type::String, Type::Int, Type::Int], res_int())),
        "שלח_חבילה" => Some((vec![Type::Int, Type::String], res_int())),
        "קבל_חבילה" => Some((vec![Type::Int, Type::Int], res_str())),
        "בחר_רשת" => Some((vec![int_list(), Type::Int], int_list())),
        "סגור_רשת" => Some((vec![Type::Int], Type::Void)),
        // Clock, Concurrency & Processes
        "זמן_עכשיו" => Some((vec![], Type::Int)),
        "זמן_מילי" => Some((vec![], Type::Int)),
        "שעת_שבת_UTC" => Some((vec![Type::Int], Type::Bool)),
        "בדוק_שבת_UTC" => Some((vec![], Type::Bool)),
        "שינה" => Some((vec![Type::Int], Type::Void)),
        "צור_מנעול" => Some((vec![], Type::Int)),
        "נעל" => Some((vec![Type::Int], Type::Void)),
        "שחרר" => Some((vec![Type::Int], Type::Void)),
        "צור_ערוץ" => Some((vec![], Type::Int)),
        "שלח_לערוץ" => Some((vec![Type::Int, Type::String], Type::Void)),
        "קבל_מערוץ" => Some((vec![Type::Int, Type::Int], res_str())),
        "הפעל_תהליך" => Some((vec![Type::String, str_list()], res_int())),
        "הרוג_תהליך" => Some((vec![Type::Int], Type::Void)),
        // Strings & Persistent Disk I/O
        "פצל" => Some((vec![Type::String, Type::String], str_list())),
        "חבר" => Some((vec![str_list(), Type::String], Type::String)),
        "תת_מחרוזת" => Some((vec![Type::String, Type::Int, Type::Int], Type::String)),
        "המר_למספר" => Some((vec![Type::String], res_int())),
        "הוסף_לקובץ" => Some((vec![Type::String, Type::String], res_int())),
        "כתוב_אטומי" => Some((vec![Type::String, Type::String], res_int())),
        "קיים_קובץ" => Some((vec![Type::String], Type::Bool)),
        "צור_תיקייה" => Some((vec![Type::String], res_int())),
        // Wallet Encryption KDF, UPnP IGD Port Mapping & Dashboard HTTP
        "הצפן_סוד" => Some((vec![Type::String, Type::String], res_str())),
        "פענח_סוד" => Some((vec![Type::String, Type::String], res_str())),
        "מפה_פורט_upnp" => Some((vec![Type::Int, Type::Int], res_str())),
        "גלה_כתובת_stun" => Some((vec![Type::String, Type::Int], res_str())),
        "קרא_בקשת_http" => Some((vec![Type::Int, Type::Int], res_str())),
        "קרא_בקשת_http_מלאה" => Some((vec![Type::Int, Type::Int], res_str_list())),
        "שלח_תשובת_http" => Some((vec![Type::Int, Type::Int, Type::String, Type::String], res_int())),
        "קרא_קובץ_רשת_סטטי" => Some((vec![Type::String, Type::String], res_str())),
        "הוסף_רשומה_ממוסגרת" => Some((vec![Type::String, Type::String], res_int())),
        "קרא_רשומות_ממוסגרות" => Some((vec![Type::String], res_str_list())),
        "גלה_זרעי_dns" => Some((vec![Type::String, Type::Int], res_str_list())),
        "משוך_רשימת_זרעים" => Some((vec![Type::String], res_str())),
        "דף_לוח_בקרה_html" => Some((vec![], Type::String)),
        _ => None,
    }
}
