use crate::diagnostics::Span;

#[derive(Debug, Clone)]
pub struct Program {
    pub pilpul_enabled: bool,
    pub pilpul_span: Option<Span>,
    pub includes: Vec<IncludeDecl>,
    pub structs: Vec<StructDecl>,
    pub enums: Vec<EnumDecl>,
    pub functions: Vec<FunctionDecl>,
}

#[derive(Debug, Clone)]
pub struct IncludeDecl {
    pub module: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct StructDecl {
    pub name: String,
    pub name_span: Span,
    pub fields: Vec<StructField>,
    #[allow(dead_code)]
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct StructField {
    pub name: String,
    pub ty: TypeExpr,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct EnumDecl {
    pub name: String,
    pub name_span: Span,
    pub variants: Vec<EnumVariant>,
    #[allow(dead_code)]
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct EnumVariant {
    pub name: String,
    pub payload: Option<TypeExpr>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ContractClause {
    pub cond: Expr,
    pub message: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct FunctionDecl {
    pub name: String,
    pub name_span: Span,
    pub params: Vec<Param>,
    pub return_type: TypeExpr,
    pub contracts: Vec<ContractClause>,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Param {
    pub name: String,
    pub ty: TypeExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeExpr {
    Int,
    Float,
    Shekel,
    String,
    Bytes,
    Bool,
    Void,
    KosherBox(Box<TypeExpr>),
    KosherBuffer(Box<TypeExpr>),
    TreifPtr(Box<TypeExpr>),
    Result(Box<TypeExpr>, Box<TypeExpr>),
    List(Box<TypeExpr>),
    Map(Box<TypeExpr>, Box<TypeExpr>),
    Named(String, Span),
}

#[derive(Debug, Clone)]
pub struct Block {
    pub stmts: Vec<Stmt>,
    #[allow(dead_code)]
    pub span: Span,
    pub end_span: Span,
}

#[derive(Debug, Clone)]
pub enum ElseBranch {
    Block(Block),
    If(Box<Stmt>),
}

#[derive(Debug, Clone)]
pub enum Pattern {
    Wildcard(#[allow(dead_code)] Span),
    Bool(TriBoolLit, Span),
    Int(i64, Span),
    Str(String, Span),
    ResultOk {
        binding: Option<String>,
        span: Span,
    },
    ResultErr {
        binding: Option<String>,
        span: Span,
    },
    EnumVariant {
        enum_name: Option<String>,
        variant: String,
        binding: Option<String>,
        span: Span,
    },
}

#[derive(Debug, Clone)]
pub struct MatchArm {
    pub pattern: Pattern,
    pub body: Block,
    #[allow(dead_code)]
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    VarDecl {
        name: String,
        name_span: Span,
        ty: Option<TypeExpr>,
        init: Option<Expr>,
        is_const: bool,
        span: Span,
    },
    Assign {
        target: LValue,
        op: AssignOp,
        value: Expr,
        span: Span,
    },
    If {
        cond: Expr,
        then_block: Block,
        else_branch: Option<ElseBranch>,
        span: Span,
    },
    While {
        cond: Expr,
        body: Block,
        span: Span,
    },
    For {
        var_name: String,
        var_span: Span,
        iterable: Expr,
        body: Block,
        #[allow(dead_code)]
        span: Span,
    },
    Match {
        scrutinee: Expr,
        arms: Vec<MatchArm>,
        span: Span,
    },
    Neder {
        cond: Expr,
        message: Option<String>,
        span: Span,
    },
    Minyan {
        tasks: Vec<Block>,
        #[allow(dead_code)]
        span: Span,
    },
    HechsherBlock {
        body: Block,
        #[allow(dead_code)]
        span: Span,
    },
    Break {
        span: Span,
    },
    Continue {
        span: Span,
    },
    Return {
        value: Option<Expr>,
        span: Span,
    },
    Print {
        args: Vec<Expr>,
        #[allow(dead_code)]
        span: Span,
    },
    Clean {
        var_name: String,
        var_span: Span,
        span: Span,
    },
    Shabbat {
        duration_ms: Expr,
        #[allow(dead_code)]
        span: Span,
    },
    ExprStmt {
        expr: Expr,
        #[allow(dead_code)]
        span: Span,
    },
    Block(Block),
}

#[derive(Debug, Clone)]
pub enum LValue {
    Ident {
        name: String,
        span: Span,
    },
    Index {
        name: String,
        name_span: Span,
        index: Expr,
        span: Span,
    },
    Field {
        target: String,
        target_span: Span,
        field: String,
        field_span: Span,
        span: Span,
    },
    Deref {
        name: String,
        name_span: Span,
        span: Span,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssignOp {
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriBoolLit {
    True,
    False,
    Maybe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
    BitNot,
    Deref,
    AddrOf,
}

#[derive(Debug, Clone)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum ExprKind {
    IntLit(i64),
    FloatLit(f64),
    GematriaLit {
        raw: String,
        value: i64,
    },
    StringLit(String),
    BoolLit(TriBoolLit),
    Ident(String),
    Range {
        start: Box<Expr>,
        end: Box<Expr>,
    },
    ListLit {
        elements: Vec<Expr>,
    },
    ListNew {
        elem_type: TypeExpr,
    },
    MapNew {
        key_type: TypeExpr,
        val_type: TypeExpr,
    },
    StructInit {
        name: String,
        fields: Vec<(String, Span, Expr)>,
    },
    EnumInit {
        enum_name: String,
        variant: String,
        payload: Option<Box<Expr>>,
    },
    ResultOk {
        value: Box<Expr>,
    },
    ResultErr {
        error: Box<Expr>,
    },
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Unary {
        op: UnaryOp,
        operand: Box<Expr>,
    },
    Call {
        callee: String,
        callee_span: Span,
        args: Vec<Expr>,
    },
    Index {
        target: Box<Expr>,
        index: Box<Expr>,
    },
    FieldAccess {
        target: Box<Expr>,
        field: String,
        field_span: Span,
    },
    TryPropagate {
        expr: Box<Expr>,
    },
    Comptime {
        expr: Box<Expr>,
    },
    KosherBoxAlloc {
        elem_type: Option<TypeExpr>,
        value: Box<Expr>,
    },
    KosherBufferAlloc {
        elem_type: TypeExpr,
        size: Box<Expr>,
    },
    ReuseKosherBoxAlloc {
        elem_type: Option<TypeExpr>,
        value: Box<Expr>,
    },
    ReuseKosherBufferAlloc {
        elem_type: TypeExpr,
        size: Box<Expr>,
    },
    TreifPtrMake {
        elem_type: Option<TypeExpr>,
        arg: Box<Expr>,
    },
    HechsherCast {
        expr: Box<Expr>,
    },
    Tzedakah {
        arg: Box<Expr>,
    },
    TypeCast {
        target: TypeExpr,
        expr: Box<Expr>,
    },
}
