use std::collections::{HashMap, HashSet};
use std::fmt::Write;

use crate::ast::*;
use crate::kashrut_pool_analyzer::{resolve_type_with_defs, span_key, ComptimeVal, SemanticInfo, Type};

struct CodeGenerator<'a> {
    sem: &'a SemanticInfo,
    out: String,
    indent: usize,
    scopes: Vec<HashMap<String, Type>>,
    temp_counter: usize,
    pending_stmts: Vec<String>,
    fn_ret_ty: Type,
    mutated_params: HashSet<(String, usize)>,
}

impl<'a> CodeGenerator<'a> {
    fn new(sem: &'a SemanticInfo) -> Self {
        Self {
            sem,
            out: String::new(),
            indent: 0,
            scopes: Vec::new(),
            temp_counter: 0,
            pending_stmts: Vec::new(),
            fn_ret_ty: Type::Void,
            mutated_params: HashSet::new(),
        }
    }

    fn push_line(&mut self, line: &str) {
        for _ in 0..self.indent {
            self.out.push_str("    ");
        }
        self.out.push_str(line);
        self.out.push('\n');
    }

    fn flush_pending(&mut self) {
        let stmts = std::mem::take(&mut self.pending_stmts);
        for s in stmts {
            self.push_line(&s);
        }
    }

    fn next_temp(&mut self) -> String {
        self.temp_counter += 1;
        format!("jpp_tmp_{}", self.temp_counter)
    }

    fn lookup_var_type(&self, name: &str) -> Type {
        for scope in self.scopes.iter().rev() {
            if let Some(ty) = scope.get(name) {
                return ty.clone();
            }
        }
        Type::Int
    }

    fn resolve_ast_type(&self, te: &TypeExpr) -> Type {
        resolve_type_with_defs(te, &self.sem.structs, &self.sem.enums)
    }

    fn infer_expr_type(&self, expr: &Expr) -> Type {
        match &expr.kind {
            ExprKind::IntLit(_) | ExprKind::GematriaLit { .. } => Type::UntypedInt,
            ExprKind::FloatLit(_) => Type::Float,
            ExprKind::StringLit(_) => Type::String,
            ExprKind::BoolLit(_) => Type::Bool,
            ExprKind::Ident(name) => self.lookup_var_type(name),
            ExprKind::Range { .. } => Type::Range,
            ExprKind::ListLit { elements } => {
                if elements.is_empty() {
                    Type::EmptyList
                } else {
                    let mut first = self.infer_expr_type(&elements[0]);
                    for e in &elements[1..] {
                        let t = self.infer_expr_type(e);
                        if first == Type::UntypedInt && t != Type::UntypedInt {
                            first = t;
                        }
                    }
                    Type::List(Box::new(first.resolve_default()))
                }
            }
            ExprKind::ListNew { elem_type } => {
                Type::List(Box::new(self.resolve_ast_type(elem_type)))
            }
            ExprKind::MapNew { key_type, val_type } => Type::Map(
                Box::new(self.resolve_ast_type(key_type)),
                Box::new(self.resolve_ast_type(val_type)),
            ),
            ExprKind::StructInit { name, .. } => Type::Struct(name.clone()),
            ExprKind::EnumInit { enum_name, .. } => Type::Enum(enum_name.clone()),
            ExprKind::ResultOk { value } => {
                Type::ResultOkOnly(Box::new(self.infer_expr_type(value).resolve_default()))
            }
            ExprKind::ResultErr { error } => {
                Type::ResultErrOnly(Box::new(self.infer_expr_type(error).resolve_default()))
            }
            ExprKind::FieldAccess { target, field, .. } => {
                if let Type::Struct(sname) = self.infer_expr_type(target) {
                    if let Some(sinfo) = self.sem.structs.get(&sname) {
                        if let Some(fty) = sinfo.field_map.get(field) {
                            return fty.clone();
                        }
                    }
                }
                Type::Int
            }
            ExprKind::TryPropagate { expr: inner } => match self.infer_expr_type(inner) {
                Type::Result(ok, _) => *ok,
                other => other,
            },
            ExprKind::Comptime { expr: inner } => self.infer_expr_type(inner),
            ExprKind::Binary { op, left, right } => match op {
                BinOp::Eq
                | BinOp::Neq
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
                | BinOp::And
                | BinOp::Or => Type::Bool,
                BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor | BinOp::Shl | BinOp::Shr => {
                    let lt = self.infer_expr_type(left);
                    let rt = self.infer_expr_type(right);
                    if lt == Type::UntypedInt && rt == Type::UntypedInt {
                        Type::UntypedInt
                    } else {
                        Type::Int
                    }
                }
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                    let lt = self.infer_expr_type(left);
                    let rt = self.infer_expr_type(right);
                    if lt == Type::String || rt == Type::String {
                        Type::String
                    } else if lt == Type::Float || rt == Type::Float {
                        Type::Float
                    } else if lt == Type::Shekel || rt == Type::Shekel {
                        Type::Shekel
                    } else if lt == Type::UntypedInt && rt == Type::UntypedInt {
                        Type::UntypedInt
                    } else {
                        Type::Int
                    }
                }
            },
            ExprKind::Unary { op, operand } => match op {
                UnaryOp::Neg | UnaryOp::BitNot => self.infer_expr_type(operand),
                UnaryOp::Not => Type::Bool,
                UnaryOp::Deref => match self.infer_expr_type(operand) {
                    Type::KosherBox(inner) | Type::TreifPtr(inner) => *inner,
                    other => other,
                },
                UnaryOp::AddrOf => {
                    Type::TreifPtr(Box::new(self.infer_expr_type(operand).resolve_default()))
                }
            },
            ExprKind::Call { callee, args, .. } => match callee.as_str() {
                "קרא" | "למחרוזת" => Type::String,
                "קרא_מספר" | "אורך" => Type::Int,
                "ארגומנטים" => Type::List(Box::new(Type::String)),
                "מכיל" | "מחק" => Type::Bool,
                "דחוף" | "רוקן" => Type::Void,
                "שלוף" => args
                    .first()
                    .and_then(|a| match self.infer_expr_type(a) {
                        Type::List(inner) => Some(*inner),
                        _ => None,
                    })
                    .unwrap_or(Type::Int),
                "מפתחות" => args
                    .first()
                    .and_then(|a| match self.infer_expr_type(a) {
                        Type::Map(k, _) => Some(Type::List(k)),
                        _ => None,
                    })
                    .unwrap_or_else(|| Type::List(Box::new(Type::String))),
                "קרא_קובץ" => Type::Result(Box::new(Type::String), Box::new(Type::String)),
                "כתוב_קובץ" => Type::Result(Box::new(Type::Int), Box::new(Type::String)),
                other => {
                    if let Some((_, _, ret_ty)) = builtin_spec(other) {
                        ret_ty
                    } else {
                        self.sem
                            .fn_sigs
                            .get(callee)
                            .map(|(_, ret)| ret.clone())
                            .unwrap_or(Type::Void)
                    }
                }
            },
            ExprKind::Index { target, .. } => match self.infer_expr_type(target) {
                Type::KosherBuffer(inner) | Type::List(inner) | Type::Map(_, inner) => *inner,
                Type::Bytes => Type::Int,
                other => other,
            },
            ExprKind::KosherBoxAlloc { elem_type, value }
            | ExprKind::ReuseKosherBoxAlloc { elem_type, value } => {
                let inner = elem_type
                    .as_ref()
                    .map(|t| self.resolve_ast_type(t))
                    .unwrap_or_else(|| self.infer_expr_type(value).resolve_default());
                Type::KosherBox(Box::new(inner))
            }
            ExprKind::KosherBufferAlloc { elem_type, .. }
            | ExprKind::ReuseKosherBufferAlloc { elem_type, .. } => {
                Type::KosherBuffer(Box::new(self.resolve_ast_type(elem_type)))
            }
            ExprKind::TreifPtrMake { elem_type, arg } => {
                let inner = elem_type
                    .as_ref()
                    .map(|t| self.resolve_ast_type(t))
                    .unwrap_or_else(|| match self.infer_expr_type(arg) {
                        Type::TreifPtr(inner) | Type::KosherBox(inner) => *inner,
                        _ => Type::Int,
                    });
                Type::TreifPtr(Box::new(inner))
            }
            ExprKind::HechsherCast { expr: inner } => self.infer_expr_type(inner),
            ExprKind::Tzedakah { arg } => match self.infer_expr_type(arg) {
                Type::Shekel => Type::Shekel,
                _ => Type::Int,
            },
            ExprKind::TypeCast { target, .. } => self.resolve_ast_type(target),
        }
    }

    fn emit_program(&mut self, program: &Program) {
        self.mutated_params = compute_mutated_params(program, self.sem);
        self.out
            .push_str("// Generated by Jew++ (jewppc) C++20 code generator\n");
        self.out.push_str("#include \"beit_knesset.hpp\"\n\n");

        for st in &program.structs {
            self.push_line(&format!("struct {};", struct_cpp_name(&st.name)));
        }
        for en in &program.enums {
            self.push_line(&format!("struct {};", enum_cpp_name(&en.name)));
        }
        if !program.structs.is_empty() || !program.enums.is_empty() {
            self.out.push('\n');
        }

        self.emit_types_topo(program);

        for func in &program.functions {
            let sig = self.format_signature(func);
            self.push_line(&format!("{sig};"));
        }
        if !program.functions.is_empty() {
            self.out.push('\n');
        }

        for func in &program.functions {
            self.emit_function(func);
            self.out.push('\n');
        }

        let entry_name = if self.sem.fn_sigs.contains_key("ראשי") {
            "ראשי"
        } else if self.sem.fn_sigs.contains_key("main") {
            "main"
        } else {
            ""
        };

        self.push_line("int main(int argc, char** argv) {");
        self.indent += 1;
        self.push_line("beit_knesset::init_console();");
        self.push_line("beit_knesset::init_args(argc, argv);");

        if entry_name.is_empty() {
            self.push_line("return 0;");
        } else {
            let entry_ret = self
                .sem
                .fn_sigs
                .get(entry_name)
                .map(|(_, r)| r.clone())
                .unwrap_or(Type::Void);
            match entry_ret {
                Type::Int | Type::UntypedInt => {
                    self.push_line("return static_cast<int>(jpp_fn_entry());");
                }
                Type::Shekel => {
                    self.push_line("return static_cast<int>(jpp_fn_entry().raw());");
                }
                Type::Result(_, _) => {
                    self.push_line("auto jpp_res = jpp_fn_entry();");
                    self.push_line("if (!jpp_res.is_ok()) {");
                    self.indent += 1;
                    self.push_line("beit_knesset::write_val(std::cerr, jpp_res.unwrap_err());");
                    self.push_line("std::cerr << '\\n';");
                    self.push_line("return 1;");
                    self.indent -= 1;
                    self.push_line("}");
                    self.push_line("return 0;");
                }
                _ => {
                    self.push_line("jpp_fn_entry();");
                    self.push_line("return 0;");
                }
            }
        }
        self.indent -= 1;
        self.push_line("}");
    }

    fn emit_types_topo(&mut self, program: &Program) {
        let mut struct_map: HashMap<String, &StructDecl> = HashMap::new();
        for st in &program.structs {
            struct_map.insert(st.name.clone(), st);
        }
        let mut enum_map: HashMap<String, &EnumDecl> = HashMap::new();
        for en in &program.enums {
            enum_map.insert(en.name.clone(), en);
        }
        let mut visited: HashSet<(bool, String)> = HashSet::new();
        let mut visiting: HashSet<(bool, String)> = HashSet::new();

        for en in &program.enums {
            self.visit_type_decl(
                true,
                &en.name,
                &struct_map,
                &enum_map,
                &mut visiting,
                &mut visited,
            );
        }
        for st in &program.structs {
            self.visit_type_decl(
                false,
                &st.name,
                &struct_map,
                &enum_map,
                &mut visiting,
                &mut visited,
            );
        }
    }

    fn visit_type_decl(
        &mut self,
        is_enum: bool,
        name: &str,
        struct_map: &HashMap<String, &StructDecl>,
        enum_map: &HashMap<String, &EnumDecl>,
        visiting: &mut HashSet<(bool, String)>,
        visited: &mut HashSet<(bool, String)>,
    ) {
        let key = (is_enum, name.to_string());
        if visited.contains(&key) || !visiting.insert(key.clone()) {
            return;
        }
        let mut deps: Vec<(bool, String)> = Vec::new();
        if is_enum {
            if let Some(einfo) = self.sem.enums.get(name) {
                for (_, pay_opt) in &einfo.variants {
                    if let Some(pty) = pay_opt {
                        collect_type_deps(pty, &mut deps);
                    }
                }
            }
        } else if let Some(sinfo) = self.sem.structs.get(name) {
            for (_, fty) in &sinfo.fields {
                collect_type_deps(fty, &mut deps);
            }
        }
        for (dep_enum, dep_name) in deps {
            self.visit_type_decl(dep_enum, &dep_name, struct_map, enum_map, visiting, visited);
        }
        visiting.remove(&key);
        if visited.insert(key) {
            if is_enum {
                if let Some(en) = enum_map.get(name) {
                    self.emit_enum_decl(en);
                }
            } else if let Some(st) = struct_map.get(name) {
                self.emit_struct_decl(st);
            }
        }
    }

    fn emit_struct_decl(&mut self, st: &StructDecl) {
        let sname = struct_cpp_name(&st.name);
        self.push_line(&format!("struct {sname} {{ /* {} */", sanitize_comment(&st.name)));
        self.indent += 1;
        if let Some(sinfo) = self.sem.structs.get(&st.name) {
            for (fname, fty) in &sinfo.fields {
                self.push_line(&format!(
                    "{} {}{{}}; /* {} */",
                    emit_cpp_type(fty),
                    field_cpp_name(fname),
                    sanitize_comment(fname)
                ));
            }
            let eq_ok = sinfo.fields.iter().all(|(_, fty)| self.type_supports_eq(fty));
            if eq_ok {
                self.push_line(&format!("bool operator==(const {sname}& o) const {{"));
                self.indent += 1;
                if sinfo.fields.is_empty() {
                    self.push_line("(void)o; return true;");
                } else {
                    let checks: Vec<String> = sinfo
                        .fields
                        .iter()
                        .map(|(fname, _)| {
                            let fcpp = field_cpp_name(fname);
                            format!("beit_knesset::eq_bool({fcpp}, o.{fcpp})")
                        })
                        .collect();
                    self.push_line(&format!("return {};", checks.join(" && ")));
                }
                self.indent -= 1;
                self.push_line("}");
            }
            self.push_line(&format!(
                "friend std::ostream& operator<<(std::ostream& os, const {sname}& s) {{"
            ));
            self.indent += 1;
            self.push_line(&format!("os << {} << \" {{ \";", encode_cpp_string(&st.name)));
            for (i, (fname, _)) in sinfo.fields.iter().enumerate() {
                if i > 0 {
                    self.push_line("os << \", \";");
                }
                self.push_line(&format!(
                    "os << {} << \": \"; beit_knesset::write_val(os, s.{});",
                    encode_cpp_string(fname),
                    field_cpp_name(fname)
                ));
            }
            self.push_line("return os << \" }\";");
            self.indent -= 1;
            self.push_line("}");
        }
        self.indent -= 1;
        self.push_line("};\n");
    }

    fn emit_enum_decl(&mut self, en: &EnumDecl) {
        let ename = enum_cpp_name(&en.name);
        let Some(einfo) = self.sem.enums.get(&en.name) else {
            return;
        };
        let mut variant_structs = Vec::new();
        let all_eq = einfo
            .variants
            .iter()
            .all(|(_, p)| p.as_ref().map(|t| self.type_supports_eq(t)).unwrap_or(true));
        for (vname, pay_opt) in &einfo.variants {
            let vstruct = enum_variant_struct(&en.name, vname);
            if let Some(pty) = pay_opt {
                if all_eq {
                    self.push_line(&format!(
                        "struct {vstruct} {{ {} val; bool operator==(const {vstruct}& o) const {{ return beit_knesset::eq_bool(val, o.val); }} }};",
                        emit_cpp_type(pty)
                    ));
                } else {
                    self.push_line(&format!(
                        "struct {vstruct} {{ {} val; }};",
                        emit_cpp_type(pty)
                    ));
                }
            } else if all_eq {
                self.push_line(&format!(
                    "struct {vstruct} {{ bool operator==(const {vstruct}&) const = default; }};"
                ));
            } else {
                self.push_line(&format!("struct {vstruct} {{}};"));
            }
            variant_structs.push((vname.clone(), vstruct, pay_opt.clone()));
        }

        let variant_list: Vec<String> = variant_structs.iter().map(|(_, s, _)| s.clone()).collect();
        self.push_line(&format!("struct {ename} {{ /* {} */", sanitize_comment(&en.name)));
        self.indent += 1;
        self.push_line(&format!("std::variant<{}> data;", variant_list.join(", ")));
        for (vname, vstruct, pay_opt) in &variant_structs {
            let mk = enum_mk_name(vname);
            if let Some(pty) = pay_opt {
                self.push_line(&format!(
                    "static {ename} {mk}({} v) {{ return {ename}{{ {vstruct}{{ std::move(v) }} }}; }}",
                    emit_cpp_type(pty)
                ));
            } else {
                self.push_line(&format!(
                    "static {ename} {mk}() {{ return {ename}{{ {vstruct}{{}} }}; }}"
                ));
            }
        }
        self.push_line("size_t tag() const { return data.index(); }");
        if all_eq {
            self.push_line(&format!(
                "bool operator==(const {ename}& o) const {{ return data == o.data; }}"
            ));
        }
        self.push_line(&format!(
            "friend std::ostream& operator<<(std::ostream& os, const {ename}& self) {{"
        ));
        self.indent += 1;
        self.push_line("switch (self.tag()) {");
        for (idx, (vname, _, pay_opt)) in variant_structs.iter().enumerate() {
            self.push_line(&format!("case {idx}:"));
            self.indent += 1;
            if pay_opt.is_some() {
                self.push_line(&format!(
                    "os << {} << '('; beit_knesset::write_val(os, std::get<{idx}>(self.data).val); return os << ')';",
                    encode_cpp_string(&format!("{}::{vname}", en.name))
                ));
            } else {
                self.push_line(&format!(
                    "return os << {};",
                    encode_cpp_string(&format!("{}::{vname}", en.name))
                ));
            }
            self.indent -= 1;
        }
        self.push_line("}");
        self.push_line("return os;");
        self.indent -= 1;
        self.push_line("}");
        self.indent -= 1;
        self.push_line("};\n");
    }

    fn format_signature(&self, func: &FunctionDecl) -> String {
        let ret_ty = emit_cpp_type(&self.resolve_ast_type(&func.return_type));
        let fn_name = fn_cpp_name(&func.name);
        let params: Vec<String> = func
            .params
            .iter()
            .enumerate()
            .map(|(idx, p)| {
                let ty = self.resolve_ast_type(&p.ty);
                let is_mut = self.mutated_params.contains(&(func.name.clone(), idx));
                format!(
                    "{} {}",
                    emit_cpp_param_type(&ty, is_mut),
                    var_cpp_name(&p.name)
                )
            })
            .collect();
        format!(
            "{ret_ty} {fn_name}({}) /* {} */",
            params.join(", "),
            sanitize_comment(&func.name)
        )
    }

    fn emit_function(&mut self, func: &FunctionDecl) {
        let sig = self.format_signature(func);
        self.push_line(&format!("{sig} {{"));
        self.indent += 1;

        self.scopes.push(HashMap::new());
        for p in &func.params {
            let pty = self.resolve_ast_type(&p.ty);
            self.scopes
                .last_mut()
                .unwrap()
                .insert(p.name.clone(), pty);
        }

        let ret_ty = self.resolve_ast_type(&func.return_type);
        let prev_ret = std::mem::replace(&mut self.fn_ret_ty, ret_ty.clone());

        for contract in &func.contracts {
            let cond_cpp = self.emit_expr(&contract.cond);
            self.flush_pending();
            let msg_lit = encode_cpp_string(contract.message.as_deref().unwrap_or(""));
            self.push_line(&format!(
                "beit_knesset::assert_neder(({cond_cpp}), \"precondition\", {msg_lit}, {});",
                contract.span.line
            ));
        }

        self.emit_block_stmts(&func.body, &ret_ty);
        self.fn_ret_ty = prev_ret;
        self.scopes.pop();

        self.indent -= 1;
        self.push_line("}");
    }

    fn emit_block_stmts(&mut self, block: &Block, fn_ret: &Type) {
        for stmt in &block.stmts {
            self.emit_stmt(stmt, fn_ret);
        }
    }

    fn emit_stmt(&mut self, stmt: &Stmt, fn_ret: &Type) {
        match stmt {
            Stmt::VarDecl {
                name,
                name_span,
                ty,
                init,
                is_const,
                ..
            } => {
                let resolved_ty = self
                    .sem
                    .var_types
                    .get(&span_key(*name_span))
                    .cloned()
                    .unwrap_or_else(|| {
                        ty.as_ref()
                            .map(|t| self.resolve_ast_type(t))
                            .unwrap_or(Type::Int)
                    });
                self.scopes
                    .last_mut()
                    .unwrap()
                    .insert(name.clone(), resolved_ty.clone());

                let cpp_ty = emit_cpp_type(&resolved_ty);
                let cpp_name = var_cpp_name(name);
                let const_kw = if *is_const { "const " } else { "" };

                if let Some(init_expr) = init {
                    let rhs = self.emit_expr_as(init_expr, &resolved_ty);
                    self.flush_pending();
                    self.push_line(&format!(
                        "{const_kw}{cpp_ty} {cpp_name} = {rhs}; /* {} */",
                        sanitize_comment(name)
                    ));
                } else {
                    self.push_line(&format!(
                        "{cpp_ty} {cpp_name}{{}}; /* {} */",
                        sanitize_comment(name)
                    ));
                }
            }

            Stmt::Assign {
                target, op, value, ..
            } => match target {
                LValue::Ident { name, .. } => {
                    let target_ty = self.lookup_var_type(name);
                    let cpp_name = var_cpp_name(name);
                    let rhs = self.emit_expr_as(value, &target_ty);
                    self.flush_pending();
                    let op_str = assign_op_str(*op);
                    self.push_line(&format!("{cpp_name} {op_str} {rhs};"));
                }
                LValue::Index { name, index, .. } => {
                    let coll_ty = self.lookup_var_type(name);
                    let cpp_name = var_cpp_name(name);
                    match coll_ty {
                        Type::KosherBuffer(inner) => {
                            let idx_cpp = self.emit_expr_as(index, &Type::Int);
                            let rhs_cpp = self.emit_expr_as(value, &inner);
                            self.flush_pending();
                            if *op == AssignOp::Assign {
                                self.push_line(&format!("{cpp_name}.set({idx_cpp}, {rhs_cpp});"));
                            } else {
                                let tmp_idx = self.next_temp();
                                let bin_op = compound_to_bin(*op);
                                self.push_line(&format!(
                                    "{{ int64_t {tmp_idx} = {idx_cpp}; {cpp_name}.set({tmp_idx}, {cpp_name}.at({tmp_idx}) {bin_op} {rhs_cpp}); }}"
                                ));
                            }
                        }
                        Type::Bytes => {
                            let idx_cpp = self.emit_expr_as(index, &Type::Int);
                            let rhs_cpp = self.emit_expr_as(value, &Type::Int);
                            self.flush_pending();
                            let tmp_idx = self.next_temp();
                            if *op == AssignOp::Assign {
                                self.push_line(&format!(
                                    "{{ int64_t {tmp_idx} = {idx_cpp}; if ({tmp_idx} < 0 || static_cast<size_t>({tmp_idx}) >= {cpp_name}.size()) {{ std::cerr << \"\\nERR_BOUNDS_VIOLATION\\n\"; std::abort(); }} {cpp_name}[static_cast<size_t>({tmp_idx})] = static_cast<uint8_t>(({rhs_cpp}) & 0xFF); }}"
                                ));
                            } else {
                                let bin_op = compound_to_bin(*op);
                                self.push_line(&format!(
                                    "{{ int64_t {tmp_idx} = {idx_cpp}; if ({tmp_idx} < 0 || static_cast<size_t>({tmp_idx}) >= {cpp_name}.size()) {{ std::cerr << \"\\nERR_BOUNDS_VIOLATION\\n\"; std::abort(); }} int64_t jpp_cur_b = static_cast<int64_t>({cpp_name}[static_cast<size_t>({tmp_idx})]); {cpp_name}[static_cast<size_t>({tmp_idx})] = static_cast<uint8_t>((jpp_cur_b {bin_op} {rhs_cpp}) & 0xFF); }}"
                                ));
                            }
                        }
                        Type::List(inner) => {
                            let idx_cpp = self.emit_expr_as(index, &Type::Int);
                            let rhs_cpp = self.emit_expr_as(value, &inner);
                            self.flush_pending();
                            if *op == AssignOp::Assign {
                                self.push_line(&format!(
                                    "beit_knesset::list_set({cpp_name}, {idx_cpp}, {rhs_cpp});"
                                ));
                            } else {
                                let tmp_idx = self.next_temp();
                                let bin_op = compound_to_bin(*op);
                                self.push_line(&format!(
                                    "{{ int64_t {tmp_idx} = {idx_cpp}; beit_knesset::list_set({cpp_name}, {tmp_idx}, beit_knesset::list_at({cpp_name}, {tmp_idx}) {bin_op} {rhs_cpp}); }}"
                                ));
                            }
                        }
                        Type::Map(k, v) => {
                            let key_cpp = self.emit_expr_as(index, &k);
                            let rhs_cpp = self.emit_expr_as(value, &v);
                            self.flush_pending();
                            if *op == AssignOp::Assign {
                                self.push_line(&format!(
                                    "beit_knesset::map_set({cpp_name}, {key_cpp}, {rhs_cpp});"
                                ));
                            } else {
                                let tmp_k = self.next_temp();
                                let bin_op = compound_to_bin(*op);
                                self.push_line(&format!(
                                    "{{ auto {tmp_k} = {key_cpp}; beit_knesset::map_set({cpp_name}, {tmp_k}, beit_knesset::map_get({cpp_name}, {tmp_k}) {bin_op} {rhs_cpp}); }}"
                                ));
                            }
                        }
                        _ => {}
                    }
                }
                LValue::Field { target, field, .. } => {
                    let st_ty = self.lookup_var_type(target);
                    let fty = if let Type::Struct(sname) = st_ty {
                        self.sem
                            .structs
                            .get(&sname)
                            .and_then(|s| s.field_map.get(field))
                            .cloned()
                            .unwrap_or(Type::Int)
                    } else {
                        Type::Int
                    };
                    let rhs_cpp = self.emit_expr_as(value, &fty);
                    self.flush_pending();
                    let op_str = assign_op_str(*op);
                    self.push_line(&format!(
                        "{}.{} {op_str} {rhs_cpp};",
                        var_cpp_name(target),
                        field_cpp_name(field)
                    ));
                }
                LValue::Deref { name, .. } => {
                    let ptr_ty = self.lookup_var_type(name);
                    let (is_box, inner_ty) = match ptr_ty {
                        Type::KosherBox(inner) => (true, *inner),
                        Type::TreifPtr(inner) => (false, *inner),
                        other => (false, other),
                    };
                    let cpp_name = var_cpp_name(name);
                    let rhs_cpp = self.emit_expr_as(value, &inner_ty);
                    self.flush_pending();
                    if *op == AssignOp::Assign {
                        self.push_line(&format!("{cpp_name}.set({rhs_cpp});"));
                    } else {
                        let bin_op = compound_to_bin(*op);
                        let read_call = if is_box { "get()" } else { "deref()" };
                        self.push_line(&format!(
                            "{cpp_name}.set({cpp_name}.{read_call} {bin_op} {rhs_cpp});"
                        ));
                    }
                }
            },

            Stmt::If {
                cond,
                then_block,
                else_branch,
                span,
            } => {
                let cond_cpp = self.emit_expr(cond);
                self.flush_pending();
                self.push_line(&format!(
                    "if (({cond_cpp}).to_bool_existential(\"line {}\")) {{",
                    span.line
                ));
                self.indent += 1;
                self.scopes.push(HashMap::new());
                self.emit_block_stmts(then_block, fn_ret);
                self.scopes.pop();
                self.indent -= 1;

                if let Some(eb) = else_branch {
                    self.push_line("} else {");
                    self.indent += 1;
                    self.scopes.push(HashMap::new());
                    match eb {
                        ElseBranch::Block(b) => self.emit_block_stmts(b, fn_ret),
                        ElseBranch::If(nested) => self.emit_stmt(nested, fn_ret),
                    }
                    self.scopes.pop();
                    self.indent -= 1;
                    self.push_line("}");
                } else {
                    self.push_line("}");
                }
            }

            Stmt::While { cond, body, span } => {
                let cond_cpp = self.emit_expr(cond);
                if self.pending_stmts.is_empty() {
                    self.push_line(&format!(
                        "while (({cond_cpp}).to_bool_existential(\"line {}\")) {{",
                        span.line
                    ));
                    self.indent += 1;
                } else {
                    self.push_line("while (true) {");
                    self.indent += 1;
                    self.flush_pending();
                    self.push_line(&format!(
                        "if (!(({cond_cpp}).to_bool_existential(\"line {}\"))) break;",
                        span.line
                    ));
                }
                self.scopes.push(HashMap::new());
                self.emit_block_stmts(body, fn_ret);
                self.scopes.pop();
                self.indent -= 1;
                self.push_line("}");
            }

            Stmt::For {
                var_name,
                var_span,
                iterable,
                body,
                ..
            } => {
                let elem_ty = self
                    .sem
                    .var_types
                    .get(&span_key(*var_span))
                    .cloned()
                    .unwrap_or(Type::Int);
                let cpp_var = var_cpp_name(var_name);

                if let ExprKind::Range { start, end } = &iterable.kind {
                    let s_cpp = self.emit_expr_as(start, &Type::Int);
                    let e_cpp = self.emit_expr_as(end, &Type::Int);
                    self.flush_pending();
                    let end_tmp = self.next_temp();
                    self.push_line("{");
                    self.indent += 1;
                    self.push_line(&format!("int64_t {end_tmp} = {e_cpp};"));
                    self.push_line(&format!(
                        "for (int64_t {cpp_var} = {s_cpp}; {cpp_var} < {end_tmp}; ++{cpp_var}) {{"
                    ));
                    self.indent += 1;
                    self.scopes.push(HashMap::new());
                    self.scopes
                        .last_mut()
                        .unwrap()
                        .insert(var_name.clone(), elem_ty);
                    self.emit_block_stmts(body, fn_ret);
                    self.scopes.pop();
                    self.indent -= 1;
                    self.push_line("}");
                    self.indent -= 1;
                    self.push_line("}");
                } else {
                    let iter_ty = self.infer_expr_type(iterable);
                    let iter_cpp = self.emit_expr(iterable);
                    self.flush_pending();
                    let iter_tmp = self.next_temp();
                    match iter_ty {
                        Type::KosherBuffer(_) => {
                            let idx_tmp = self.next_temp();
                            self.push_line(&format!(
                                "for (int64_t {idx_tmp} = 0; {idx_tmp} < {iter_cpp}.size(); ++{idx_tmp}) {{"
                            ));
                            self.indent += 1;
                            self.push_line(&format!(
                                "{} {cpp_var} = {iter_cpp}.at({idx_tmp});",
                                emit_cpp_type(&elem_ty)
                            ));
                            self.scopes.push(HashMap::new());
                            self.scopes
                                .last_mut()
                                .unwrap()
                                .insert(var_name.clone(), elem_ty);
                            self.emit_block_stmts(body, fn_ret);
                            self.scopes.pop();
                            self.indent -= 1;
                            self.push_line("}");
                        }
                        Type::Bytes => {
                            let idx_tmp = self.next_temp();
                            self.push_line(&format!(
                                "for (size_t {idx_tmp} = 0; {idx_tmp} < {iter_cpp}.size(); ++{idx_tmp}) {{"
                            ));
                            self.indent += 1;
                            self.push_line(&format!(
                                "int64_t {cpp_var} = static_cast<int64_t>({iter_cpp}[{idx_tmp}]);"
                            ));
                            self.scopes.push(HashMap::new());
                            self.scopes
                                .last_mut()
                                .unwrap()
                                .insert(var_name.clone(), elem_ty);
                            self.emit_block_stmts(body, fn_ret);
                            self.scopes.pop();
                            self.indent -= 1;
                            self.push_line("}");
                        }
                        _ => {
                            self.push_line(&format!(
                                "for (auto {cpp_var} : {iter_cpp}) {{ /* {iter_tmp} */"
                            ));
                            self.indent += 1;
                            self.scopes.push(HashMap::new());
                            self.scopes
                                .last_mut()
                                .unwrap()
                                .insert(var_name.clone(), elem_ty);
                            self.emit_block_stmts(body, fn_ret);
                            self.scopes.pop();
                            self.indent -= 1;
                            self.push_line("}");
                        }
                    }
                }
            }

            Stmt::Match {
                scrutinee, arms, ..
            } => {
                let scrut_ty = self.infer_expr_type(scrutinee);
                let scrut_cpp = self.emit_expr(scrutinee);
                self.flush_pending();
                let scrut_var = self.next_temp();
                self.push_line("{");
                self.indent += 1;
                self.push_line(&format!("auto {scrut_var} = {scrut_cpp};"));

                match scrut_ty {
                    Type::Result(_, _) => {
                        let ok_arm = arms
                            .iter()
                            .find(|a| matches!(a.pattern, Pattern::ResultOk { .. } | Pattern::Wildcard(_)));
                        let err_arm = arms
                            .iter()
                            .find(|a| matches!(a.pattern, Pattern::ResultErr { .. } | Pattern::Wildcard(_)));
                        self.push_line(&format!("if ({scrut_var}.is_ok()) {{"));
                        self.indent += 1;
                        if let Some(arm) = ok_arm {
                            self.emit_match_arm_body(&scrut_var, &scrut_ty, arm, fn_ret);
                        }
                        self.indent -= 1;
                        self.push_line("} else {");
                        self.indent += 1;
                        if let Some(arm) = err_arm {
                            self.emit_match_arm_body(&scrut_var, &scrut_ty, arm, fn_ret);
                        }
                        self.indent -= 1;
                        self.push_line("}");
                    }
                    Type::Enum(ref ename) => {
                        let einfo = self.sem.enums.get(ename).cloned();
                        let mut wild_arm: Option<&MatchArm> = None;
                        self.push_line(&format!("switch ({scrut_var}.tag()) {{"));
                        for arm in arms {
                            match &arm.pattern {
                                Pattern::Wildcard(_) => {
                                    wild_arm = Some(arm);
                                }
                                Pattern::EnumVariant { variant, .. } => {
                                    if let Some(ref ei) = einfo {
                                        if let Some(v_idx) =
                                            ei.variants.iter().position(|(vn, _)| vn == variant)
                                        {
                                            self.push_line(&format!("case {v_idx}: {{"));
                                            self.indent += 1;
                                            self.emit_enum_arm_body(
                                                &scrut_var,
                                                v_idx,
                                                arm,
                                                fn_ret,
                                            );
                                            self.push_line("break;");
                                            self.indent -= 1;
                                            self.push_line("}");
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        if let Some(wa) = wild_arm {
                            self.push_line("default: {");
                            self.indent += 1;
                            self.emit_match_arm_body(&scrut_var, &scrut_ty, wa, fn_ret);
                            self.push_line("break;");
                            self.indent -= 1;
                            self.push_line("}");
                        }
                        self.push_line("}");
                    }
                    Type::Bool => {
                        for (idx, arm) in arms.iter().enumerate() {
                            let cond_expr = match &arm.pattern {
                                Pattern::Wildcard(_) => "true".to_string(),
                                Pattern::Bool(TriBoolLit::True, _) => {
                                    format!("{scrut_var}.state() == beit_knesset::TriBool::State::Emet")
                                }
                                Pattern::Bool(TriBoolLit::False, _) => {
                                    format!("{scrut_var}.state() == beit_knesset::TriBool::State::Sheker")
                                }
                                Pattern::Bool(TriBoolLit::Maybe, _) => {
                                    format!("{scrut_var}.state() == beit_knesset::TriBool::State::Ulai")
                                }
                                _ => "false".to_string(),
                            };
                            let prefix = if idx == 0 { "if" } else { "} else if" };
                            self.push_line(&format!("{prefix} ({cond_expr}) {{"));
                            self.indent += 1;
                            self.emit_match_arm_body(&scrut_var, &scrut_ty, arm, fn_ret);
                            self.indent -= 1;
                        }
                        if !arms.is_empty() {
                            self.push_line("}");
                        }
                    }
                    _ => {
                        for (idx, arm) in arms.iter().enumerate() {
                            let cond_expr = match &arm.pattern {
                                Pattern::Wildcard(_) => "true".to_string(),
                                Pattern::Int(v, _) => {
                                    if scrut_ty == Type::Shekel {
                                        if *v >= 0 {
                                            format!("{scrut_var}.raw() == {v}ULL")
                                        } else {
                                            "false".to_string()
                                        }
                                    } else {
                                        format!("{scrut_var} == {v}LL")
                                    }
                                }
                                Pattern::Str(s, _) => {
                                    format!("{scrut_var} == std::string({})", encode_cpp_string(s))
                                }
                                _ => "false".to_string(),
                            };
                            let prefix = if idx == 0 { "if" } else { "} else if" };
                            self.push_line(&format!("{prefix} ({cond_expr}) {{"));
                            self.indent += 1;
                            self.emit_match_arm_body(&scrut_var, &scrut_ty, arm, fn_ret);
                            self.indent -= 1;
                        }
                        if !arms.is_empty() {
                            self.push_line("}");
                        }
                    }
                }
                self.indent -= 1;
                self.push_line("}");
            }

            Stmt::Neder {
                cond,
                message,
                span,
            } => {
                let cond_cpp = self.emit_expr(cond);
                self.flush_pending();
                let msg_lit = encode_cpp_string(message.as_deref().unwrap_or(""));
                self.push_line(&format!(
                    "beit_knesset::assert_neder(({cond_cpp}), \"invariant\", {msg_lit}, {});",
                    span.line
                ));
            }

            Stmt::Minyan { tasks, .. } => {
                let mvar = self.next_temp();
                self.push_line("{");
                self.indent += 1;
                self.push_line(&format!("beit_knesset::MinyanScope {mvar};"));
                for task in tasks {
                    self.push_line(&format!("{mvar}.spawn([&]() {{"));
                    self.indent += 1;
                    self.scopes.push(HashMap::new());
                    self.emit_block_stmts(task, &Type::Void);
                    self.scopes.pop();
                    self.indent -= 1;
                    self.push_line("});");
                }
                self.indent -= 1;
                self.push_line("}");
            }

            Stmt::HechsherBlock { body, .. } | Stmt::Block(body) => {
                self.push_line("{");
                self.indent += 1;
                self.scopes.push(HashMap::new());
                self.emit_block_stmts(body, fn_ret);
                self.scopes.pop();
                self.indent -= 1;
                self.push_line("}");
            }

            Stmt::Break { .. } => self.push_line("break;"),
            Stmt::Continue { .. } => self.push_line("continue;"),

            Stmt::Return { value, .. } => {
                if let Some(v) = value {
                    let val_cpp = self.emit_expr_as(v, fn_ret);
                    self.flush_pending();
                    self.push_line(&format!("return {val_cpp};"));
                } else {
                    self.push_line("return;");
                }
            }

            Stmt::Print { args, .. } => {
                let args_cpp: Vec<String> = args
                    .iter()
                    .map(|a| {
                        let aty = self.infer_expr_type(a);
                        if aty == Type::UntypedInt {
                            self.emit_expr_as(a, &Type::Int)
                        } else {
                            self.emit_expr(a)
                        }
                    })
                    .collect();
                self.flush_pending();
                self.push_line(&format!("beit_knesset::print({});", args_cpp.join(", ")));
            }

            Stmt::Clean { var_name, .. } => {
                self.push_line(&format!("{}.clean();", var_cpp_name(var_name)));
            }

            Stmt::Shabbat { duration_ms, .. } => {
                let d_cpp = self.emit_expr_as(duration_ms, &Type::Int);
                self.flush_pending();
                self.push_line(&format!("beit_knesset::shabbat({d_cpp});"));
            }

            Stmt::ExprStmt { expr, .. } => {
                let e_cpp = self.emit_expr(expr);
                self.flush_pending();
                self.push_line(&format!("{e_cpp};"));
            }
        }
    }

    fn emit_match_arm_body(
        &mut self,
        scrut_var: &str,
        scrut_ty: &Type,
        arm: &MatchArm,
        fn_ret: &Type,
    ) {
        self.scopes.push(HashMap::new());
        match (&arm.pattern, scrut_ty) {
            (
                Pattern::ResultOk {
                    binding: Some(bname),
                    span,
                },
                Type::Result(ok_ty, _),
            ) => {
                let bty = self
                    .sem
                    .var_types
                    .get(&span_key(*span))
                    .cloned()
                    .unwrap_or_else(|| (**ok_ty).clone());
                self.scopes
                    .last_mut()
                    .unwrap()
                    .insert(bname.clone(), bty.clone());
                self.push_line(&format!(
                    "{} {} = {scrut_var}.unwrap_ok();",
                    emit_cpp_type(&bty),
                    var_cpp_name(bname)
                ));
            }
            (
                Pattern::ResultErr {
                    binding: Some(bname),
                    span,
                },
                Type::Result(_, err_ty),
            ) => {
                let bty = self
                    .sem
                    .var_types
                    .get(&span_key(*span))
                    .cloned()
                    .unwrap_or_else(|| (**err_ty).clone());
                self.scopes
                    .last_mut()
                    .unwrap()
                    .insert(bname.clone(), bty.clone());
                self.push_line(&format!(
                    "{} {} = {scrut_var}.unwrap_err();",
                    emit_cpp_type(&bty),
                    var_cpp_name(bname)
                ));
            }
            _ => {}
        }
        self.emit_block_stmts(&arm.body, fn_ret);
        self.scopes.pop();
    }

    fn emit_enum_arm_body(
        &mut self,
        scrut_var: &str,
        variant_idx: usize,
        arm: &MatchArm,
        fn_ret: &Type,
    ) {
        self.scopes.push(HashMap::new());
        if let Pattern::EnumVariant {
            binding: Some(bname),
            span,
            ..
        } = &arm.pattern
        {
            if let Some(bty) = self.sem.var_types.get(&span_key(*span)).cloned() {
                self.scopes
                    .last_mut()
                    .unwrap()
                    .insert(bname.clone(), bty.clone());
                self.push_line(&format!(
                    "{} {} = std::get<{variant_idx}>({scrut_var}.data).val;",
                    emit_cpp_type(&bty),
                    var_cpp_name(bname)
                ));
            }
        }
        self.emit_block_stmts(&arm.body, fn_ret);
        self.scopes.pop();
    }

    fn emit_expr_as(&mut self, expr: &Expr, expected: &Type) -> String {
        if let ExprKind::Comptime { .. } = &expr.kind {
            if let Some(cv) = self.sem.comptime_values.get(&span_key(expr.span)) {
                return emit_comptime_val(cv, expected);
            }
        }

        if let (Type::Result(ok_ty, err_ty), ExprKind::ResultOk { value }) = (expected, &expr.kind)
        {
            let v_cpp = self.emit_expr_as(value, ok_ty);
            return format!(
                "beit_knesset::Result<{}, {}>::ok({v_cpp})",
                emit_cpp_type(ok_ty),
                emit_cpp_type(err_ty)
            );
        }
        if let (Type::Result(ok_ty, err_ty), ExprKind::ResultErr { error }) =
            (expected, &expr.kind)
        {
            let e_cpp = self.emit_expr_as(error, err_ty);
            return format!(
                "beit_knesset::Result<{}, {}>::err({e_cpp})",
                emit_cpp_type(ok_ty),
                emit_cpp_type(err_ty)
            );
        }

        if let (Type::List(elem_ty), ExprKind::ListLit { elements }) = (expected, &expr.kind) {
            let elems: Vec<String> = elements
                .iter()
                .map(|el| self.emit_expr_as(el, elem_ty))
                .collect();
            return format!(
                "std::vector<{}>{{ {} }}",
                emit_cpp_type(elem_ty),
                elems.join(", ")
            );
        }

        if *expected == Type::Shekel {
            match &expr.kind {
                ExprKind::IntLit(v) => return format!("beit_knesset::to_shekel({v}LL)"),
                ExprKind::GematriaLit { raw, value } => {
                    return format!(
                        "beit_knesset::to_shekel({value}LL /* '{}' */)",
                        sanitize_comment(raw)
                    );
                }
                ExprKind::Unary {
                    op: UnaryOp::Neg,
                    operand,
                } if self.infer_expr_type(operand) == Type::UntypedInt => {
                    let inner = self.emit_expr_as(operand, &Type::Int);
                    return format!("beit_knesset::to_shekel((-{inner}))");
                }
                ExprKind::Binary { op, left, right }
                    if matches!(
                        op,
                        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod
                    ) =>
                {
                    let l = self.emit_expr_as(left, &Type::Shekel);
                    let r = self.emit_expr_as(right, &Type::Shekel);
                    return format!("({l} {} {r})", bin_op_str(*op));
                }
                _ => {
                    let inf = self.infer_expr_type(expr);
                    if inf == Type::Int || inf == Type::UntypedInt {
                        let inner = self.emit_expr(expr);
                        return format!("beit_knesset::to_shekel({inner})");
                    }
                }
            }
        }
        self.emit_expr(expr)
    }

    fn emit_expr(&mut self, expr: &Expr) -> String {
        match &expr.kind {
            ExprKind::IntLit(v) => format!("{v}LL"),
            ExprKind::FloatLit(f) => format!("static_cast<double>({f:?})"),
            ExprKind::GematriaLit { raw, value } => {
                format!("({value}LL /* '{}' */)", sanitize_comment(raw))
            }
            ExprKind::StringLit(s) => format!("std::string({})", encode_cpp_string(s)),
            ExprKind::BoolLit(TriBoolLit::True) => "beit_knesset::TriBool::Emet()".to_string(),
            ExprKind::BoolLit(TriBoolLit::False) => "beit_knesset::TriBool::Sheker()".to_string(),
            ExprKind::BoolLit(TriBoolLit::Maybe) => "beit_knesset::TriBool::Ulai()".to_string(),
            ExprKind::Ident(name) => var_cpp_name(name),
            ExprKind::Range { .. } => "0LL".to_string(),

            ExprKind::ListLit { elements } => {
                if elements.is_empty() {
                    "std::vector<int64_t>{}".to_string()
                } else {
                    let elem_ty = match self.infer_expr_type(expr) {
                        Type::List(inner) => *inner,
                        _ => Type::Int,
                    };
                    let elems: Vec<String> = elements
                        .iter()
                        .map(|e| self.emit_expr_as(e, &elem_ty))
                        .collect();
                    format!(
                        "std::vector<{}>{{ {} }}",
                        emit_cpp_type(&elem_ty),
                        elems.join(", ")
                    )
                }
            }

            ExprKind::ListNew { elem_type } => {
                let inner = self.resolve_ast_type(elem_type);
                format!("std::vector<{}>{{}}", emit_cpp_type(&inner))
            }

            ExprKind::MapNew { key_type, val_type } => {
                let kt = self.resolve_ast_type(key_type);
                let vt = self.resolve_ast_type(val_type);
                format!(
                    "beit_knesset::Map<{}, {}>{{}}",
                    emit_cpp_type(&kt),
                    emit_cpp_type(&vt)
                )
            }

            ExprKind::StructInit { name, fields } => {
                let sname = struct_cpp_name(name);
                let mut field_vals = HashMap::new();
                for (fname, _, fexpr) in fields {
                    let fty = self
                        .sem
                        .structs
                        .get(name)
                        .and_then(|s| s.field_map.get(fname))
                        .cloned()
                        .unwrap_or(Type::Int);
                    field_vals.insert(fname.clone(), self.emit_expr_as(fexpr, &fty));
                }
                let ordered: Vec<String> = self
                    .sem
                    .structs
                    .get(name)
                    .map(|s| {
                        s.fields
                            .iter()
                            .map(|(fname, _)| {
                                field_vals
                                    .remove(fname)
                                    .unwrap_or_else(|| "{}".to_string())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                format!("{sname}{{ {} }}", ordered.join(", "))
            }

            ExprKind::EnumInit {
                enum_name,
                variant,
                payload,
            } => {
                let ename = enum_cpp_name(enum_name);
                let mk = enum_mk_name(variant);
                if let Some(pexpr) = payload {
                    let expected_pay = self
                        .sem
                        .enums
                        .get(enum_name)
                        .and_then(|ei| ei.variant_map.get(variant))
                        .and_then(|opt| opt.as_ref())
                        .cloned()
                        .unwrap_or(Type::Int);
                    let p_cpp = self.emit_expr_as(pexpr, &expected_pay);
                    format!("{ename}::{mk}({p_cpp})")
                } else {
                    format!("{ename}::{mk}()")
                }
            }

            ExprKind::ResultOk { value } => {
                let ok_ty = match &self.fn_ret_ty {
                    Type::Result(ok, _) => (**ok).clone(),
                    _ => self.infer_expr_type(value).resolve_default(),
                };
                let err_ty = match &self.fn_ret_ty {
                    Type::Result(_, err) => (**err).clone(),
                    _ => Type::String,
                };
                let v_cpp = self.emit_expr_as(value, &ok_ty);
                format!(
                    "beit_knesset::Result<{}, {}>::ok({v_cpp})",
                    emit_cpp_type(&ok_ty),
                    emit_cpp_type(&err_ty)
                )
            }

            ExprKind::ResultErr { error } => {
                let ok_ty = match &self.fn_ret_ty {
                    Type::Result(ok, _) => (**ok).clone(),
                    _ => Type::Int,
                };
                let err_ty = match &self.fn_ret_ty {
                    Type::Result(_, err) => (**err).clone(),
                    _ => self.infer_expr_type(error).resolve_default(),
                };
                let e_cpp = self.emit_expr_as(error, &err_ty);
                format!(
                    "beit_knesset::Result<{}, {}>::err({e_cpp})",
                    emit_cpp_type(&ok_ty),
                    emit_cpp_type(&err_ty)
                )
            }

            ExprKind::FieldAccess { target, field, .. } => {
                let t_cpp = self.emit_expr(target);
                format!("{t_cpp}.{}", field_cpp_name(field))
            }

            ExprKind::TryPropagate { expr: inner } => {
                let inner_cpp = self.emit_expr(inner);
                let tmp = self.next_temp();
                self.pending_stmts.push(format!("auto {tmp} = {inner_cpp};"));
                if let Type::Result(ret_ok, ret_err) = &self.fn_ret_ty {
                    let ok_cpp = emit_cpp_type(ret_ok);
                    let err_cpp = emit_cpp_type(ret_err);
                    self.pending_stmts.push(format!(
                        "if (!{tmp}.is_ok()) return beit_knesset::Result<{ok_cpp}, {err_cpp}>::err({tmp}.unwrap_err());"
                    ));
                }
                format!("{tmp}.unwrap_ok()")
            }

            ExprKind::Comptime { expr: inner } => {
                if let Some(cv) = self.sem.comptime_values.get(&span_key(expr.span)) {
                    let ty = self.infer_expr_type(inner);
                    emit_comptime_val(cv, &ty)
                } else {
                    self.emit_expr(inner)
                }
            }

            ExprKind::Binary { op, left, right } => {
                if matches!(op, BinOp::And | BinOp::Or) {
                    let saved = std::mem::take(&mut self.pending_stmts);
                    let l_cpp = self.emit_expr(left);
                    let l_pending = std::mem::take(&mut self.pending_stmts);
                    let r_cpp = self.emit_expr(right);
                    let r_pending = std::mem::take(&mut self.pending_stmts);
                    self.pending_stmts = saved;

                    self.pending_stmts.extend(l_pending);
                    let tmp = self.next_temp();
                    self.pending_stmts
                        .push(format!("beit_knesset::TriBool {tmp} = ({l_cpp});"));
                    let skip_state = if *op == BinOp::And {
                        "Sheker"
                    } else {
                        "Emet"
                    };
                    self.pending_stmts.push(format!(
                        "if ({tmp}.state() != beit_knesset::TriBool::State::{skip_state}) {{"
                    ));
                    self.pending_stmts.extend(r_pending);
                    self.pending_stmts.push(format!(
                        "    {tmp} = {tmp} {} ({r_cpp});",
                        bin_op_str(*op)
                    ));
                    self.pending_stmts.push("}".to_string());
                    return tmp;
                }

                let lt = self.infer_expr_type(left);
                let rt = self.infer_expr_type(right);
                let is_shekel = lt == Type::Shekel || rt == Type::Shekel;
                let (l_cpp, r_cpp) = if is_shekel {
                    (
                        self.emit_expr_as(left, &Type::Shekel),
                        self.emit_expr_as(right, &Type::Shekel),
                    )
                } else {
                    (self.emit_expr(left), self.emit_expr(right))
                };

                match op {
                    BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        if is_shekel || (lt == Type::Bool && rt == Type::Bool) {
                            format!("({l_cpp} {} {r_cpp})", bin_op_str(*op))
                        } else {
                            format!(
                                "beit_knesset::TriBool::from_bool(({l_cpp} {} {r_cpp}))",
                                bin_op_str(*op)
                            )
                        }
                    }
                    _ => format!("({l_cpp} {} {r_cpp})", bin_op_str(*op)),
                }
            }

            ExprKind::Unary { op, operand } => match op {
                UnaryOp::Neg => {
                    let op_cpp = self.emit_expr(operand);
                    format!("(-{op_cpp})")
                }
                UnaryOp::Not => {
                    let op_cpp = self.emit_expr(operand);
                    format!("(!{op_cpp})")
                }
                UnaryOp::BitNot => {
                    let op_cpp = self.emit_expr(operand);
                    format!("(~{op_cpp})")
                }
                UnaryOp::Deref => {
                    let ot = self.infer_expr_type(operand);
                    let op_cpp = self.emit_expr(operand);
                    match ot {
                        Type::KosherBox(_) => format!("{op_cpp}.get()"),
                        _ => format!("{op_cpp}.deref()"),
                    }
                }
                UnaryOp::AddrOf => {
                    let inner = self.infer_expr_type(operand).resolve_default();
                    let op_cpp = self.emit_expr(operand);
                    format!(
                        "beit_knesset::TreifPtr<{}>::from_address(&{op_cpp})",
                        emit_cpp_type(&inner)
                    )
                }
            },

            ExprKind::Call { callee, args, .. } => match callee.as_str() {
                "קרא" => "beit_knesset::read_line()".to_string(),
                "קרא_מספר" => "beit_knesset::read_int()".to_string(),
                "ארגומנטים" => "beit_knesset::args()".to_string(),
                "אורך" => {
                    let arg_cpp = self.emit_expr(&args[0]);
                    format!("beit_knesset::len({arg_cpp})")
                }
                "למחרוזת" => {
                    let arg_ty = self.infer_expr_type(&args[0]);
                    let arg_cpp = if arg_ty == Type::UntypedInt {
                        self.emit_expr_as(&args[0], &Type::Int)
                    } else {
                        self.emit_expr(&args[0])
                    };
                    format!("beit_knesset::to_str({arg_cpp})")
                }
                "דחוף" => {
                    let list_cpp = self.emit_expr(&args[0]);
                    let elem_ty = match self.infer_expr_type(&args[0]) {
                        Type::List(inner) => *inner,
                        _ => Type::Int,
                    };
                    let item_cpp = self.emit_expr_as(&args[1], &elem_ty);
                    format!("beit_knesset::list_push({list_cpp}, {item_cpp})")
                }
                "שלוף" => {
                    let list_cpp = self.emit_expr(&args[0]);
                    format!("beit_knesset::list_pop({list_cpp})")
                }
                "מכיל" => {
                    let map_cpp = self.emit_expr(&args[0]);
                    let key_ty = match self.infer_expr_type(&args[0]) {
                        Type::Map(k, _) => *k,
                        _ => Type::String,
                    };
                    let key_cpp = self.emit_expr_as(&args[1], &key_ty);
                    format!("beit_knesset::map_contains({map_cpp}, {key_cpp})")
                }
                "קרא_קובץ" => {
                    let p_cpp = self.emit_expr(&args[0]);
                    format!("beit_knesset::read_file({p_cpp})")
                }
                "כתוב_קובץ" => {
                    let p_cpp = self.emit_expr(&args[0]);
                    let c_cpp = self.emit_expr(&args[1]);
                    format!("beit_knesset::write_file({p_cpp}, {c_cpp})")
                }
                "מחק" => {
                    let map_cpp = self.emit_expr(&args[0]);
                    let key_ty = match self.infer_expr_type(&args[0]) {
                        Type::Map(k, _) => *k,
                        _ => Type::String,
                    };
                    let key_cpp = self.emit_expr_as(&args[1], &key_ty);
                    format!("beit_knesset::map_remove({map_cpp}, {key_cpp})")
                }
                "מפתחות" => {
                    let map_cpp = self.emit_expr(&args[0]);
                    format!("beit_knesset::map_keys({map_cpp})")
                }
                "רוקן" => {
                    let list_cpp = self.emit_expr(&args[0]);
                    format!("beit_knesset::list_clear({list_cpp})")
                }
                _ => {
                    if let Some((cpp_fn, param_tys, _)) = builtin_spec(callee) {
                        let args_cpp: Vec<String> = args
                            .iter()
                            .enumerate()
                            .map(|(i, a)| {
                                if let Some(pt) = param_tys.get(i) {
                                    self.emit_expr_as(a, pt)
                                } else {
                                    self.emit_expr(a)
                                }
                            })
                            .collect();
                        format!("beit_knesset::{cpp_fn}({})", args_cpp.join(", "))
                    } else {
                        let param_types: Vec<Type> = self
                            .sem
                            .fn_sigs
                            .get(callee)
                            .map(|(p, _)| p.clone())
                            .unwrap_or_default();
                        let args_cpp: Vec<String> = args
                            .iter()
                            .enumerate()
                            .map(|(i, a)| {
                                if let Some(pt) = param_types.get(i) {
                                    self.emit_expr_as(a, pt)
                                } else {
                                    self.emit_expr(a)
                                }
                            })
                            .collect();
                        format!("{}({})", fn_cpp_name(callee), args_cpp.join(", "))
                    }
                }
            },

            ExprKind::Index { target, index } => {
                let tt = self.infer_expr_type(target);
                let t_cpp = self.emit_expr(target);
                match tt {
                    Type::List(_) => {
                        let i_cpp = self.emit_expr_as(index, &Type::Int);
                        format!("beit_knesset::list_at({t_cpp}, {i_cpp})")
                    }
                    Type::Bytes => {
                        let i_cpp = self.emit_expr_as(index, &Type::Int);
                        format!("beit_knesset::bytes_at({t_cpp}, {i_cpp})")
                    }
                    Type::Map(k, _) => {
                        let k_cpp = self.emit_expr_as(index, &k);
                        format!("beit_knesset::map_get({t_cpp}, {k_cpp})")
                    }
                    _ => {
                        let i_cpp = self.emit_expr_as(index, &Type::Int);
                        format!("{t_cpp}.at({i_cpp})")
                    }
                }
            }

            ExprKind::KosherBoxAlloc { elem_type, value } => {
                let inner = elem_type
                    .as_ref()
                    .map(|t| self.resolve_ast_type(t))
                    .unwrap_or_else(|| self.infer_expr_type(value).resolve_default());
                let val_cpp = self.emit_expr_as(value, &inner);
                format!(
                    "beit_knesset::KosherBox<{}>::alloc_fresh({val_cpp})",
                    emit_cpp_type(&inner)
                )
            }

            ExprKind::ReuseKosherBoxAlloc { elem_type, value } => {
                let inner = elem_type
                    .as_ref()
                    .map(|t| self.resolve_ast_type(t))
                    .unwrap_or_else(|| self.infer_expr_type(value).resolve_default());
                let val_cpp = self.emit_expr_as(value, &inner);
                format!(
                    "beit_knesset::KosherBox<{}>::alloc_reuse({val_cpp})",
                    emit_cpp_type(&inner)
                )
            }

            ExprKind::KosherBufferAlloc { elem_type, size } => {
                let inner = self.resolve_ast_type(elem_type);
                let size_cpp = self.emit_expr_as(size, &Type::Int);
                format!(
                    "beit_knesset::KosherBuffer<{}>::alloc_fresh({size_cpp})",
                    emit_cpp_type(&inner)
                )
            }

            ExprKind::ReuseKosherBufferAlloc { elem_type, size } => {
                let inner = self.resolve_ast_type(elem_type);
                let size_cpp = self.emit_expr_as(size, &Type::Int);
                format!(
                    "beit_knesset::KosherBuffer<{}>::alloc_reuse({size_cpp})",
                    emit_cpp_type(&inner)
                )
            }

            ExprKind::TreifPtrMake { elem_type, arg } => {
                let arg_ty = self.infer_expr_type(arg);
                let inner = elem_type
                    .as_ref()
                    .map(|t| self.resolve_ast_type(t))
                    .unwrap_or_else(|| match &arg_ty {
                        Type::TreifPtr(t) | Type::KosherBox(t) => (**t).clone(),
                        _ => Type::Int,
                    });
                let cpp_inner = emit_cpp_type(&inner);
                match arg_ty {
                    Type::TreifPtr(_) => self.emit_expr(arg),
                    Type::KosherBox(_) => {
                        let a = self.emit_expr(arg);
                        format!("beit_knesset::TreifPtr<{cpp_inner}>::from_address({a}.raw_ptr())")
                    }
                    _ => {
                        let a = self.emit_expr_as(arg, &Type::Int);
                        format!("beit_knesset::TreifPtr<{cpp_inner}>::from_int({a})")
                    }
                }
            }

            ExprKind::HechsherCast { expr: inner } => {
                let e = self.emit_expr(inner);
                format!("(/* hechsher */ {e})")
            }

            ExprKind::Tzedakah { arg } => {
                let a = self.emit_expr(arg);
                format!("beit_knesset::tzedakah({a})")
            }

            ExprKind::TypeCast { target, expr: inner } => {
                let target_ty = self.resolve_ast_type(target);
                let inner_ty = self.infer_expr_type(inner);
                match target_ty {
                    Type::Shekel => {
                        if inner_ty == Type::Shekel {
                            self.emit_expr(inner)
                        } else if inner_ty == Type::Float {
                            let e = self.emit_expr(inner);
                            format!("beit_knesset::to_shekel(static_cast<int64_t>({e}))")
                        } else {
                            self.emit_expr_as(inner, &Type::Shekel)
                        }
                    }
                    Type::Int => {
                        let e = self.emit_expr(inner);
                        if inner_ty == Type::Shekel {
                            format!("beit_knesset::from_shekel({e})")
                        } else {
                            format!("static_cast<int64_t>({e})")
                        }
                    }
                    Type::Float => {
                        let e = self.emit_expr(inner);
                        if inner_ty == Type::Shekel {
                            format!("static_cast<double>(({e}).raw())")
                        } else {
                            format!("static_cast<double>({e})")
                        }
                    }
                    _ => self.emit_expr(inner),
                }
            }
        }
    }

    fn type_supports_eq(&self, ty: &Type) -> bool {
        let mut visiting = HashSet::new();
        self.type_supports_eq_inner(ty, &mut visiting)
    }

    fn type_supports_eq_inner(&self, ty: &Type, visiting: &mut HashSet<String>) -> bool {
        match ty {
            Type::KosherBox(_) | Type::KosherBuffer(_) | Type::TreifPtr(_) => false,
            Type::List(inner) | Type::ResultOkOnly(inner) | Type::ResultErrOnly(inner) => {
                self.type_supports_eq_inner(inner, visiting)
            }
            Type::Map(k, v) => {
                self.type_supports_eq_inner(k, visiting)
                    && self.type_supports_eq_inner(v, visiting)
            }
            Type::Result(ok, err) => {
                self.type_supports_eq_inner(ok, visiting)
                    && self.type_supports_eq_inner(err, visiting)
            }
            Type::Struct(name) => {
                if !visiting.insert(format!("S:{name}")) {
                    return true;
                }
                self.sem
                    .structs
                    .get(name)
                    .map(|s| {
                        s.fields
                            .iter()
                            .all(|(_, ft)| self.type_supports_eq_inner(ft, visiting))
                    })
                    .unwrap_or(true)
            }
            Type::Enum(name) => {
                if !visiting.insert(format!("E:{name}")) {
                    return true;
                }
                self.sem
                    .enums
                    .get(name)
                    .map(|e| {
                        e.variants.iter().all(|(_, p)| {
                            p.as_ref()
                                .map(|pt| self.type_supports_eq_inner(pt, visiting))
                                .unwrap_or(true)
                        })
                    })
                    .unwrap_or(true)
            }
            _ => true,
        }
    }
}

fn emit_comptime_val(cv: &ComptimeVal, expected: &Type) -> String {
    match cv {
        ComptimeVal::Int(v) => {
            if *expected == Type::Shekel {
                format!("beit_knesset::to_shekel({v}LL /* comptime */)")
            } else {
                format!("({v}LL /* comptime */)")
            }
        }
        ComptimeVal::Float(f) => format!("(static_cast<double>({f:?}) /* comptime */)"),
        ComptimeVal::Str(s) => format!("(std::string({}) /* comptime */)", encode_cpp_string(s)),
        ComptimeVal::Bool(TriBoolLit::True) => {
            "(beit_knesset::TriBool::Emet() /* comptime */)".to_string()
        }
        ComptimeVal::Bool(TriBoolLit::False) => {
            "(beit_knesset::TriBool::Sheker() /* comptime */)".to_string()
        }
        ComptimeVal::Bool(TriBoolLit::Maybe) => {
            "(beit_knesset::TriBool::Ulai() /* comptime */)".to_string()
        }
    }
}

fn emit_cpp_type(ty: &Type) -> String {
    match ty {
        Type::Int | Type::UntypedInt | Type::Range => "int64_t".to_string(),
        Type::Float => "double".to_string(),
        Type::Shekel => "beit_knesset::Shekel".to_string(),
        Type::String => "std::string".to_string(),
        Type::Bytes => "std::vector<uint8_t>".to_string(),
        Type::Bool => "beit_knesset::TriBool".to_string(),
        Type::Void => "void".to_string(),
        Type::KosherBox(inner) => format!("beit_knesset::KosherBox<{}>", emit_cpp_type(inner)),
        Type::KosherBuffer(inner) => {
            format!("beit_knesset::KosherBuffer<{}>", emit_cpp_type(inner))
        }
        Type::TreifPtr(inner) => format!("beit_knesset::TreifPtr<{}>", emit_cpp_type(inner)),
        Type::Result(ok, err) => format!(
            "beit_knesset::Result<{}, {}>",
            emit_cpp_type(ok),
            emit_cpp_type(err)
        ),
        Type::ResultOkOnly(ok) => {
            format!("beit_knesset::Result<{}, std::string>", emit_cpp_type(ok))
        }
        Type::ResultErrOnly(err) => {
            format!("beit_knesset::Result<int64_t, {}>", emit_cpp_type(err))
        }
        Type::List(inner) => format!("std::vector<{}>", emit_cpp_type(inner)),
        Type::EmptyList => "std::vector<int64_t>".to_string(),
        Type::Map(k, v) => {
            format!("beit_knesset::Map<{}, {}>", emit_cpp_type(k), emit_cpp_type(v))
        }
        Type::Struct(name) => struct_cpp_name(name),
        Type::Enum(name) => enum_cpp_name(name),
        Type::Error => "int64_t".to_string(),
    }
}

fn emit_cpp_param_type(ty: &Type, is_mutated: bool) -> String {
    match ty {
        Type::KosherBox(_) | Type::KosherBuffer(_) => format!("{}&", emit_cpp_type(ty)),
        Type::Struct(_) | Type::List(_) | Type::Map(_, _) => {
            if is_mutated {
                format!("{}&", emit_cpp_type(ty))
            } else {
                format!("const {}&", emit_cpp_type(ty))
            }
        }
        _ => emit_cpp_type(ty),
    }
}

fn is_ref_candidate_type(ty: &Type) -> bool {
    matches!(ty, Type::Struct(_) | Type::List(_) | Type::Map(_, _))
}

fn expr_root_ident(expr: &Expr) -> Option<&str> {
    match &expr.kind {
        ExprKind::Ident(name) => Some(name.as_str()),
        ExprKind::FieldAccess { target, .. } | ExprKind::Index { target, .. } => {
            expr_root_ident(target)
        }
        _ => None,
    }
}

fn is_mutating_builtin(callee: &str) -> bool {
    matches!(callee, "דחוף" | "שלוף" | "רוקן" | "מחק" | "דחוף_בית")
}

fn collect_calls_in_expr<'a>(expr: &'a Expr, out: &mut Vec<(&'a str, &'a [Expr])>) {
    match &expr.kind {
        ExprKind::Call { callee, args, .. } => {
            out.push((callee.as_str(), args.as_slice()));
            for a in args {
                collect_calls_in_expr(a, out);
            }
        }
        ExprKind::Range { start, end } => {
            collect_calls_in_expr(start, out);
            collect_calls_in_expr(end, out);
        }
        ExprKind::ListLit { elements } => {
            for e in elements {
                collect_calls_in_expr(e, out);
            }
        }
        ExprKind::StructInit { fields, .. } => {
            for (_, _, e) in fields {
                collect_calls_in_expr(e, out);
            }
        }
        ExprKind::EnumInit { payload: Some(e), .. }
        | ExprKind::ResultOk { value: e }
        | ExprKind::ResultErr { error: e }
        | ExprKind::FieldAccess { target: e, .. }
        | ExprKind::TryPropagate { expr: e }
        | ExprKind::Comptime { expr: e }
        | ExprKind::Unary { operand: e, .. }
        | ExprKind::KosherBoxAlloc { value: e, .. }
        | ExprKind::KosherBufferAlloc { size: e, .. }
        | ExprKind::ReuseKosherBoxAlloc { value: e, .. }
        | ExprKind::ReuseKosherBufferAlloc { size: e, .. }
        | ExprKind::TreifPtrMake { arg: e, .. }
        | ExprKind::HechsherCast { expr: e }
        | ExprKind::Tzedakah { arg: e }
        | ExprKind::TypeCast { expr: e, .. } => collect_calls_in_expr(e, out),
        ExprKind::Binary { left, right, .. } => {
            collect_calls_in_expr(left, out);
            collect_calls_in_expr(right, out);
        }
        ExprKind::Index { target, index } => {
            collect_calls_in_expr(target, out);
            collect_calls_in_expr(index, out);
        }
        _ => {}
    }
}

fn collect_direct_mutations_and_calls<'a>(
    stmts: &'a [Stmt],
    param_map: &HashMap<&str, usize>,
    mut_indices: &mut HashSet<usize>,
    calls: &mut Vec<(&'a str, &'a [Expr])>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::VarDecl { init: Some(e), .. } => collect_calls_in_expr(e, calls),
            Stmt::Assign { target, value, .. } => {
                collect_calls_in_expr(value, calls);
                match target {
                    LValue::Ident { name, .. } => {
                        if let Some(&idx) = param_map.get(name.as_str()) {
                            mut_indices.insert(idx);
                        }
                    }
                    LValue::Index { name, index, .. } => {
                        collect_calls_in_expr(index, calls);
                        if let Some(&idx) = param_map.get(name.as_str()) {
                            mut_indices.insert(idx);
                        }
                    }
                    LValue::Field { target: name, .. } => {
                        if let Some(&idx) = param_map.get(name.as_str()) {
                            mut_indices.insert(idx);
                        }
                    }
                    LValue::Deref { .. } => {}
                }
            }
            Stmt::If {
                cond,
                then_block,
                else_branch,
                ..
            } => {
                collect_calls_in_expr(cond, calls);
                collect_direct_mutations_and_calls(&then_block.stmts, param_map, mut_indices, calls);
                if let Some(eb) = else_branch {
                    match eb {
                        ElseBranch::Block(b) => collect_direct_mutations_and_calls(
                            &b.stmts,
                            param_map,
                            mut_indices,
                            calls,
                        ),
                        ElseBranch::If(nested) => collect_direct_mutations_and_calls(
                            std::slice::from_ref(nested.as_ref()),
                            param_map,
                            mut_indices,
                            calls,
                        ),
                    }
                }
            }
            Stmt::While { cond, body, .. } => {
                collect_calls_in_expr(cond, calls);
                collect_direct_mutations_and_calls(&body.stmts, param_map, mut_indices, calls);
            }
            Stmt::For { iterable, body, .. } => {
                collect_calls_in_expr(iterable, calls);
                collect_direct_mutations_and_calls(&body.stmts, param_map, mut_indices, calls);
            }
            Stmt::Match { scrutinee, arms, .. } => {
                collect_calls_in_expr(scrutinee, calls);
                for arm in arms {
                    collect_direct_mutations_and_calls(
                        &arm.body.stmts,
                        param_map,
                        mut_indices,
                        calls,
                    );
                }
            }
            Stmt::Minyan { tasks, .. } => {
                for t in tasks {
                    collect_direct_mutations_and_calls(&t.stmts, param_map, mut_indices, calls);
                }
            }
            Stmt::HechsherBlock { body, .. } | Stmt::Block(body) => {
                collect_direct_mutations_and_calls(&body.stmts, param_map, mut_indices, calls);
            }
            Stmt::Neder { cond, .. } => collect_calls_in_expr(cond, calls),
            Stmt::Return { value: Some(e), .. }
            | Stmt::Shabbat { duration_ms: e, .. }
            | Stmt::ExprStmt { expr: e, .. } => collect_calls_in_expr(e, calls),
            Stmt::Print { args, .. } => {
                for a in args {
                    collect_calls_in_expr(a, calls);
                }
            }
            _ => {}
        }
    }
}

fn compute_mutated_params(program: &Program, sem: &SemanticInfo) -> HashSet<(String, usize)> {
    let mut mutated: HashSet<(String, usize)> = HashSet::new();
    let mut fn_param_maps: HashMap<String, HashMap<&str, usize>> = HashMap::new();
    let mut fn_calls: HashMap<String, Vec<(&str, &[Expr])>> = HashMap::new();

    for func in &program.functions {
        let mut pmap: HashMap<&str, usize> = HashMap::new();
        for (idx, p) in func.params.iter().enumerate() {
            let pty = resolve_type_with_defs(&p.ty, &sem.structs, &sem.enums);
            if is_ref_candidate_type(&pty) {
                pmap.insert(p.name.as_str(), idx);
            }
        }
        let mut direct_muts = HashSet::new();
        let mut calls = Vec::new();
        collect_direct_mutations_and_calls(&func.body.stmts, &pmap, &mut direct_muts, &mut calls);
        for (callee, args) in &calls {
            if is_mutating_builtin(callee) {
                if let Some(arg0) = args.first() {
                    if let Some(root) = expr_root_ident(arg0) {
                        if let Some(&pidx) = pmap.get(root) {
                            direct_muts.insert(pidx);
                        }
                    }
                }
            }
        }
        for idx in direct_muts {
            mutated.insert((func.name.clone(), idx));
        }
        fn_param_maps.insert(func.name.clone(), pmap);
        fn_calls.insert(func.name.clone(), calls);
    }

    loop {
        let mut changed = false;
        for func in &program.functions {
            let pmap = &fn_param_maps[&func.name];
            let calls = &fn_calls[&func.name];
            for (callee, args) in calls {
                for (arg_idx, arg) in args.iter().enumerate() {
                    if mutated.contains(&(callee.to_string(), arg_idx)) {
                        if let Some(root) = expr_root_ident(arg) {
                            if let Some(&pidx) = pmap.get(root) {
                                if mutated.insert((func.name.clone(), pidx)) {
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    mutated
}

fn fn_cpp_name(name: &str) -> String {
    if name == "ראשי" || name == "main" {
        "jpp_fn_entry".to_string()
    } else {
        format!("jpp_fn_{}", mangle_ident(name))
    }
}

fn var_cpp_name(name: &str) -> String {
    format!("jpp_v_{}", mangle_ident(name))
}

fn struct_cpp_name(name: &str) -> String {
    format!("jpp_st_{}", mangle_ident(name))
}

fn enum_cpp_name(name: &str) -> String {
    format!("jpp_en_{}", mangle_ident(name))
}

fn enum_variant_struct(ename: &str, vname: &str) -> String {
    format!("jpp_ev_{}__{}", mangle_ident(ename), mangle_ident(vname))
}

fn enum_mk_name(vname: &str) -> String {
    format!("mk_{}", mangle_ident(vname))
}

fn field_cpp_name(name: &str) -> String {
    format!("jpp_f_{}", mangle_ident(name))
}

fn mangle_ident(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else {
            let _ = write!(out, "_u{:04x}_", c as u32);
        }
    }
    out
}

fn sanitize_comment(s: &str) -> String {
    s.replace("*/", "* /")
}

/// Encodes arbitrary UTF-8 string scalars safely into C++ string literals via 3-digit octal escapes.
fn encode_cpp_string(s: &str) -> String {
    let mut out = String::from("\"");
    for b in s.as_bytes() {
        match *b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7E => out.push(*b as char),
            other => {
                let _ = write!(out, "\\{:03o}", other);
            }
        }
    }
    out.push('"');
    out
}

fn builtin_spec(name: &str) -> Option<(&'static str, Vec<Type>, Type)> {
    let str_list = || Type::List(Box::new(Type::String));
    let int_list = || Type::List(Box::new(Type::Int));
    let res_int = || Type::Result(Box::new(Type::Int), Box::new(Type::String));
    let res_str = || Type::Result(Box::new(Type::String), Box::new(Type::String));
    let res_str_list = || Type::Result(Box::new(str_list()), Box::new(Type::String));

    match name {
        "בלייק3" => Some(("blake3_hex", vec![Type::String], Type::String)),
        "בלייק3_בתים" => Some(("blake3_bytes", vec![Type::Bytes], Type::Bytes)),
        "בלייק3_מחרוזת_לבתים" => Some(("blake3_str_bytes", vec![Type::String], Type::Bytes)),
        "שא256" => Some(("sha256_hex", vec![Type::String], Type::String)),
        "שא256_בתים" => Some(("sha256_bytes", vec![Type::Bytes], Type::Bytes)),
        "סכום_גימטריה_גיבוב" => Some(("gematria_digest_sum", vec![Type::String], Type::Int)),
        "צור_מפתח" => Some(("ed25519_gen_key", vec![], Type::String)),
        "מפתח_מזרע" => Some(("ed25519_seed_from_str", vec![Type::String], Type::String)),
        "מפתח_ציבורי" => Some(("ed25519_pubkey", vec![Type::String], Type::String)),
        "כתובת_מפתח" => Some(("address_from_pubkey", vec![Type::String], Type::String)),
        "אמת_כתובת" => Some(("is_valid_address", vec![Type::String], Type::Bool)),
        "חתום" => Some(("ed25519_sign", vec![Type::String, Type::String], Type::String)),
        "אמת_חתימה" => Some((
            "ed25519_verify",
            vec![Type::String, Type::String, Type::String],
            Type::Bool,
        )),
        "בדוק_קושי" => Some(("meets_difficulty", vec![Type::String, Type::Int], Type::Bool)),
        "בתים_ריקים" => Some(("bytes_empty", vec![], Type::Bytes)),
        "בתים_ממחרוזת" => Some(("bytes_from_str", vec![Type::String], Type::Bytes)),
        "בתים_למחרוזת" => Some(("bytes_to_str", vec![Type::Bytes], Type::String)),
        "בתים_מהקס" => Some(("bytes_from_hex", vec![Type::String], Type::Bytes)),
        "בתים_להקס" => Some(("bytes_to_hex", vec![Type::Bytes], Type::String)),
        "סכום_בתים" => Some(("bytes_sum", vec![Type::Bytes], Type::Int)),
        "דחוף_בית" => Some(("bytes_push", vec![Type::Bytes, Type::Int], Type::Void)),
        "בית_במקום" => Some(("bytes_at", vec![Type::Bytes, Type::Int], Type::Int)),
        "ערך_שקל" => Some(("from_shekel", vec![Type::Shekel], Type::Int)),
        "צור_שקל" => Some(("to_shekel", vec![Type::Int], Type::Shekel)),
        "סטטיסטיקת_מאגר" => Some(("tea_bag_pool_stats", vec![], int_list())),
        "טמפרטורת_מעבד_עשיריות" => Some(("sys_cpu_temp_tenths", vec![], Type::Int)),
        "עומס_מעבד_עשיריות" => Some(("sys_cpu_load_tenths", vec![], Type::Int)),
        "ארוז_בינארי" => Some(("pack_binary", vec![str_list()], Type::String)),
        "פרוק_בינארי" => Some(("unpack_binary", vec![Type::String], res_str_list())),
        "האזן_רשת" => Some(("net_listen", vec![Type::String, Type::Int], res_int())),
        "קבל_חיבור" => Some(("net_accept", vec![Type::Int, Type::Int], res_int())),
        "התחבר_רשת" => Some((
            "net_connect",
            vec![Type::String, Type::Int, Type::Int],
            res_int(),
        )),
        "שלח_חבילה" => Some(("net_send_frame", vec![Type::Int, Type::String], res_int())),
        "קבל_חבילה" => Some(("net_recv_frame", vec![Type::Int, Type::Int], res_str())),
        "בחר_רשת" => Some(("net_select", vec![int_list(), Type::Int], int_list())),
        "סגור_רשת" => Some(("net_close", vec![Type::Int], Type::Void)),
        "זמן_עכשיו" => Some(("time_now_secs", vec![], Type::Int)),
        "זמן_מילי" => Some(("time_now_ms", vec![], Type::Int)),
        "שעת_שבת_UTC" => Some(("is_utc_shabbat_at", vec![Type::Int], Type::Bool)),
        "בדוק_שבת_UTC" => Some(("is_utc_shabbat_now", vec![], Type::Bool)),
        "שינה" => Some(("sleep_ms", vec![Type::Int], Type::Void)),
        "צור_מנעול" => Some(("mutex_new", vec![], Type::Int)),
        "נעל" => Some(("mutex_lock", vec![Type::Int], Type::Void)),
        "שחרר" => Some(("mutex_unlock", vec![Type::Int], Type::Void)),
        "צור_ערוץ" => Some(("chan_new", vec![], Type::Int)),
        "שלח_לערוץ" => Some(("chan_send", vec![Type::Int, Type::String], Type::Void)),
        "קבל_מערוץ" => Some(("chan_recv", vec![Type::Int, Type::Int], res_str())),
        "הפעל_תהליך" => Some(("spawn_process", vec![Type::String, str_list()], res_int())),
        "הרוג_תהליך" => Some(("kill_process", vec![Type::Int], Type::Void)),
        "פצל" => Some(("str_split", vec![Type::String, Type::String], str_list())),
        "חבר" => Some(("str_join", vec![str_list(), Type::String], Type::String)),
        "תת_מחרוזת" => Some((
            "str_substr",
            vec![Type::String, Type::Int, Type::Int],
            Type::String,
        )),
        "המר_למספר" => Some(("parse_int", vec![Type::String], res_int())),
        "הוסף_לקובץ" => Some(("file_append", vec![Type::String, Type::String], res_int())),
        "כתוב_אטומי" => Some(("file_write_atomic", vec![Type::String, Type::String], res_int())),
        "קיים_קובץ" => Some(("file_exists", vec![Type::String], Type::Bool)),
        "צור_תיקייה" => Some(("dir_create", vec![Type::String], res_int())),
        "הצפן_סוד" => Some((
            "wallet_encrypt_secret",
            vec![Type::String, Type::String],
            res_str(),
        )),
        "פענח_סוד" => Some((
            "wallet_decrypt_secret",
            vec![Type::String, Type::String],
            res_str(),
        )),
        "מפה_פורט_upnp" => Some(("upnp_map_port", vec![Type::Int, Type::Int], res_str())),
        "גלה_כתובת_stun" => Some((
            "stun_discover_endpoint",
            vec![Type::String, Type::Int],
            res_str(),
        )),
        "קרא_בקשת_http" => Some((
            "http_read_request_path",
            vec![Type::Int, Type::Int],
            res_str(),
        )),
        "קרא_בקשת_http_מלאה" => Some((
            "http_read_request_full",
            vec![Type::Int, Type::Int],
            res_str_list(),
        )),
        "שלח_תשובת_http" => Some((
            "http_send_response",
            vec![Type::Int, Type::Int, Type::String, Type::String],
            res_int(),
        )),
        "קרא_קובץ_רשת_סטטי" => Some((
            "read_static_web_file",
            vec![Type::String, Type::String],
            res_str(),
        )),
        "הוסף_רשומה_ממוסגרת" => Some((
            "log_append_record",
            vec![Type::String, Type::String],
            res_int(),
        )),
        "קרא_רשומות_ממוסגרות" => Some((
            "log_read_records",
            vec![Type::String],
            res_str_list(),
        )),
        "גלה_זרעי_dns" => Some((
            "dns_resolve_seeds",
            vec![Type::String, Type::Int],
            res_str_list(),
        )),
        "משוך_רשימת_זרעים" => Some((
            "fetch_seed_manifest",
            vec![Type::String],
            res_str(),
        )),
        "דף_לוח_בקרה_html" => Some(("dashboard_html", vec![], Type::String)),
        _ => None,
    }
}

fn bin_op_str(op: BinOp) -> &'static str {
    match op {
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::Div => "/",
        BinOp::Mod => "%",
        BinOp::BitAnd => "&",
        BinOp::BitOr => "|",
        BinOp::BitXor => "^",
        BinOp::Shl => "<<",
        BinOp::Shr => ">>",
        BinOp::Eq => "==",
        BinOp::Neq => "!=",
        BinOp::Lt => "<",
        BinOp::Le => "<=",
        BinOp::Gt => ">",
        BinOp::Ge => ">=",
        BinOp::And => "&&",
        BinOp::Or => "||",
    }
}

fn assign_op_str(op: AssignOp) -> &'static str {
    match op {
        AssignOp::Assign => "=",
        AssignOp::AddAssign => "+=",
        AssignOp::SubAssign => "-=",
        AssignOp::MulAssign => "*=",
        AssignOp::DivAssign => "/=",
    }
}

fn compound_to_bin(op: AssignOp) -> &'static str {
    match op {
        AssignOp::AddAssign => "+",
        AssignOp::SubAssign => "-",
        AssignOp::MulAssign => "*",
        AssignOp::DivAssign => "/",
        AssignOp::Assign => "=",
    }
}

fn collect_type_deps(ty: &Type, deps: &mut Vec<(bool, String)>) {
    match ty {
        Type::Struct(s) => deps.push((false, s.clone())),
        Type::Enum(e) => deps.push((true, e.clone())),
        Type::List(inner)
        | Type::KosherBuffer(inner)
        | Type::KosherBox(inner)
        | Type::ResultOkOnly(inner)
        | Type::ResultErrOnly(inner) => {
            collect_type_deps(inner, deps);
        }
        Type::Map(k, v) => {
            collect_type_deps(k, deps);
            collect_type_deps(v, deps);
        }
        Type::Result(ok, err) => {
            collect_type_deps(ok, deps);
            collect_type_deps(err, deps);
        }
        _ => {}
    }
}

/// Emits C++20 source code for a statically verified Jew++ program.
pub fn generate_cpp(program: &Program, sem: &SemanticInfo) -> String {
    let mut cg = CodeGenerator::new(sem);
    cg.emit_program(program);
    cg.out
}
