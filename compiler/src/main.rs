mod ast;
mod codegen;
mod diagnostics;
mod kashrut_pool_analyzer;
mod lexer;
mod parser;

use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

const EMBEDDED_BEIT_KNESSET: &str = include_str!("../../stdlib/beit_knesset.hpp");

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_path(stem: &str, ext: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    env::temp_dir().join(format!("jewppc_{stem}_{pid}_{seq}.{ext}"))
}

#[cfg(windows)]
fn init_windows_utf8_console() {
    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleOutputCP(wCodePageID: u32) -> i32;
        fn SetConsoleCP(wCodePageID: u32) -> i32;
    }
    unsafe {
        SetConsoleOutputCP(65001);
        SetConsoleCP(65001);
    }
}

#[cfg(not(windows))]
fn init_windows_utf8_console() {}

fn cache_root() -> PathBuf {
    #[cfg(windows)]
    {
        env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(env::temp_dir)
            .join("jewppc")
    }
    #[cfg(not(windows))]
    {
        env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
            .unwrap_or_else(env::temp_dir)
            .join("jewppc")
    }
}

fn fnv1a64(seed: u64, chunks: &[&[u8]]) -> u64 {
    let mut h = seed;
    for chunk in chunks {
        for &b in *chunk {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn ensure_stdlib_dir() -> Result<PathBuf, String> {
    let h = fnv1a64(0xcbf29ce484222325, &[EMBEDDED_BEIT_KNESSET.as_bytes()]);
    let dir = cache_root().join(format!("stdlib_{h:016x}"));
    let hdr = dir.join("beit_knesset.hpp");
    if hdr.is_file() {
        return Ok(dir);
    }
    fs::create_dir_all(&dir)
        .map_err(|e| format!("Failed to initialize runtime include cache '{}': {e}", dir.display()))?;
    fs::write(&hdr, EMBEDDED_BEIT_KNESSET)
        .map_err(|e| format!("Failed to stage beit_knesset.hpp '{}': {e}", hdr.display()))?;
    Ok(dir)
}

#[derive(Debug, Clone)]
enum CxxBackend {
    GnuLike(PathBuf),
    MsvcDirect(PathBuf),
    MsvcVcvars { vcvars_bat: PathBuf },
}

fn find_in_path(exe_names: &[&str]) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        for name in exe_names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
            if cfg!(windows) && candidate.extension().is_none() {
                let with_exe = candidate.with_extension("exe");
                if with_exe.is_file() {
                    return Some(with_exe);
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn find_vcvars64() -> Option<PathBuf> {
    let pf86 = env::var_os("ProgramFiles(x86)").map(PathBuf::from)?;
    let vswhere = pf86
        .join("Microsoft Visual Studio")
        .join("Installer")
        .join("vswhere.exe");
    if vswhere.is_file() {
        if let Ok(output) = Command::new(&vswhere)
            .args([
                "-latest",
                "-products",
                "*",
                "-requires",
                "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                "-property",
                "installationPath",
            ])
            .output()
        {
            let install = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !install.is_empty() {
                let bat = PathBuf::from(install)
                    .join("VC")
                    .join("Auxiliary")
                    .join("Build")
                    .join("vcvars64.bat");
                if bat.is_file() {
                    return Some(bat);
                }
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn find_vcvars64() -> Option<PathBuf> {
    None
}

#[cfg(windows)]
fn probe_and_cache_msvc_env(vcvars_bat: &Path) -> Option<HashMap<String, String>> {
    let cache_file = cache_root().join("msvc_env_v1.txt");
    if let Ok(cached) = fs::read_to_string(&cache_file) {
        let mut map = HashMap::new();
        for line in cached.lines() {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
        if map.contains_key("INCLUDE") && map.contains_key("LIB") {
            if let Some(p) = map.get("PATH") {
                for dir in env::split_paths(p) {
                    if dir.join("cl.exe").is_file() {
                        return Some(map);
                    }
                }
            }
        }
    }

    let bat_str = vcvars_bat.to_string_lossy().replace('/', "\\");
    let probe_cmd = unique_temp_path("vcvars_probe", "cmd");
    if fs::write(
        &probe_cmd,
        format!("@echo off\r\ncall \"{bat_str}\" >nul 2>nul\r\nset\r\n"),
    )
    .is_err()
    {
        return None;
    }
    let out = Command::new("cmd.exe")
        .args(["/C", &probe_cmd.to_string_lossy()])
        .output()
        .ok();
    let _ = fs::remove_file(&probe_cmd);
    let out = out?;
    if !out.status.success() {
        return None;
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut env_map = HashMap::new();
    for line in stdout.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let ku = k.to_ascii_uppercase();
            if matches!(
                ku.as_str(),
                "PATH" | "INCLUDE" | "LIB" | "LIBPATH" | "VCINSTALLDIR" | "WINDOWSSDKDIR"
            ) {
                env_map.insert(ku, v.to_string());
            }
        }
    }
    if let (Some(inc), Some(lib), Some(path)) = (
        env_map.get("INCLUDE"),
        env_map.get("LIB"),
        env_map.get("PATH"),
    ) {
        if let Some(parent) = cache_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let body = format!(
            "PATH={path}\nINCLUDE={inc}\nLIB={lib}\nLIBPATH={}\n",
            env_map.get("LIBPATH").cloned().unwrap_or_default()
        );
        let tmp_cache = cache_file.with_extension(format!("tmp_{}", TEMP_SEQ.fetch_add(1, Ordering::Relaxed)));
        if fs::write(&tmp_cache, body).is_ok() {
            let _ = fs::rename(&tmp_cache, &cache_file);
        }
        return Some(env_map);
    }
    None
}

fn detect_cxx_backend(explicit: Option<&str>) -> Result<CxxBackend, String> {
    if let Some(cxx) = explicit {
        let p = PathBuf::from(cxx);
        let lower = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if lower == "cl" || lower == "cl.exe" {
            return Ok(CxxBackend::MsvcDirect(p));
        }
        return Ok(CxxBackend::GnuLike(p));
    }

    if let Some(gpp) = find_in_path(&["g++", "clang++", "c++"]) {
        return Ok(CxxBackend::GnuLike(gpp));
    }

    if cfg!(windows) {
        if let Some(cl) = find_in_path(&["cl.exe", "cl"]) {
            if env::var_os("INCLUDE").is_some() && env::var_os("LIB").is_some() {
                return Ok(CxxBackend::MsvcDirect(cl));
            }
        }
        if let Some(vcvars_bat) = find_vcvars64() {
            return Ok(CxxBackend::MsvcVcvars { vcvars_bat });
        }
        return Err("No C++20 compiler backend detected (expected g++, clang++, or MSVC cl.exe via vswhere).".to_string());
    }

    Err("No C++20 compiler backend found in PATH (expected g++ or clang++).".to_string())
}

fn compile_cpp_to_binary(
    cpp_path: &Path,
    out_path: &Path,
    stdlib_dir: &Path,
    backend: &CxxBackend,
) -> Result<(), String> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!("Failed to create output directory '{}': {e}", parent.display())
            })?;
        }
    }

    match backend {
        CxxBackend::GnuLike(compiler) => {
            let mut cmd = Command::new(compiler);
            cmd.arg("-std=c++20")
                .arg("-O2")
                .arg("-I")
                .arg(stdlib_dir)
                .arg(cpp_path)
                .arg("-o")
                .arg(out_path);
            if cfg!(windows) {
                cmd.arg("-lws2_32").arg("-lwinhttp");
            } else {
                cmd.arg("-pthread");
            }
            let out = cmd
                .output()
                .map_err(|e| format!("Failed to invoke '{}': {e}", compiler.display()))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                return Err(format!("C++20 compilation failed:\n{stdout}\n{stderr}"));
            }
            Ok(())
        }
        CxxBackend::MsvcDirect(cl) => {
            let obj_path = unique_temp_path("obj", "obj");
            let out = Command::new(cl)
                .args(["/nologo", "/std:c++20", "/EHsc", "/utf-8", "/O2", "/MT"])
                .arg("/I")
                .arg(stdlib_dir)
                .arg(cpp_path)
                .arg(format!("/Fo:{}", obj_path.display()))
                .arg(format!("/Fe:{}", out_path.display()))
                .arg("ws2_32.lib")
                .arg("winhttp.lib")
                .output()
                .map_err(|e| format!("Failed to invoke '{}': {e}", cl.display()))?;
            let _ = fs::remove_file(&obj_path);
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                return Err(format!("MSVC C++20 compilation failed:\n{stdout}\n{stderr}"));
            }
            Ok(())
        }
        #[cfg(windows)]
        CxxBackend::MsvcVcvars { vcvars_bat } => {
            let obj_path = unique_temp_path("obj", "obj");
            if let Some(env_map) = probe_and_cache_msvc_env(vcvars_bat) {
                if let Some(cl_dir) = env_map.get("PATH").and_then(|p| {
                    env::split_paths(p).find(|d| d.join("cl.exe").is_file())
                }) {
                    let cl_exe = cl_dir.join("cl.exe");
                    let mut cmd = Command::new(&cl_exe);
                    for (k, v) in &env_map {
                        cmd.env(k, v);
                    }
                    let out = cmd
                        .args(["/nologo", "/std:c++20", "/EHsc", "/utf-8", "/O2", "/MT"])
                        .arg("/I")
                        .arg(stdlib_dir)
                        .arg(cpp_path)
                        .arg(format!("/Fo:{}", obj_path.display()))
                        .arg(format!("/Fe:{}", out_path.display()))
                        .arg("ws2_32.lib")
                        .output()
                        .map_err(|e| format!("Failed to execute MSVC cl.exe: {e}"))?;
                    let _ = fs::remove_file(&obj_path);
                    if !out.status.success() {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        let stdout = String::from_utf8_lossy(&out.stdout);
                        return Err(format!(
                            "MSVC C++20 compilation failed:\n{stdout}\n{stderr}"
                        ));
                    }
                    return Ok(());
                }
            }

            let bat = vcvars_bat.to_string_lossy().replace('/', "\\");
            let inc = stdlib_dir.to_string_lossy().replace('/', "\\");
            let cpp = cpp_path.to_string_lossy().replace('/', "\\");
            let exe = out_path.to_string_lossy().replace('/', "\\");
            let obj = obj_path.to_string_lossy().replace('/', "\\");
            let build_cmd = unique_temp_path("msvc_build", "cmd");
            let script = format!(
                "@echo off\r\ncall \"{bat}\" >nul\r\ncl.exe /nologo /std:c++20 /EHsc /utf-8 /O2 /MT /I \"{inc}\" \"{cpp}\" /Fo:\"{obj}\" /Fe:\"{exe}\" ws2_32.lib winhttp.lib\r\n"
            );
            fs::write(&build_cmd, &script)
                .map_err(|e| format!("Failed to write MSVC wrapper script: {e}"))?;
            let out = Command::new("cmd.exe")
                .args(["/C", &build_cmd.to_string_lossy()])
                .output()
                .map_err(|e| format!("Failed to invoke cmd.exe for MSVC: {e}"))?;
            let _ = fs::remove_file(&build_cmd);
            let _ = fs::remove_file(&obj_path);
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                return Err(format!("MSVC C++20 compilation failed:\n{stdout}\n{stderr}"));
            }
            Ok(())
        }
        #[cfg(not(windows))]
        CxxBackend::MsvcVcvars { .. } => Err("MSVC backend is supported only on Windows hosts.".to_string()),
    }
}

struct LoadedProgram {
    program: ast::Program,
    entry_file: String,
    entry_source: String,
    fn_files: HashMap<String, String>,
    sources_by_file: HashMap<String, String>,
}

fn parse_single_file(file_str: &str, src: &str, file_id: u32) -> Result<ast::Program, Vec<String>> {
    let tokens = lexer::lex_with_file_id(src, file_id).map_err(|diags| {
        diags
            .into_iter()
            .map(|d| d.format_diagnostic(file_str, src))
            .collect::<Vec<_>>()
    })?;
    parser::Parser::new(&tokens).parse_program().map_err(|diags| {
        diags
            .into_iter()
            .map(|d| d.format_diagnostic(file_str, src))
            .collect::<Vec<_>>()
    })
}

fn load_program_recursive(entry_path: &Path) -> Result<LoadedProgram, Vec<String>> {
    let entry_str = entry_path.to_string_lossy().to_string();
    let entry_src = fs::read_to_string(entry_path)
        .map_err(|e| vec![format!("ERR_IO_READ: Failed to read source file '{entry_str}': {e}")])?;

    let mut visited: HashSet<PathBuf> = HashSet::new();
    if let Ok(canon) = fs::canonicalize(entry_path) {
        visited.insert(canon);
    }

    let mut fn_files: HashMap<String, String> = HashMap::new();
    let mut sources_by_file: HashMap<String, String> = HashMap::new();
    sources_by_file.insert(entry_str.clone(), entry_src.clone());

    let mut imported_structs: Vec<ast::StructDecl> = Vec::new();
    let mut imported_enums: Vec<ast::EnumDecl> = Vec::new();
    let mut imported_functions: Vec<ast::FunctionDecl> = Vec::new();

    #[allow(clippy::too_many_arguments)]
    fn process_includes(
        file_path: &Path,
        file_str: &str,
        file_src: &str,
        includes: Vec<ast::IncludeDecl>,
        visited: &mut HashSet<PathBuf>,
        imported_structs: &mut Vec<ast::StructDecl>,
        imported_enums: &mut Vec<ast::EnumDecl>,
        imported_functions: &mut Vec<ast::FunctionDecl>,
        fn_files: &mut HashMap<String, String>,
        sources_by_file: &mut HashMap<String, String>,
        remaining_includes: &mut Vec<ast::IncludeDecl>,
        next_file_id: &mut u32,
        is_entry: bool,
    ) -> Result<(), Vec<String>> {
        let base_dir = file_path.parent().unwrap_or_else(|| Path::new("."));
        for inc in includes {
            if inc.module == "בית_כנסת" || inc.module == "beit_knesset" {
                if is_entry {
                    remaining_includes.push(inc);
                }
                continue;
            }
            if inc.module.ends_with(".jpp") {
                let inc_path = base_dir.join(&inc.module);
                let inc_str = inc_path.to_string_lossy().to_string();
                let canon = fs::canonicalize(&inc_path).map_err(|e| {
                    let diag = diagnostics::Diagnostic::semantic_error(
                        format!("Failed to locate included module '{}': {e}", inc.module),
                        inc.span,
                        "unresolvable module path",
                        "Verify relative path in כלול directive.",
                    );
                    vec![diag.format_diagnostic(file_str, file_src)]
                })?;

                if !visited.insert(canon) {
                    continue;
                }

                let inc_src = fs::read_to_string(&inc_path).map_err(|e| {
                    vec![format!(
                        "ERR_IO_READ: Failed to read included module '{inc_str}': {e}"
                    )]
                })?;
                sources_by_file.insert(inc_str.clone(), inc_src.clone());

                *next_file_id += 1;
                let inc_file_id = *next_file_id;
                let inc_prog = parse_single_file(&inc_str, &inc_src, inc_file_id)?;
                let mut unused = Vec::new();
                process_includes(
                    &inc_path,
                    &inc_str,
                    &inc_src,
                    inc_prog.includes,
                    visited,
                    imported_structs,
                    imported_enums,
                    imported_functions,
                    fn_files,
                    sources_by_file,
                    &mut unused,
                    next_file_id,
                    false,
                )?;
                imported_structs.extend(inc_prog.structs);
                imported_enums.extend(inc_prog.enums);
                for f in inc_prog.functions {
                    fn_files.entry(f.name.clone()).or_insert_with(|| inc_str.clone());
                    imported_functions.push(f);
                }
            } else if is_entry {
                remaining_includes.push(inc);
            } else {
                let diag = diagnostics::Diagnostic::semantic_error(
                    format!("Unknown module identifier '{}' in כלול directive.", inc.module),
                    inc.span,
                    "unknown module",
                    "Use standard library \"בית_כנסת\" at entry scope or a valid relative \".jpp\" path.",
                );
                return Err(vec![diag.format_diagnostic(file_str, file_src)]);
            }
        }
        Ok(())
    }

    let entry_prog = parse_single_file(&entry_str, &entry_src, 0)?;
    let mut remaining_includes = Vec::new();
    let mut next_file_id: u32 = 0;
    process_includes(
        entry_path,
        &entry_str,
        &entry_src,
        entry_prog.includes,
        &mut visited,
        &mut imported_structs,
        &mut imported_enums,
        &mut imported_functions,
        &mut fn_files,
        &mut sources_by_file,
        &mut remaining_includes,
        &mut next_file_id,
        true,
    )?;

    for f in &entry_prog.functions {
        fn_files.insert(f.name.clone(), entry_str.clone());
    }

    imported_structs.extend(entry_prog.structs);
    imported_enums.extend(entry_prog.enums);
    let mut all_functions = imported_functions;
    all_functions.extend(entry_prog.functions);

    let program = ast::Program {
        pilpul_enabled: entry_prog.pilpul_enabled,
        pilpul_span: entry_prog.pilpul_span,
        includes: remaining_includes,
        structs: imported_structs,
        enums: imported_enums,
        functions: all_functions,
    };

    Ok(LoadedProgram {
        program,
        entry_file: entry_str,
        entry_source: entry_src,
        fn_files,
        sources_by_file,
    })
}

fn analyze_loaded(
    loaded: &LoadedProgram,
) -> Result<kashrut_pool_analyzer::SemanticInfo, Vec<String>> {
    kashrut_pool_analyzer::analyze_with_origins(&loaded.program, &loaded.fn_files).map_err(
        |tagged| {
            tagged
                .into_iter()
                .map(|(file_opt, diag)| {
                    let fname = file_opt.as_deref().unwrap_or(&loaded.entry_file);
                    let src = loaded
                        .sources_by_file
                        .get(fname)
                        .map(String::as_str)
                        .unwrap_or(&loaded.entry_source);
                    diag.format_diagnostic(fname, src)
                })
                .collect()
        },
    )
}

fn binary_cache_path(cpp_code: &str) -> PathBuf {
    let ver = env!("CARGO_PKG_VERSION").as_bytes();
    let plat = &[cfg!(windows) as u8];
    let chunks: [&[u8]; 4] = [
        cpp_code.as_bytes(),
        EMBEDDED_BEIT_KNESSET.as_bytes(),
        ver,
        plat,
    ];
    let h1 = fnv1a64(0xcbf29ce484222325, &chunks);
    let h2 = fnv1a64(0x84222325cbf29ce4, &chunks);
    let ext = if cfg!(windows) { ".exe" } else { "" };
    cache_root()
        .join("bin_cache")
        .join(format!("jewppc_{h1:016x}_{h2:016x}{ext}"))
}

fn default_binary_path(input: &Path) -> PathBuf {
    let mut out = input.to_path_buf();
    if cfg!(windows) {
        out.set_extension("exe");
    } else {
        out.set_extension("");
    }
    out
}

fn normalize_output_path(raw_out: &str) -> PathBuf {
    let mut out = PathBuf::from(raw_out);
    if cfg!(windows) && out.extension().is_none() {
        out.set_extension("exe");
    }
    out
}

fn print_usage() {
    println!(
        "jewppc v{} -- Jew++ ISO-Style Systems Programming Language Compiler\n\
         \n\
         USAGE:\n\
           jewppc build <file.jpp> [-o <output>] [--emit-cpp <file.cpp>] [--cxx <compiler>]\n\
           jewppc run   <file.jpp> [--no-cache] [--cxx <compiler>] [-- <args...>]\n\
           jewppc check <file.jpp>\n\
           jewppc clean-cache\n\
           jewppc <file.jpp> [--no-cache] [--cxx <compiler>] [-- <args...>]\n\
           jewppc --help | --version",
        env!("CARGO_PKG_VERSION")
    );
}

enum Subcommand {
    Build {
        input: String,
        output: Option<String>,
        emit_cpp: Option<String>,
        cxx: Option<String>,
    },
    Run {
        input: String,
        cxx: Option<String>,
        no_cache: bool,
        prog_args: Vec<String>,
    },
    Check {
        input: String,
    },
    CleanCache,
}

fn parse_run_args(args: &[String]) -> Result<Subcommand, String> {
    let mut input: Option<String> = None;
    let mut cxx: Option<String> = None;
    let mut no_cache = false;
    let mut prog_args = Vec::new();
    let mut i = 0;

    while i < args.len() {
        if args[i] == "--" {
            prog_args.extend(args[(i + 1)..].iter().cloned());
            break;
        }
        match args[i].as_str() {
            "--cxx" => {
                i += 1;
                let val = args.get(i).ok_or("Missing compiler path after --cxx.")?;
                cxx = Some(val.clone());
            }
            "--no-cache" => no_cache = true,
            flag if flag.starts_with('-') => {
                return Err(format!("Unknown option '{flag}' for 'run'."));
            }
            pos => {
                if input.is_none() {
                    input = Some(pos.to_string());
                } else {
                    return Err(format!("Unexpected positional argument '{pos}'."));
                }
            }
        }
        i += 1;
    }

    let input = input.ok_or("Missing input .jpp source path.")?;
    Ok(Subcommand::Run {
        input,
        cxx,
        no_cache,
        prog_args,
    })
}

fn parse_cli(args: &[String]) -> Result<Option<Subcommand>, String> {
    if args.is_empty() {
        print_usage();
        return Ok(None);
    }

    match args[0].as_str() {
        "-h" | "--help" => {
            print_usage();
            Ok(None)
        }
        "-V" | "--version" => {
            println!("jewppc {}", env!("CARGO_PKG_VERSION"));
            Ok(None)
        }
        "build" => {
            let mut input: Option<String> = None;
            let mut output: Option<String> = None;
            let mut emit_cpp: Option<String> = None;
            let mut cxx: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "-o" | "--output" => {
                        i += 1;
                        let val = args.get(i).ok_or("Missing path after -o/--output.")?;
                        output = Some(val.clone());
                    }
                    "--emit-cpp" => {
                        i += 1;
                        let val = args.get(i).ok_or("Missing path after --emit-cpp.")?;
                        emit_cpp = Some(val.clone());
                    }
                    "--cxx" => {
                        i += 1;
                        let val = args.get(i).ok_or("Missing compiler path after --cxx.")?;
                        cxx = Some(val.clone());
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("Unknown option '{flag}' for 'build'."));
                    }
                    pos => {
                        if input.is_none() {
                            input = Some(pos.to_string());
                        } else {
                            return Err(format!("Unexpected extra argument '{pos}'."));
                        }
                    }
                }
                i += 1;
            }
            let input = input.ok_or("Missing input .jpp source path for 'build'.")?;
            Ok(Some(Subcommand::Build {
                input,
                output,
                emit_cpp,
                cxx,
            }))
        }
        "run" => Ok(Some(parse_run_args(&args[1..])?)),
        "check" => {
            if args.len() != 2 {
                return Err("Usage: jewppc check <file.jpp>".to_string());
            }
            Ok(Some(Subcommand::Check {
                input: args[1].clone(),
            }))
        }
        "clean-cache" => {
            if args.len() != 1 {
                return Err("Usage: jewppc clean-cache".to_string());
            }
            Ok(Some(Subcommand::CleanCache))
        }
        first
            if first.ends_with(".jpp")
                || first == "--no-cache"
                || first == "--cxx"
                || Path::new(first).is_file() =>
        {
            Ok(Some(parse_run_args(args)?))
        }
        other => Err(format!(
            "Unknown subcommand '{other}'. Execute 'jewppc --help' for usage."
        )),
    }
}

fn cmd_clean_cache() -> ExitCode {
    let root = cache_root();
    if root.exists() {
        match fs::remove_dir_all(&root) {
            Ok(()) => {
                println!("Removed compiler cache directory: {}", root.display());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("ERR_IO_CACHE_CLEAN: Failed to remove '{}': {e}", root.display());
                ExitCode::FAILURE
            }
        }
    } else {
        println!("Cache directory does not exist ({}).", root.display());
        ExitCode::SUCCESS
    }
}

fn exit_code_from_status(st: std::process::ExitStatus) -> ExitCode {
    if st.success() {
        ExitCode::SUCCESS
    } else {
        let code = st.code().unwrap_or(1) as u8;
        ExitCode::from(if code == 0 { 1 } else { code })
    }
}

fn main() -> ExitCode {
    init_windows_utf8_console();

    let args: Vec<String> = env::args().skip(1).collect();
    let cmd = match parse_cli(&args) {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ERR_CLI_ARGUMENT: {msg}");
            return ExitCode::FAILURE;
        }
    };

    match cmd {
        Subcommand::CleanCache => cmd_clean_cache(),

        Subcommand::Check { input } => {
            let loaded = match load_program_recursive(Path::new(&input)) {
                Ok(l) => l,
                Err(msgs) => {
                    for m in &msgs {
                        eprintln!("{m}");
                    }
                    return ExitCode::FAILURE;
                }
            };
            match analyze_loaded(&loaded) {
                Ok(_) => {
                    println!(
                        "PASS: '{}' verified (lexical, syntactic, semantic, Kashrut, and Tea-Bag pool passes succeeded).",
                        input
                    );
                    ExitCode::SUCCESS
                }
                Err(msgs) => {
                    for m in &msgs {
                        eprintln!("{m}");
                    }
                    eprintln!("Compilation aborted with {} diagnostic(s).", msgs.len());
                    ExitCode::FAILURE
                }
            }
        }

        Subcommand::Build {
            input,
            output,
            emit_cpp,
            cxx,
        } => {
            let loaded = match load_program_recursive(Path::new(&input)) {
                Ok(l) => l,
                Err(msgs) => {
                    for m in &msgs {
                        eprintln!("{m}");
                    }
                    return ExitCode::FAILURE;
                }
            };
            let sem = match analyze_loaded(&loaded) {
                Ok(s) => s,
                Err(msgs) => {
                    for m in &msgs {
                        eprintln!("{m}");
                    }
                    eprintln!("Compilation failed with {} error(s).", msgs.len());
                    return ExitCode::FAILURE;
                }
            };
            let cpp_code = codegen::generate_cpp(&loaded.program, &sem);

            let (cpp_path, remove_cpp) = match emit_cpp {
                Some(p) => (PathBuf::from(p), false),
                None => (unique_temp_path("gen", "cpp"), true),
            };
            if let Some(parent) = cpp_path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            if let Err(e) = fs::write(&cpp_path, &cpp_code) {
                eprintln!("ERR_IO_WRITE: Failed to emit C++20 translation unit: {e}");
                return ExitCode::FAILURE;
            }

            let out_path = match output {
                Some(o) => normalize_output_path(&o),
                None => default_binary_path(Path::new(&input)),
            };

            let res = (|| -> Result<(), String> {
                let stdlib_dir = ensure_stdlib_dir()?;
                let backend = detect_cxx_backend(cxx.as_deref())?;
                compile_cpp_to_binary(&cpp_path, &out_path, &stdlib_dir, &backend)
            })();

            if remove_cpp {
                let _ = fs::remove_file(&cpp_path);
            }

            match res {
                Ok(()) => {
                    println!("Built native executable: {}", out_path.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERR_BACKEND_BUILD: {e}");
                    ExitCode::FAILURE
                }
            }
        }

        Subcommand::Run {
            input,
            cxx,
            no_cache,
            prog_args,
        } => {
            let loaded = match load_program_recursive(Path::new(&input)) {
                Ok(l) => l,
                Err(msgs) => {
                    for m in &msgs {
                        eprintln!("{m}");
                    }
                    return ExitCode::FAILURE;
                }
            };
            let sem = match analyze_loaded(&loaded) {
                Ok(s) => s,
                Err(msgs) => {
                    for m in &msgs {
                        eprintln!("{m}");
                    }
                    eprintln!("Compilation failed with {} error(s).", msgs.len());
                    return ExitCode::FAILURE;
                }
            };

            let cpp_code = codegen::generate_cpp(&loaded.program, &sem);
            let cached_exe = binary_cache_path(&cpp_code);

            if !no_cache && cached_exe.is_file() {
                return match Command::new(&cached_exe).args(&prog_args).status() {
                    Ok(st) => exit_code_from_status(st),
                    Err(e) => {
                        eprintln!("ERR_EXEC: Failed to invoke cached executable: {e}");
                        ExitCode::FAILURE
                    }
                };
            }

            let cpp_path = unique_temp_path("run", "cpp");
            let exe_ext = if cfg!(windows) { "exe" } else { "out" };
            let temp_exe = unique_temp_path("run", exe_ext);

            if let Err(e) = fs::write(&cpp_path, &cpp_code) {
                eprintln!("ERR_IO_WRITE: Failed to emit C++20 translation unit: {e}");
                return ExitCode::FAILURE;
            }

            let build_res = (|| -> Result<(), String> {
                let stdlib_dir = ensure_stdlib_dir()?;
                let backend = detect_cxx_backend(cxx.as_deref())?;
                compile_cpp_to_binary(&cpp_path, &temp_exe, &stdlib_dir, &backend)
            })();

            let _ = fs::remove_file(&cpp_path);

            if let Err(e) = build_res {
                let _ = fs::remove_file(&temp_exe);
                eprintln!("ERR_BACKEND_BUILD: {e}");
                return ExitCode::FAILURE;
            }

            if !no_cache {
                if let Some(parent) = cached_exe.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let cached_ok = if fs::rename(&temp_exe, &cached_exe).is_ok() {
                    true
                } else if fs::copy(&temp_exe, &cached_exe).is_ok() {
                    let _ = fs::remove_file(&temp_exe);
                    true
                } else {
                    false
                };

                if cached_ok {
                    return match Command::new(&cached_exe).args(&prog_args).status() {
                        Ok(st) => exit_code_from_status(st),
                        Err(e) => {
                            eprintln!("ERR_EXEC: Failed to invoke cached executable: {e}");
                            ExitCode::FAILURE
                        }
                    };
                }
            }

            let run_status = Command::new(&temp_exe).args(&prog_args).status();
            let _ = fs::remove_file(&temp_exe);

            match run_status {
                Ok(st) => exit_code_from_status(st),
                Err(e) => {
                    eprintln!("ERR_EXEC: Failed to invoke native executable: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::{strip_bidi_controls, ErrorCode};
    use crate::lexer::{eval_gematria, gematria_char_value, lex, TokenKind};

    fn analyze_inline(src: &str) -> Result<String, Vec<ErrorCode>> {
        let tokens = lex(src).map_err(|d| d.into_iter().map(|x| x.code).collect::<Vec<_>>())?;
        let prog = parser::Parser::new(&tokens)
            .parse_program()
            .map_err(|d| d.into_iter().map(|x| x.code).collect::<Vec<_>>())?;
        let sem = kashrut_pool_analyzer::analyze(&prog)
            .map_err(|d| d.into_iter().map(|x| x.code).collect::<Vec<_>>())?;
        Ok(codegen::generate_cpp(&prog, &sem))
    }

    fn compile_and_run_inline(
        name: &str,
        src: &str,
        envs: &[(&str, &str)],
    ) -> std::process::Output {
        let cpp = analyze_inline(src).expect("Jew++ source failed static analysis");
        let cpp_path = unique_temp_path(name, "cpp");
        let exe_ext = if cfg!(windows) { "exe" } else { "out" };
        let exe_path = unique_temp_path(name, exe_ext);
        fs::write(&cpp_path, &cpp).expect("failed writing temp cpp");

        let stdlib_dir = ensure_stdlib_dir().expect("failed staging beit_knesset.hpp");
        let backend = detect_cxx_backend(None).expect("no C++20 compiler detected on host");
        compile_cpp_to_binary(&cpp_path, &exe_path, &stdlib_dir, &backend)
            .expect("C++20 backend failed to build test binary");
        let _ = fs::remove_file(&cpp_path);

        let mut cmd = Command::new(&exe_path);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let output = cmd.output().expect("failed executing compiled binary");
        let _ = fs::remove_file(&exe_path);
        output
    }

    #[test]
    fn test_utf8_bidi_stripping_and_gematria() {
        assert_eq!(gematria_char_value('א'), Some(1));
        assert_eq!(gematria_char_value('ך'), Some(20));
        assert_eq!(gematria_char_value('ת'), Some(400));
        assert_eq!(eval_gematria("חי"), Ok(18));
        assert_eq!(eval_gematria("תריג"), Ok(613));
        assert_eq!(eval_gematria("תרי״ג"), Ok(613));

        let src = "\u{202B}משתנה\u{202C} \u{200F}סכום\u{200E} : מספר = ('חי' | 1) ^ 3;";
        let cleaned = strip_bidi_controls("א\u{200F}ב\u{202C}");
        assert_eq!(cleaned, "אב");
        let tokens = lex(src).expect("should lex cleanly with BiDi controls");
        assert!(matches!(tokens[0].kind, TokenKind::KwVar));
        assert!(tokens.iter().any(|t| matches!(t.kind, TokenKind::Pipe)));
        assert!(tokens.iter().any(|t| matches!(t.kind, TokenKind::Caret)));
    }

    #[test]
    fn test_kashrut_safety_violations_and_hechsher() {
        // Uncleaned KosherBox leak -> ERR_KASHRUT_VIOLATION
        let leak_src = r#"
            כלול "בית_כנסת";
            פונקציה ראשי() -> מספר {
                משתנה תא = כשר(42);
                החזר 0;
            }
        "#;
        let err = analyze_inline(leak_src).expect_err("must detect leak");
        assert!(err.contains(&ErrorCode::ErrKashrutViolation));

        // Uninitialized read -> ERR_KASHRUT_VIOLATION
        let uninit_src = r#"
            כלול "בית_כנסת";
            פונקציה ראשי() -> מספר {
                משתנה א : מספר;
                החזר א;
            }
        "#;
        let err = analyze_inline(uninit_src).expect_err("must detect uninitialized read");
        assert!(err.contains(&ErrorCode::ErrKashrutViolation));

        // Double clean -> ERR_KASHRUT_VIOLATION
        let dbl_src = r#"
            כלול "בית_כנסת";
            פונקציה ראשי() -> מספר {
                משתנה תא = כשר(7);
                לנקות תא;
                לנקות תא;
                החזר 0;
            }
        "#;
        let err = analyze_inline(dbl_src).expect_err("must detect double clean");
        assert!(err.contains(&ErrorCode::ErrKashrutViolation));

        // Use after clean -> ERR_KASHRUT_VIOLATION
        let uaf_src = r#"
            כלול "בית_כנסת";
            פונקציה ראשי() -> מספר {
                משתנה תא = כשר(7);
                לנקות תא;
                החזר *תא;
            }
        "#;
        let err = analyze_inline(uaf_src).expect_err("must detect use after clean");
        assert!(err.contains(&ErrorCode::ErrKashrutViolation));

        // Mixing טרף_מצביע and כשר outside הכשר -> ERR_KASHRUT_VIOLATION
        let mix_src = r#"
            כלול "בית_כנסת";
            פונקציה ראשי() -> מספר {
                משתנה תא = כשר(10);
                משתנה מ : טרף_מצביע<מספר> = טרף_מצביע<מספר>(תא);
                משתנה ערך : מספר = *תא + *מ;
                לנקות תא;
                החזר ערך;
            }
        "#;
        let err = analyze_inline(mix_src).expect_err("must forbid unisolated treif+kosher mixing");
        assert!(err.contains(&ErrorCode::ErrKashrutViolation));

        // Isolated inside הכשר block -> PASS
        let isolated_src = r#"
            כלול "בית_כנסת";
            פונקציה ראשי() -> מספר {
                משתנה תא = כשר(10);
                הכשר {
                    משתנה מ : טרף_מצביע<מספר> = טרף_מצביע<מספר>(תא);
                    *מ = *מ + 5;
                }
                משתנה תוצ : מספר = *תא;
                לנקות תא;
                החזר תוצ;
            }
        "#;
        assert!(analyze_inline(isolated_src).is_ok());
    }

    #[test]
    fn test_tea_bag_pool_static_and_runtime_enforcement() {
        // Fresh allocation while matching size class sits in pool -> ERR_WASTEFUL_ALLOCATION_DISALLOWED
        let wasteful_src = r#"
            כלול "בית_כנסת";
            פונקציה ראשי() -> מספר {
                משתנה ב1 = כשר[מספר; 8];
                לנקות ב1;
                משתנה ב2 = כשר[מספר; 8];
                לנקות ב2;
                החזר 0;
            }
        "#;
        let err = analyze_inline(wasteful_src)
            .expect_err("must reject fresh allocation when pool holds matching slab");
        assert!(err.contains(&ErrorCode::ErrWastefulAllocationDisallowed));

        // Correct reuse via מחזר_כשר for 4 reuses (5 total lifecycle uses before retirement):
        let runtime_reuse_src = r#"
            כלול "בית_כנסת";
            פונקציה ראשי() -> מספר {
                משתנה א = כשר[מספר; 4];
                א[0] = 99;
                לנקות א;
                // Reuse #1: verify zero-scrubbing cleared index 0
                משתנה ב1 = מחזר_כשר[מספר; 4];
                נדר(ב1[0] == 0, "Zero-scrubbing failed on reuse cycle 1");
                ב1[0] = 11;
                לנקות ב1;

                // Reuses #2..#4 (completes MAX_REUSE_CYCLES = 5 total uses and retires slab to OS)
                עבור מ בתוך 0..3 {
                    משתנה ח = מחזר_כשר[מספר; 4];
                    ח[0] = מ + 1;
                    לנקות ח;
                }
                משתנה מדדים : רשימה<מספר> = סטטיסטיקת_מאגר();
                // stats = [os_allocs, pool_reuses, zero_scrubs, os_retirements]
                נדר(מדדים[0] == 1, "Expected 1 OS alloc before retirement");
                נדר(מדדים[1] == 4, "Expected 4 pool reuses across 5 lifecycle uses");
                נדר(מדדים[2] == 5, "Expected 5 zero scrubs across 5 lifecycle releases");
                נדר(מדדים[3] == 1, "Expected 1 OS retirement after 5 total uses");

                // After retirement, מחזר_כשר falls back cleanly to a fresh OS allocation at runtime
                משתנה ג = מחזר_כשר[מספר; 4];
                לנקות ג;
                מדדים = סטטיסטיקת_מאגר();
                נדר(מדדים[0] == 2, "Expected 2nd OS alloc after slab retirement");
                החזר 0;
            }
        "#;
        let out = compile_and_run_inline("teabag_cycle", runtime_reuse_src, &[]);
        assert!(
            out.status.success(),
            "Tea-Bag runtime test failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn test_native_gematria_bitwise_shekel_bytes_and_crypto_tcp() {
        let full_src = r#"
            כלול "בית_כנסת";
            פונקציה ראשי() -> תוצאה<מספר, מחרוזת> {
                // Bitwise + Gematria
                קבוע חוק : מספר = ('חי' << 2) | 3;
                נדר((חוק & ~1) == 74, "Bitwise/Gematria mismatch");

                // Unsigned Shekel arithmetic
                משתנה סכום : שקל = 'חי' + 82;
                נדר(ערך_שקל(סכום) == 100, "Shekel arithmetic mismatch");

                // Bytes vector
                משתנה ב : בתים = בתים_ממחרוזת("ABC");
                דחוף_בית(ב, 68);
                נדר(סכום_בתים(ב) == 65 + 66 + 67 + 68, "Bytes sum mismatch");
                נדר(בתים_למחרוזת(ב) == "ABCD", "Bytes string conversion mismatch");

                // Hashing & Ed25519 + Base58Check address
                קבוע ה_ש : מחרוזת = שא256("shekelchain");
                קבוע ה_ב : מחרוזת = בלייק3("shekelchain");
                נדר(אורך(ה_ש) == 64 && אורך(ה_ב) == 64, "Hash hex length invalid");
                קבוע סוד : מחרוזת = מפתח_מזרע("genesis-test-seed");
                קבוע פומבי : מחרוזת = מפתח_ציבורי(סוד);
                קבוע כתובת : מחרוזת = כתובת_מפתח(פומבי);
                נדר(אמת_כתובת(כתובת), "Invalid SHK1 address");
                קבוע חתימה : מחרוזת = חתום(סוד, ה_ב);
                נדר(אמת_חתימה(פומבי, ה_ב, חתימה), "Ed25519 verify failed");

                // Binary pack/unpack
                קבוע ארז : מחרוזת = ארוז_בינארי(["TX", "500", כתובת]);
                משתנה פרק : רשימה<מחרוזת> = פרוק_בינארי(ארז)?;
                נדר(אורך(פרק) == 3 && פרק[1] == "500", "Binary unpack mismatch");

                // UTC Shabbat window deterministic check
                // 2026-12-04 20:00:00 UTC is Friday 20:00 UTC (epoch = 1796414400)
                נדר(שעת_שבת_UTC(1796414400), "Friday 20:00 UTC must be Shabbat");
                // 2026-12-03 12:00:00 UTC is Thursday 12:00 UTC (epoch = 1796299200)
                נדר(!שעת_שבת_UTC(1796299200), "Thursday UTC must not be Shabbat");

                // Environmental telemetry override check
                נדר(טמפרטורת_מעבד_עשיריות() == 374, "Expected simulated 37.4C temp");
                נדר(עומס_מעבד_עשיריות() == 380, "Expected simulated 38.0% load");

                // Loopback TCP socket test on dedicated high port
                משתנה שרת : מספר = האזן_רשת("127.0.0.1", 26130)?;
                משתנה לקוח : מספר = התחבר_רשת("127.0.0.1", 26130, 1000)?;
                משתנה מקבל : מספר = קבל_חיבור(שרת, 1000)?;
                משתנה נשלח : מספר = שלח_חבילה(לקוח, "PING_SHEKEL")?;
                נדר(נשלח > 0, "Send failed");
                משתנה התקבל : מחרוזת = קבל_חבילה(מקבל, 1000)?;
                נדר(התקבל == "PING_SHEKEL", "TCP frame mismatch");
                סגור_רשת(לקוח);
                סגור_רשת(מקבל);
                סגור_רשת(שרת);

                // Deterministic suspension
                שבת(10);
                הדפס("NATIVE_CORE_VERIFIED");
                החזר הצלחה(0);
            }
        "#;
        let out = compile_and_run_inline(
            "core_runtime",
            full_src,
            &[
                ("SHEKELD_SIM_TEMP_TENTHS", "374"),
                ("SHEKELD_SIM_LOAD_TENTHS", "380"),
            ],
        );
        assert!(
            out.status.success(),
            "Core runtime test failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("NATIVE_CORE_VERIFIED"));

        // Verify Shekel unsigned underflow aborts cleanly
        let underflow_src = r#"
            כלול "בית_כנסת";
            פונקציה ראשי() -> מספר {
                משתנה א : שקל = 10;
                משתנה ב : שקל = 25;
                משתנה ג : שקל = א - ב;
                החזר ערך_שקל(ג);
            }
        "#;
        let uout = compile_and_run_inline("shekel_underflow", underflow_src, &[]);
        assert!(!uout.status.success());
        assert!(String::from_utf8_lossy(&uout.stderr).contains("ERR_SHEKEL_ARITHMETIC_UNDERFLOW"));
    }

    #[test]
    fn test_callgraph_mutability_inference_struct_and_const_list() {
        let src = r#"
            כלול "בית_כנסת";
            מבנה מצב_בדיקה {
                גובה : מספר,
                פריטים : רשימה<מחרוזת>,
            }
            פונקציה דחוף_פנימי(ר : רשימה<מחרוזת>, ערך : מחרוזת) -> ריק {
                דחוף(ר, ערך);
            }
            פונקציה עדכן_מצב(מ : מצב_בדיקה, חדש : מספר) -> ריק {
                מ.גובה = חדש;
                דחוף_פנימי(מ.פריטים, "OK");
            }
            פונקציה ספור_קריאה(ר : רשימה<מחרוזת>) -> מספר {
                החזר אורך(ר);
            }
            פונקציה ראשי() -> מספר {
                משתנה מ : מצב_בדיקה = מצב_בדיקה {
                    גובה: 1,
                    פריטים: ["INIT"],
                };
                עדכן_מצב(מ, 42);
                נדר(מ.גובה == 42, "In-place struct field mutation failed across call boundary");
                נדר(אורך(מ.פריטים) == 2 && מ.פריטים[1] == "OK", "Field-root transitive list mutation failed");

                קבוע ק : רשימה<מחרוזת> = ["A", "B", "C"];
                נדר(ספור_קריאה(ק) == 3, "const list read-only borrow failed");
                החזר 0;
            }
        "#;
        let out = compile_and_run_inline("mut_infer", src, &[]);
        assert!(
            out.status.success(),
            "Mutability inference runtime test failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn test_dns_resolution_localhost_and_invalid_host() {
        let src = r#"
            כלול "בית_כנסת";
            פונקציה ראשי() -> תוצאה<מספר, מחרוזת> {
                משתנה שרת : מספר = האזן_רשת("localhost", 26139)?;
                משתנה לקוח : מספר = התחבר_רשת("localhost", 26139, 1000)?;
                משתנה מקבל : מספר = קבל_חיבור(שרת, 1000)?;
                שלח_חבילה(לקוח, "DNS_OK")?;
                משתנה ג : מחרוזת = קבל_חבילה(מקבל, 1000)?;
                נדר(ג == "DNS_OK", "localhost DNS TCP failed");
                סגור_רשת(לקוח);
                סגור_רשת(מקבל);
                סגור_רשת(שרת);

                משתנה שג : תוצאה<מספר, מחרוזת> = התחבר_רשת("nonexistent.invalid.shekel", 6130, 500);
                משתנה נכשל_נכון : בוליאני = שקר;
                התאם שג {
                    שגיאה(הודעה) => {
                        אם תת_מחרוזת(הודעה, 0, 19) == "ERR_NET_DNS_RESOLVE" {
                            נכשל_נכון = אמת;
                        }
                    },
                    הצלחה(ס) => { סגור_רשת(ס); },
                }
                נדר(נכשל_נכון, "Unresolvable hostname must fail with ERR_NET_DNS_RESOLVE");
                החזר הצלחה(0);
            }
        "#;
        let out = compile_and_run_inline("dns_res", src, &[]);
        assert!(
            out.status.success(),
            "DNS test failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn test_wallet_kdf_encryption_and_http_helpers() {
        let src = r#"
            כלול "בית_כנסת";
            פונקציה ראשי() -> תוצאה<מספר, מחרוזת> {
                קבוע סוד : מחרוזת = "95bde504f0d10f249e8bbef44f7b0a81a5d468c75f399dd553bb16a7ce83b7a7";
                קבוע מוצפן : מחרוזת = הצפן_סוד(סוד, "strong_pass_123")?;
                נדר(תת_מחרוזת(מוצפן, 0, 3) == "V2:", "Encrypted blob must carry V2 prefix");
                קבוע מפוענח : מחרוזת = פענח_סוד(מוצפן, "strong_pass_123")?;
                נדר(מפוענח == סוד, "Wallet decryption round-trip mismatch");

                משתנה כשל_סיסמה : בוליאני = שקר;
                קבוע ר_שגיאה : תוצאה<מחרוזת, מחרוזת> = פענח_סוד(מוצפן, "wrong_pass");
                התאם ר_שגיאה {
                    שגיאה(הוד) => {
                        אם תת_מחרוזת(הוד, 0, 25) == "ERR_WALLET_WRONG_PASSWORD" {
                            כשל_סיסמה = אמת;
                        }
                    },
                    הצלחה(_) => {},
                }
                נדר(כשל_סיסמה, "Wrong password must fail with ERR_WALLET_WRONG_PASSWORD");

                קבוע חוץ_אייפי : מחרוזת = מפה_פורט_upnp(16130, 60)?;
                נדר(חוץ_אייפי == "203.0.113.99", "Simulated UPnP IP mismatch");

                קבוע דף : מחרוזת = דף_לוח_בקרה_html();
                נדר(אורך(דף) > 200, "Dashboard HTML must be non-empty");
                החזר הצלחה(0);
            }
        "#;
        let out = compile_and_run_inline("wallet_upnp_http", src, &[("SHEKELD_SIM_UPNP_IP", "203.0.113.99")]);
        assert!(
            out.status.success(),
            "Wallet/UPnP/HTTP runtime test failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn test_v2_http_full_stun_log_and_static_web() {
        let dir = unique_temp_path("v2_static_web", "dir");
        fs::create_dir_all(&dir).expect("create static web dir");
        fs::write(dir.join("index.html"), "<html>v2-plugin</html>").expect("write plugin html");
        let dir_esc = dir.to_string_lossy().replace('\\', "\\\\");
        let log_path = dir.join("blocks.log").to_string_lossy().replace('\\', "\\\\");

        let src = format!(
            r#"
            כלול "בית_כנסת";
            פונקציה ראשי() -> תוצאה<מספר, מחרוזת> {{
                // 1. STUN simulated discovery
                קבוע ס : מחרוזת = גלה_כתובת_stun("stun.l.google.com", 19302)?;
                נדר(ס == "198.51.100.7:16730", "Simulated STUN mismatch");

                // 2. Append-only framed log round-trip
                הוסף_רשומה_ממוסגרת("{log_path}", "REC_ONE")?;
                הוסף_רשומה_ממוסגרת("{log_path}", "REC_TWO")?;
                קבוע רשומות : רשימה<מחרוזת> = קרא_רשומות_ממוסגרות("{log_path}")?;
                נדר(אורך(רשומות) == 2 && רשומות[0] == "REC_ONE" && רשומות[1] == "REC_TWO", "Log records mismatch");

                // 3. Safe static plugin reader + traversal rejection
                קבוע דף : מחרוזת = קרא_קובץ_רשת_סטטי("{dir_esc}", "/")?;
                נדר(דף == "<html>v2-plugin</html>", "Static web plugin read mismatch");
                משתנה נחסם : בוליאני = שקר;
                קבוע ת_רע : תוצאה<מחרוזת, מחרוזת> = קרא_קובץ_רשת_סטטי("{dir_esc}", "/../secret.txt");
                התאם ת_רע {{
                    שגיאה(_) => {{ נחסם = אמת; }},
                    הצלחה(_) => {{}},
                }}
                נדר(נחסם, "Path traversal must be rejected");

                // 4. DNS seed resolution + simulated public seed manifest
                קבוע זרעי_דנס : רשימה<מחרוזת> = גלה_זרעי_dns("localhost", 6130)?;
                נדר(אורך(זרעי_דנס) >= 1 && זרעי_דנס[0] == "127.0.0.1:6130", "DNS seed localhost mismatch");
                קבוע מניפסט : מחרוזת = משוך_רשימת_זרעים("https://seeds.example/seeds.txt")?;
                נדר(מניפסט == "PEER=198.51.100.10:6130", "Simulated seed manifest mismatch");

                החזר הצלחה(0);
            }}
        "#
        );
        let out = compile_and_run_inline(
            "v2_builtins",
            &src,
            &[
                ("SHEKELD_SIM_STUN_ADDR", "198.51.100.7:16730"),
                ("SHEKELD_SIM_SEED_MANIFEST", "PEER=198.51.100.10:6130"),
            ],
        );
        let _ = fs::remove_dir_all(&dir);
        assert!(
            out.status.success(),
            "v2 builtins runtime test failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
