//! Identifies CLI agents in a process group and reads the account environment of a
//! running (or Lomi-spawned) CLI, without reading credentials.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use crate::catalog::CATALOG;
pub use crate::catalog::TitleCli;
use serde::{Deserialize, Serialize};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use std::borrow::Cow;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::io::Read;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

pub const LIMIT: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct TitleProcess {
    pub cli: TitleCli,
    pub pid: u32,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn identify(executable: &Path, argv: &[&[u8]]) -> Option<TitleCli> {
    match program_name(executable)?.as_ref() {
        "node" | "nodejs" | "bun" => {
            // Only match the name the process was started with (or gave itself) or the
            // first script passed to Node/Bun. Never search prompt text, later arguments,
            // or shell command contents.
            let invoked = os_string_from_bytes(argv.first()?);
            if let Some(cli) =
                program_name(Path::new(&invoked)).and_then(|name| identify_name(&name))
            {
                return Some(cli);
            }
            let script = node_script(argv.get(1..)?, executable.file_name()?)?;
            identify_script(Path::new(&os_string_from_bytes(script.script)))
        }
        name if python_runtime(name) => identify_python(argv),
        // Some installers name the binary by its version or platform.
        name => identify_name(name).or_else(|| {
            let folder = executable.parent()?;
            CATALOG
                .iter()
                .find(|entry| {
                    entry
                        .process
                        .folders
                        .iter()
                        .any(|end| folder.ends_with(end))
                })
                .map(|entry| entry.cli)
        }),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn program_name(path: &Path) -> Option<Cow<'_, str>> {
    let name = path.file_name()?.to_str()?;
    if !cfg!(windows) {
        return Some(name.into());
    }
    // Windows file names ignore case, and programs carry an `.exe` suffix.
    let name = name.to_ascii_lowercase();
    Some(name.strip_suffix(".exe").unwrap_or(&name).to_owned().into())
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn identify_name(name: &str) -> Option<TitleCli> {
    CATALOG
        .iter()
        .find(|entry| entry.commands.contains(&name) || entry.process.executables.contains(&name))
        .map(|entry| entry.cli)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn identify_script(script: &Path) -> Option<TitleCli> {
    // Installed console entrypoints may be passed through a runtime unchanged.
    if script
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|name| name == "bin" || name == ".bin")
        && let Some(cli) = program_name(script).and_then(|name| identify_name(&name))
    {
        return Some(cli);
    }
    CATALOG
        .iter()
        .find(|entry| {
            entry
                .process
                .scripts
                .iter()
                .any(|suffix| script.ends_with(suffix))
        })
        .map(|entry| entry.cli)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn python_runtime(name: &str) -> bool {
    let normalized = name.to_ascii_lowercase();
    let name = normalized.as_str();
    name == "python"
        || name.strip_prefix("python").is_some_and(|version| {
            !version.is_empty()
                && version
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'.')
        })
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn needs_arguments(executable: &Path) -> bool {
    program_name(executable).is_some_and(|name| {
        matches!(name.as_ref(), "node" | "nodejs" | "bun") || python_runtime(&name)
    })
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn identify_python(argv: &[&[u8]]) -> Option<TitleCli> {
    python_invocation(argv).map(|invocation| invocation.cli)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub struct PythonInvocation<'a> {
    cli: TitleCli,
    arguments: &'a [&'a [u8]],
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn python_invocation<'a>(argv: &'a [&'a [u8]]) -> Option<PythonInvocation<'a>> {
    let mut index = 1;
    while let Some(arg) = argv.get(index).copied() {
        match arg {
            b"-m" => {
                let module = argv.get(index + 1).copied()?;
                let module = std::str::from_utf8(module).ok()?;
                let cli = CATALOG
                    .iter()
                    .find(|entry| entry.process.modules.contains(&module))?
                    .cli;
                return Some(PythonInvocation {
                    cli,
                    arguments: &argv[index + 2..],
                });
            }
            b"-c" | b"-" => return None,
            b"-W" | b"-X" => {
                argv.get(index + 1)?;
                index += 2;
            }
            b"-u" | b"-B" | b"-E" | b"-I" | b"-s" | b"-S" | b"-O" | b"-OO" => {
                index += 1;
            }
            b"--" => {
                let script = argv.get(index + 1).copied()?;
                let cli = identify_script(Path::new(&os_string_from_bytes(script)))?;
                return Some(PythonInvocation {
                    cli,
                    arguments: &argv[index + 2..],
                });
            }
            _ if arg.starts_with(b"-") => return None,
            _ => {
                let cli = identify_script(Path::new(&os_string_from_bytes(arg)))?;
                return Some(PythonInvocation {
                    cli,
                    arguments: &argv[index + 1..],
                });
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub struct NodeInvocation<'a> {
    script: &'a [u8],
    arguments: &'a [&'a [u8]],
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn node_script<'a>(
    args: &'a [&'a [u8]],
    runtime: &std::ffi::OsStr,
) -> Option<NodeInvocation<'a>> {
    let is_bun = program_name(Path::new(runtime)).is_some_and(|name| name == "bun");
    let mut index = usize::from(is_bun && args.first().is_some_and(|arg| *arg == b"run"));
    while let Some(arg) = args.get(index).copied() {
        if arg == b"--" {
            let script_index = index + 1;
            return Some(NodeInvocation {
                script: args.get(script_index)?,
                arguments: args.get(script_index + 1..).unwrap_or_default(),
            });
        }
        if !arg.starts_with(b"-") {
            return Some(NodeInvocation {
                script: arg,
                arguments: args.get(index + 1..).unwrap_or_default(),
            });
        }
        // Eval/print modes execute inline text, which must never identify a CLI.
        if matches!(arg, b"-e" | b"--eval" | b"-p" | b"--print") {
            return None;
        }
        if matches!(
            arg,
            b"-r"
                | b"--require"
                | b"--import"
                | b"--loader"
                | b"--experimental-loader"
                | b"--inspect-port"
                | b"--watch-path"
                | b"--conditions"
                | b"-C"
        ) {
            args.get(index + 1)?;
            index += 2;
        } else if arg.starts_with(b"--") {
            // Node accepts both --option value and --option=value. Unknown options
            // make the script position ambiguous, so fail closed.
            let option = arg.split(|byte| *byte == b'=').next()?;
            if !matches!(
                option,
                b"--no-warnings"
                    | b"--use-system-ca"
                    | b"--trace-warnings"
                    | b"--enable-source-maps"
                    | b"--experimental-strip-types"
                    | b"--experimental-transform-types"
                    | b"--watch"
                    | b"--watch-path"
            ) {
                return None;
            }
            index += 1;
        } else {
            return None;
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub fn process_in_group(group: u32) -> Option<TitleProcess> {
    let mut pending = vec![group];
    // Bound /proc traversal to 64 wrapper descendants per terminal group.
    for _ in 0..64 {
        let pid = pending.pop()?;
        let root = PathBuf::from(format!("/proc/{pid}"));
        let Ok(stat) = fs::read_to_string(root.join("stat")) else {
            continue;
        };
        let process_group = stat
            .rsplit_once(") ")
            .and_then(|(_, fields)| fields.split_whitespace().nth(2))
            .and_then(|value| value.parse::<u32>().ok());
        if process_group != Some(group) {
            continue;
        }
        if let Ok(executable) = fs::read_link(root.join("exe")) {
            let mut argv = Vec::new();
            if needs_arguments(&executable) {
                if let Ok(file) = fs::File::open(root.join("cmdline")) {
                    let _ = file.take(4096).read_to_end(&mut argv);
                }
            }
            let argv = argv.split(|byte| *byte == 0).collect::<Vec<_>>();
            if let Some(cli) = identify(&executable, &argv) {
                return Some(TitleProcess { cli, pid });
            }
        }
        if let Ok(children) = fs::read_to_string(root.join(format!("task/{pid}/children"))) {
            pending.extend(
                children
                    .split_whitespace()
                    .filter_map(|pid| pid.parse::<u32>().ok())
                    .take(64 - pending.len().min(64)),
            );
        }
    }
    None
}

#[cfg(target_os = "macos")]
pub fn process_in_group(group: u32) -> Option<TitleProcess> {
    macos_process::process_in_group(group)
}

/// The first CLI at or below `root`, breadth-first: Windows has no foreground process group.
#[cfg(windows)]
pub fn process_in_tree(root: u32) -> Option<TitleProcess> {
    windows_process::process_in_tree(root)
}

#[cfg(windows)]
mod windows_process {
    use super::{LIMIT, TitleProcess, identify, needs_arguments, parse_environment_block};
    use std::{
        collections::{HashSet, VecDeque},
        ffi::{OsString, c_void},
        mem::{MaybeUninit, size_of},
        os::windows::{
            ffi::OsStringExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        path::PathBuf,
        ptr::null_mut,
    };
    use windows_sys::{
        Wdk::System::Threading::{
            NtQueryInformationProcess, ProcessBasicInformation, ProcessCommandLineInformation,
        },
        Win32::{
            Foundation::{FILETIME, INVALID_HANDLE_VALUE, LocalFree, UNICODE_STRING},
            System::{
                Diagnostics::{
                    Debug::ReadProcessMemory,
                    ToolHelp::{
                        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                        TH32CS_SNAPPROCESS,
                    },
                },
                Memory::{MEMORY_BASIC_INFORMATION, VirtualQueryEx},
                Threading::{
                    GetProcessTimes, OpenProcess, PEB, PROCESS_ACCESS_RIGHTS,
                    PROCESS_BASIC_INFORMATION, PROCESS_QUERY_INFORMATION,
                    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, QueryFullProcessImageNameW,
                    RTL_USER_PROCESS_PARAMETERS,
                },
            },
            UI::Shell::CommandLineToArgvW,
        },
    };

    // `Environment` follows `CommandLine`, the last field windows-sys declares.
    const ENVIRONMENT_OFFSET: usize = size_of::<RTL_USER_PROCESS_PARAMETERS>();
    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(ENVIRONMENT_OFFSET == 0x80);

    fn open(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> Option<OwnedHandle> {
        let handle = unsafe { OpenProcess(access, 0, pid) };
        (!handle.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(handle) })
    }

    fn created(process: &OwnedHandle) -> Option<u64> {
        let mut created = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let ok = unsafe {
            GetProcessTimes(
                process.as_raw_handle(),
                &mut created,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        (ok != 0)
            .then(|| (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }

    fn image_path(process: &OwnedHandle) -> Option<PathBuf> {
        let mut path = vec![0u16; 32768];
        let mut length = path.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(process.as_raw_handle(), 0, path.as_mut_ptr(), &mut length)
        };
        (ok != 0).then(|| OsString::from_wide(&path[..length as usize]).into())
    }

    pub fn process_path(pid: u32) -> Option<PathBuf> {
        image_path(&open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?)
    }

    /// (pid, parent pid) of every process.
    fn snapshot() -> Option<Vec<(u32, u32)>> {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            return None;
        }
        let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut processes = Vec::new();
        let mut found = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
        while found != 0 {
            processes.push((entry.th32ProcessID, entry.th32ParentProcessID));
            found = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
        }
        Some(processes)
    }

    pub fn process_in_tree(root: u32) -> Option<TitleProcess> {
        let processes = snapshot()?;
        let mut pending = VecDeque::from([(root, 0)]);
        let mut visited = HashSet::new();
        while visited.len() < 64 {
            let (pid, parent_created) = pending.pop_front()?;
            if !visited.insert(pid) {
                continue;
            }
            let Some(process) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else {
                continue;
            };
            // Parent ids outlive their process, so an older "child" belongs to a reused pid.
            let Some(created) = created(&process).filter(|created| *created >= parent_created)
            else {
                continue;
            };
            if let Some(executable) = image_path(&process) {
                let arguments = needs_arguments(&executable)
                    .then(|| arguments(&process))
                    .flatten()
                    .unwrap_or_default();
                let argv = arguments.iter().map(Vec::as_slice).collect::<Vec<_>>();
                if let Some(cli) = identify(&executable, &argv) {
                    return Some(TitleProcess { cli, pid });
                }
            }
            pending.extend(
                processes
                    .iter()
                    .filter(|(_, parent)| *parent == pid)
                    .map(|(child, _)| (*child, created)),
            );
        }
        None
    }

    pub fn process_arguments(pid: u32) -> Option<Vec<Vec<u8>>> {
        arguments(&open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?)
    }

    fn arguments(process: &OwnedHandle) -> Option<Vec<Vec<u8>>> {
        let mut size = 0u32;
        // The sizing call reports a failure status; only the size matters.
        unsafe {
            NtQueryInformationProcess(
                process.as_raw_handle(),
                ProcessCommandLineInformation,
                null_mut(),
                0,
                &mut size,
            )
        };
        let header = size_of::<UNICODE_STRING>();
        if (size as usize) < header || u64::from(size) > LIMIT {
            return None;
        }
        // u64 elements keep the leading UNICODE_STRING aligned.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let status = unsafe {
            NtQueryInformationProcess(
                process.as_raw_handle(),
                ProcessCommandLineInformation,
                buffer.as_mut_ptr().cast(),
                size,
                &mut size,
            )
        };
        if status < 0 {
            return None;
        }
        let length = usize::from(unsafe { buffer.as_ptr().cast::<UNICODE_STRING>().read() }.Length);
        let bytes =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), buffer.len() * 8) };
        let mut line = bytes
            .get(header..header + length)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_ne_bytes(*unit))
            .collect::<Vec<_>>();
        // CommandLineToArgvW answers an empty line with the caller's own executable.
        if line.is_empty() {
            return None;
        }
        line.push(0);
        let mut count = 0i32;
        let argv = unsafe { CommandLineToArgvW(line.as_ptr(), &mut count) };
        if argv.is_null() {
            return None;
        }
        let arguments = unsafe { std::slice::from_raw_parts(argv, count.max(0) as usize) }
            .iter()
            .map(|&argument| {
                let mut length = 0;
                while unsafe { *argument.add(length) } != 0 {
                    length += 1;
                }
                let argument = unsafe { std::slice::from_raw_parts(argument, length) };
                String::from_utf16_lossy(argument).into_bytes()
            })
            .collect();
        unsafe { LocalFree(argv.cast()) };
        Some(arguments)
    }

    fn read<T: Copy>(process: &OwnedHandle, address: *const c_void) -> Option<T> {
        let mut value = MaybeUninit::<T>::uninit();
        let mut count = 0;
        let ok = unsafe {
            ReadProcessMemory(
                process.as_raw_handle(),
                address,
                value.as_mut_ptr().cast(),
                size_of::<T>(),
                &mut count,
            )
        };
        // Only used for pointers and PEB, which are valid for any bit pattern.
        (ok != 0 && count == size_of::<T>()).then(|| unsafe { value.assume_init() })
    }

    pub fn process_environment(pid: u32) -> Result<Vec<Vec<u8>>, String> {
        // Another pointer width would need the WOW64 structure layouts.
        if cfg!(not(target_pointer_width = "64")) {
            return Err("Reading the CLI environment requires a 64-bit build of Lomi.".into());
        }
        environment(pid).ok_or_else(|| "Cannot read the running CLI environment.".into())
    }

    fn environment(pid: u32) -> Option<Vec<Vec<u8>>> {
        let process = open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)?;
        let mut basic = PROCESS_BASIC_INFORMATION::default();
        let status = unsafe {
            NtQueryInformationProcess(
                process.as_raw_handle(),
                ProcessBasicInformation,
                (&raw mut basic).cast(),
                size_of::<PROCESS_BASIC_INFORMATION>() as u32,
                null_mut(),
            )
        };
        if status < 0 || basic.PebBaseAddress.is_null() {
            return None;
        }
        let peb: PEB = read(&process, basic.PebBaseAddress.cast())?;
        if peb.ProcessParameters.is_null() {
            return None;
        }
        let field = peb
            .ProcessParameters
            .cast::<u8>()
            .wrapping_add(ENVIRONMENT_OFFSET);
        let address = read::<usize>(&process, field.cast())?;
        let mut region = MEMORY_BASIC_INFORMATION::default();
        let size = unsafe {
            VirtualQueryEx(
                process.as_raw_handle(),
                address as *const c_void,
                &mut region,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if address == 0 || size == 0 {
            return None;
        }
        let available = (region.BaseAddress as usize)
            .checked_add(region.RegionSize)?
            .checked_sub(address)?
            .min(LIMIT as usize);
        let mut block = vec![0u16; available / 2];
        let mut count = 0;
        let ok = unsafe {
            ReadProcessMemory(
                process.as_raw_handle(),
                address as *const c_void,
                block.as_mut_ptr().cast(),
                block.len() * 2,
                &mut count,
            )
        };
        if ok == 0 || count != block.len() * 2 {
            return None;
        }
        parse_environment_block(&block)
    }
}

/// UTF-8 `NAME=value` entries of a Windows environment block, with upper-cased names
/// because Windows ignores their case. `None` if the block is cut off.
#[cfg(any(windows, test))]
fn parse_environment_block(mut block: &[u16]) -> Option<Vec<Vec<u8>>> {
    let mut entries = Vec::new();
    loop {
        let end = block.iter().position(|unit| *unit == 0)?;
        if end == 0 {
            return Some(entries);
        }
        let mut entry = String::from_utf16_lossy(&block[..end]).into_bytes();
        // Hidden per-drive entries such as `=C:=C:\dir` start their name with `=`.
        if let Some(separator) = entry.iter().skip(1).position(|byte| *byte == b'=') {
            entry[..=separator].make_ascii_uppercase();
        }
        entries.push(entry);
        block = &block[end + 1..];
    }
}

#[cfg(target_os = "macos")]
pub mod macos_process {
    use super::{MAX_PROCESS_ARGS, TitleProcess, identify, needs_arguments, parse_process_args};
    use std::{
        collections::HashSet, ffi::OsString, mem::MaybeUninit, os::unix::ffi::OsStringExt,
        path::PathBuf,
    };

    #[link(name = "proc")]
    unsafe extern "C" {
        fn proc_listchildpids(
            ppid: libc::pid_t,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }

    fn process_info(pid: u32) -> Option<libc::proc_bsdinfo> {
        let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let count = unsafe {
            proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        (count == size).then(|| unsafe { info.assume_init() })
    }

    pub fn process_path(pid: u32) -> Option<PathBuf> {
        let mut buffer = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let count = unsafe {
            proc_pidpath(
                pid as libc::c_int,
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
            )
        };
        if count <= 0 {
            return None;
        }
        buffer.truncate(buffer.iter().position(|byte| *byte == 0)?);
        (!buffer.is_empty()).then(|| PathBuf::from(OsString::from_vec(buffer)))
    }

    fn children(pid: u32, limit: usize) -> Vec<u32> {
        if limit == 0 {
            return Vec::new();
        }
        let mut buffer = [0i32; 64];
        let count = unsafe {
            proc_listchildpids(
                pid as libc::pid_t,
                buffer.as_mut_ptr().cast(),
                std::mem::size_of_val(&buffer) as libc::c_int,
            )
        };
        if count <= 0 {
            return Vec::new();
        }
        buffer
            .iter()
            .take((count as usize).min(limit))
            .filter_map(|pid| (*pid > 0).then_some(*pid as u32))
            .collect()
    }

    pub fn process_in_group(group: u32) -> Option<TitleProcess> {
        let mut pending = vec![group];
        let mut visited = HashSet::new();
        let mut examined = 0usize;
        while examined < 64 {
            let pid = pending.pop()?;
            if pid <= 1 || !visited.insert(pid) {
                continue;
            }
            examined += 1;
            let Some(info) = process_info(pid) else {
                continue;
            };
            if info.pbi_pid != pid || info.pbi_pgid != group {
                continue;
            }
            if let Some(executable) = process_path(pid) {
                let cli = if needs_arguments(&executable) {
                    process_args(pid).and_then(|bytes| {
                        parse_process_args(&bytes)
                            .and_then(|parsed| identify(&executable, &parsed.argv))
                    })
                } else {
                    identify(&executable, &[])
                };
                if let Some(cli) = cli {
                    return Some(TitleProcess { cli, pid });
                }
            }
            let remaining = 64usize.saturating_sub(examined + pending.len());
            pending.extend(children(pid, remaining));
        }
        None
    }

    pub fn process_args(pid: u32) -> Option<Vec<u8>> {
        let mut name = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as libc::c_int];
        let mut length = 0usize;
        let result = unsafe {
            libc::sysctl(
                name.as_mut_ptr(),
                name.len() as libc::c_uint,
                std::ptr::null_mut(),
                &mut length,
                std::ptr::null_mut(),
                0,
            )
        };
        if result != 0 || length == 0 || length > MAX_PROCESS_ARGS {
            return None;
        }
        let mut bytes = vec![0u8; length];
        let mut actual = bytes.len();
        let result = unsafe {
            libc::sysctl(
                name.as_mut_ptr(),
                name.len() as libc::c_uint,
                bytes.as_mut_ptr().cast(),
                &mut actual,
                std::ptr::null_mut(),
                0,
            )
        };
        if result != 0 || actual > bytes.len() {
            return None;
        }
        bytes.truncate(actual);
        Some(bytes)
    }
}

#[cfg(target_os = "macos")]
pub const MAX_PROCESS_ARGS: usize = 1024 * 1024;

#[cfg(target_os = "macos")]
pub struct ParsedProcessArgs<'a> {
    pub argv: Vec<&'a [u8]>,
    pub environment: Vec<&'a [u8]>,
}

#[cfg(target_os = "macos")]
pub fn parse_process_args(bytes: &[u8]) -> Option<ParsedProcessArgs<'_>> {
    const MAX_ITEMS: usize = 4096;

    if bytes.len() < std::mem::size_of::<i32>() || bytes.len() > MAX_PROCESS_ARGS {
        return None;
    }
    let argc = i32::from_ne_bytes(bytes[..4].try_into().ok()?);
    if !(1..=MAX_ITEMS as i32).contains(&argc) {
        return None;
    }
    let mut index = 4usize;
    let executable_end = bytes[index..].iter().position(|byte| *byte == 0)? + index;
    if executable_end == index {
        return None;
    }
    index = executable_end + 1;
    while bytes.get(index) == Some(&0) {
        index += 1;
    }

    let mut argv = Vec::with_capacity(argc as usize);
    for _ in 0..argc {
        let end = bytes.get(index..)?.iter().position(|byte| *byte == 0)? + index;
        argv.push(&bytes[index..end]);
        index = end + 1;
    }
    while bytes.get(index) == Some(&0) {
        index += 1;
    }

    let mut environment = Vec::new();
    while index < bytes.len() {
        let end = bytes.get(index..)?.iter().position(|byte| *byte == 0)? + index;
        if end == index {
            break;
        }
        environment.push(&bytes[index..end]);
        if environment.len() > MAX_ITEMS {
            return None;
        }
        index = end + 1;
    }
    Some(ParsedProcessArgs { argv, environment })
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn environment_value<'a>(entries: &[&'a [u8]], name: &[u8]) -> Option<&'a [u8]> {
    entries
        .iter()
        .find_map(|entry| entry.strip_prefix(name).filter(|value| !value.is_empty()))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn environment_path(value: Option<&[u8]>) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    value.map(|value| PathBuf::from(std::ffi::OsString::from_vec(value.to_vec())))
}

#[cfg(windows)]
pub fn environment_path(value: Option<&[u8]>) -> Option<PathBuf> {
    value.map(|value| PathBuf::from(String::from_utf8_lossy(value).into_owned()))
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn usage_subprocess_environment(entries: &[&[u8]]) -> Vec<(OsString, OsString)> {
    const ALLOWED: &[&[u8]] = &[
        b"HOME",
        b"USER",
        b"PATH",
        b"TMPDIR",
        b"TMP",
        b"TEMP",
        b"LANG",
        b"LC_ALL",
        b"LC_CTYPE",
        b"LC_MESSAGES",
        b"LC_COLLATE",
        b"LC_MONETARY",
        b"LC_NUMERIC",
        b"LC_TIME",
        b"XDG_CONFIG_HOME",
        b"XDG_CACHE_HOME",
        b"XDG_DATA_HOME",
        b"XDG_STATE_HOME",
        b"XDG_RUNTIME_DIR",
    ];
    entries
        .iter()
        .filter_map(|entry| {
            let separator = entry.iter().position(|byte| *byte == b'=')?;
            let (name, value) = entry.split_at(separator);
            let value = value.get(1..)?;
            ALLOWED
                .contains(&name)
                .then(|| (os_string_from_bytes(name), os_string_from_bytes(value)))
        })
        .collect()
}

#[cfg(unix)]
pub fn os_string_from_bytes(bytes: &[u8]) -> OsString {
    use std::os::unix::ffi::OsStringExt;
    OsString::from_vec(bytes.to_vec())
}

#[cfg(not(unix))]
pub fn os_string_from_bytes(bytes: &[u8]) -> OsString {
    OsString::from(String::from_utf8_lossy(bytes).into_owned())
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UsageProcessPaths {
    pub has_auth_argument_override: bool,
    pub executable: Option<PathBuf>,
    pub subprocess_environment: Vec<(OsString, OsString)>,
    pub home: Option<PathBuf>,
    pub codex_home: Option<PathBuf>,
    pub claude_config_dir: Option<PathBuf>,
    pub claude_secure_storage_config_dir: Option<PathBuf>,
    pub claude_secure_storage_config_dir_set: bool,
    pub kimi_code_home: Option<PathBuf>,
    pub user: Option<String>,
    pub has_openai_api_key: bool,
    pub has_openai_custom_base_url: bool,
    pub has_claude_auth_override: bool,
    pub kimi_code_base_url: Option<String>,
    pub kimi_code_oauth_host: Option<String>,
    pub kimi_oauth_host: Option<String>,
    pub has_kimi_model_name_override: bool,
    pub is_legacy_kimi_cli: bool,
}

impl UsageProcessPaths {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub fn from_entries(entries: &[&[u8]]) -> Self {
        let path = |name| environment_path(environment_value(entries, name));
        let string = |name| {
            environment_value(entries, name)
                .and_then(|value| std::str::from_utf8(value).ok())
                .map(str::to_owned)
                .filter(|value| !value.is_empty())
        };
        let enabled = |name| {
            string(name).is_some_and(|value| {
                matches!(
                    value.to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
        };
        Self {
            subprocess_environment: usage_subprocess_environment(entries),
            // CLIs on Windows use the user profile, whatever a shell calls HOME.
            home: path(if cfg!(windows) {
                b"USERPROFILE="
            } else {
                b"HOME="
            }),
            codex_home: path(b"CODEX_HOME="),
            claude_config_dir: path(b"CLAUDE_CONFIG_DIR="),
            claude_secure_storage_config_dir: path(b"CLAUDE_SECURESTORAGE_CONFIG_DIR="),
            claude_secure_storage_config_dir_set: entries
                .iter()
                .any(|entry| entry.starts_with(b"CLAUDE_SECURESTORAGE_CONFIG_DIR=")),
            kimi_code_home: path(b"KIMI_CODE_HOME="),
            user: string(if cfg!(windows) {
                b"USERNAME="
            } else {
                b"USER="
            }),
            has_openai_api_key: environment_value(entries, b"OPENAI_API_KEY=").is_some(),
            has_openai_custom_base_url: [
                b"OPENAI_BASE_URL=".as_slice(),
                b"OPENAI_API_BASE=".as_slice(),
            ]
            .iter()
            .any(|name| environment_value(entries, name).is_some()),
            has_claude_auth_override: [
                b"ANTHROPIC_API_KEY=".as_slice(),
                b"ANTHROPIC_AUTH_TOKEN=".as_slice(),
                b"ANTHROPIC_BASE_URL=".as_slice(),
                b"CLAUDE_CODE_OAUTH_TOKEN=".as_slice(),
                b"CLAUDE_CODE_OAUTH_REFRESH_TOKEN=".as_slice(),
                b"CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR=".as_slice(),
                b"CLAUDE_CODE_CUSTOM_OAUTH_URL=".as_slice(),
                b"CLAUDE_CODE_OAUTH_CLIENT_ID=".as_slice(),
                b"CLAUDE_CODE_API_BASE_URL=".as_slice(),
                b"CLAUDE_LOCAL_OAUTH_API_BASE=".as_slice(),
            ]
            .iter()
            .any(|name| environment_value(entries, name).is_some())
                || [
                    b"CLAUDE_CODE_USE_BEDROCK=".as_slice(),
                    b"CLAUDE_CODE_USE_VERTEX=".as_slice(),
                    b"CLAUDE_CODE_USE_FOUNDRY=".as_slice(),
                ]
                .iter()
                .any(|name| enabled(name)),
            kimi_code_base_url: string(b"KIMI_CODE_BASE_URL="),
            kimi_code_oauth_host: string(b"KIMI_CODE_OAUTH_HOST="),
            kimi_oauth_host: string(b"KIMI_OAUTH_HOST="),
            // Current Kimi Code only synthesizes a temporary provider when
            // KIMI_MODEL_NAME is set. KIMI_API_KEY/KIMI_BASE_URL are names in
            // provider config, not process-level credential overrides.
            has_kimi_model_name_override: string(b"KIMI_MODEL_NAME=").is_some(),
            is_legacy_kimi_cli: false,
            ..Self::default()
        }
    }

    pub fn directory_for(&self, cli: TitleCli) -> Result<PathBuf, String> {
        let path = match cli {
            TitleCli::Codex => self
                .codex_home
                .clone()
                .or_else(|| self.home.as_ref().map(|path| path.join(".codex")))
                .ok_or("Cannot locate the running Codex configuration directory.")?,
            TitleCli::Claude => self
                .claude_config_dir
                .clone()
                .or_else(|| self.home.as_ref().map(|path| path.join(".claude")))
                .ok_or("Cannot locate the running Claude Code configuration directory.")?,
            TitleCli::Kimi => self
                .kimi_code_home
                .clone()
                .or_else(|| self.home.as_ref().map(|path| path.join(".kimi-code")))
                .ok_or("Cannot locate the running Kimi Code configuration directory.")?,
            TitleCli::Agy => self
                .home
                .as_ref()
                .map(|path| path.join(".gemini/antigravity-cli"))
                .ok_or("Cannot locate the running Antigravity CLI configuration directory.")?,
            _ => return Err("Usage credentials are not available for this CLI.".into()),
        };
        if !path.is_absolute() {
            return Err("The running CLI configuration directory is not absolute.".into());
        }
        Ok(path)
    }
}

#[cfg(target_os = "linux")]
pub fn usage_process_paths(process: TitleProcess) -> Result<UsageProcessPaths, String> {
    let bytes = process_environment(process.pid)?;
    let mut paths =
        UsageProcessPaths::from_entries(&bytes.split(|byte| *byte == 0).collect::<Vec<_>>());
    let mut args = Vec::new();
    fs::File::open(format!("/proc/{}/cmdline", process.pid))
        .and_then(|file| file.take(LIMIT + 1).read_to_end(&mut args))
        .map_err(|_| "Cannot read the running CLI arguments.")?;
    if args.len() as u64 > LIMIT {
        return Err("CLI arguments exceed 1 MiB.".into());
    }
    let executable = fs::read_link(format!("/proc/{}/exe", process.pid))
        .map_err(|_| "Cannot read the running CLI executable.")?;
    paths.executable = Some(executable.clone());
    let argv = args.split(|byte| *byte == 0).collect::<Vec<_>>();
    paths.has_auth_argument_override =
        usage_auth_argument_override(process.cli, cli_arguments(process.cli, &executable, &argv)?);
    paths.is_legacy_kimi_cli = is_legacy_kimi_python(&executable, &argv);
    Ok(paths)
}

#[cfg(target_os = "macos")]
pub fn usage_process_paths(process: TitleProcess) -> Result<UsageProcessPaths, String> {
    let bytes = macos_process::process_args(process.pid)
        .ok_or("Cannot read the running CLI environment.")?;
    let parsed = parse_process_args(&bytes).ok_or("Cannot parse the running CLI environment.")?;
    let executable = macos_process::process_path(process.pid)
        .ok_or("Cannot read the running CLI executable.")?;
    let mut paths = UsageProcessPaths::from_entries(&parsed.environment);
    paths.executable = Some(executable.clone());
    paths.has_auth_argument_override = usage_auth_argument_override(
        process.cli,
        cli_arguments(process.cli, &executable, &parsed.argv)?,
    );
    paths.is_legacy_kimi_cli = is_legacy_kimi_python(&executable, &parsed.argv);
    Ok(paths)
}

#[cfg(windows)]
pub fn usage_process_paths(process: TitleProcess) -> Result<UsageProcessPaths, String> {
    let entries = windows_process::process_environment(process.pid)?;
    let executable = windows_process::process_path(process.pid)
        .ok_or("Cannot read the running CLI executable.")?;
    let arguments = windows_process::process_arguments(process.pid)
        .ok_or("Cannot read the running CLI arguments.")?;
    let argv = arguments.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let mut paths =
        UsageProcessPaths::from_entries(&entries.iter().map(Vec::as_slice).collect::<Vec<_>>());
    paths.executable = Some(executable.clone());
    paths.has_auth_argument_override =
        usage_auth_argument_override(process.cli, cli_arguments(process.cli, &executable, &argv)?);
    paths.is_legacy_kimi_cli = is_legacy_kimi_python(&executable, &argv);
    Ok(paths)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn is_legacy_kimi_python(executable: &Path, argv: &[&[u8]]) -> bool {
    program_name(executable).is_some_and(|name| python_runtime(&name))
        && identify_python(argv) == Some(TitleCli::Kimi)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn usage_auth_argument_override(cli: TitleCli, arguments: &[&[u8]]) -> bool {
    let arguments = arguments
        .iter()
        .copied()
        .take_while(|argument| *argument != b"--")
        .collect::<Vec<_>>();
    arguments.iter().enumerate().any(|(index, argument)| {
        let flag = argument
            .split(|byte| *byte == b'=')
            .next()
            .unwrap_or_default();
        match cli {
            TitleCli::Agy => matches!(
                flag,
                b"--api-key" | b"--auth" | b"--auth-token" | b"--provider" | b"--model-provider"
            ),
            TitleCli::Codex => {
                if matches!(flag, b"--profile" | b"-p" | b"--oss" | b"--local-provider")
                    || (argument.starts_with(b"-p") && argument.len() > 2)
                {
                    return true;
                }
                let config = if matches!(flag, b"--config" | b"-c") {
                    argument
                        .strip_prefix(b"--config=")
                        .or_else(|| argument.strip_prefix(b"-c="))
                        .or_else(|| arguments.get(index + 1).copied())
                } else {
                    argument.strip_prefix(b"-c")
                };
                config.is_some_and(|config| {
                    let key = config
                        .split(|byte| *byte == b'=')
                        .next()
                        .unwrap_or_default()
                        .trim_ascii();
                    matches!(
                        key,
                        b"cli_auth_credentials_store"
                            | b"model_provider"
                            | b"chatgpt_base_url"
                            | b"forced_login_method"
                            | b"forced_chatgpt_workspace_id"
                            | b"experimental_bearer_token"
                    ) || key.starts_with(b"model_providers.")
                })
            }
            TitleCli::Claude => matches!(
                flag,
                b"--settings" | b"--setting-sources" | b"--api-key" | b"--auth-token"
            ),
            TitleCli::Kimi => matches!(flag, b"--model" | b"-m"),
            _ => false,
        }
    })
}

/// Usage paths for a CLI that Lomi spawns itself (chat threads): the app's own
/// environment is what the chat engine hands to the CLI, and no argv exists to
/// carry an auth override.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn usage_default_paths(executable: Option<PathBuf>) -> Result<UsageProcessPaths, String> {
    use std::os::unix::ffi::OsStrExt;
    let entries = std::env::vars_os()
        .map(|(name, value)| [name.as_bytes(), b"=", value.as_bytes()].concat())
        .collect::<Vec<_>>();
    let mut paths =
        UsageProcessPaths::from_entries(&entries.iter().map(Vec::as_slice).collect::<Vec<_>>());
    paths.executable = executable;
    paths.has_auth_argument_override = false;
    Ok(paths)
}

#[cfg(windows)]
pub fn usage_default_paths(executable: Option<PathBuf>) -> Result<UsageProcessPaths, String> {
    let entries = std::env::vars_os()
        .map(|(name, value)| {
            let name = name.to_string_lossy().to_ascii_uppercase();
            format!("{name}={}", value.to_string_lossy()).into_bytes()
        })
        .collect::<Vec<_>>();
    let mut paths =
        UsageProcessPaths::from_entries(&entries.iter().map(Vec::as_slice).collect::<Vec<_>>());
    paths.executable = executable;
    paths.has_auth_argument_override = false;
    Ok(paths)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn usage_default_paths(_executable: Option<PathBuf>) -> Result<UsageProcessPaths, String> {
    Err("Native account usage is currently available on Linux and macOS.".into())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn usage_process_paths(_process: TitleProcess) -> Result<UsageProcessPaths, String> {
    Err("Native account usage is currently available on Linux and macOS.".into())
}

#[cfg(target_os = "linux")]
pub fn process_environment(pid: u32) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    fs::File::open(format!("/proc/{pid}/environ"))
        .and_then(|file| file.take(LIMIT + 1).read_to_end(&mut bytes))
        .map_err(|_| "Cannot read the running CLI configuration location.")?;
    if bytes.len() as u64 > LIMIT {
        return Err("The CLI process environment exceeds 1 MiB.".into());
    }
    Ok(bytes)
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub fn cli_arguments<'a>(
    cli: TitleCli,
    executable: &Path,
    argv: &'a [&'a [u8]],
) -> Result<&'a [&'a [u8]], String> {
    let executable_name = program_name(executable);
    match executable_name.as_deref() {
        Some("node" | "nodejs" | "bun") => {
            if identify(executable, argv) != Some(cli) {
                return Err("Cannot safely determine the running CLI argument boundary.".into());
            }
            let runtime = executable
                .file_name()
                .ok_or("Cannot safely determine the running CLI argument boundary.")?;
            let invocation = node_script(
                argv.get(1..)
                    .ok_or("Cannot safely determine the running CLI argument boundary.")?,
                runtime,
            )
            .ok_or("Cannot safely determine the running CLI argument boundary.")?;
            let script = os_string_from_bytes(invocation.script);
            if identify_script(Path::new(&script)) != Some(cli) {
                return Err("Cannot safely determine the running CLI argument boundary.".into());
            }
            Ok(invocation.arguments)
        }
        Some(name) if python_runtime(name) => {
            let invocation = python_invocation(argv)
                .filter(|invocation| invocation.cli == cli)
                .ok_or("Cannot safely determine the running CLI argument boundary.")?;
            Ok(invocation.arguments)
        }
        _ => Ok(argv.get(1..).unwrap_or_default()),
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn every_known_launch_shape_names_its_cli() {
        let node = Path::new("/usr/bin/node");
        let python = Path::new("/usr/bin/python3.12");
        for entry in &CATALOG {
            for name in entry.commands.iter().chain(entry.process.executables) {
                let path = format!("/x/bin/{name}");
                assert_eq!(
                    identify(Path::new(&path), &[b"x"]),
                    Some(entry.cli),
                    "{name}"
                );
                // The same command as a Node package's bin link and a Python entry point.
                let argv: [&[u8]; 2] = [b"node", path.as_bytes()];
                assert_eq!(identify(node, &argv), Some(entry.cli), "node {name}");
            }
            for script in entry.process.scripts {
                let path = format!("/x/lib/node_modules/{script}");
                let argv: [&[u8]; 2] = [b"node", path.as_bytes()];
                assert_eq!(identify(node, &argv), Some(entry.cli), "{script}");
            }
            for module in entry.process.modules {
                let argv: [&[u8]; 3] = [b"python3", b"-m", module.as_bytes()];
                assert_eq!(identify(python, &argv), Some(entry.cli), "{module}");
            }
        }
        let aider: [&[u8]; 2] = [b"python3", b"/x/venv/bin/aider"];
        assert_eq!(identify(python, &aider), Some(TitleCli::Aider));
    }

    #[test]
    fn versioned_binaries_are_known_by_their_folder_only() {
        let at = |path: &str| identify(Path::new(path), &[b"x"]);
        assert_eq!(
            at("/Users/a/.grok/downloads/agent-host-2.0.25-macos-aarch64"),
            Some(TitleCli::Grok)
        );
        assert_eq!(
            at("/Users/a/.local/share/claude/versions/2.1.358"),
            Some(TitleCli::Claude)
        );
        // A tool a CLI ships next to itself is not that CLI.
        assert_eq!(at("/Users/a/.pi/agent/bin/rg"), None);
        assert_eq!(at("/Users/a/.codex/packages/standalone/rg"), None);
    }
}

#[cfg(test)]
mod environment_block_tests {
    use super::parse_environment_block;

    fn parse(block: &str) -> Option<Vec<Vec<u8>>> {
        parse_environment_block(&block.encode_utf16().collect::<Vec<_>>())
    }

    #[test]
    fn splits_entries_and_upper_cases_names() {
        let entries = parse("=C:=C:\\x\0Path=C:\\Bin\0codex_home=C:\\Zoë\0\0junk").unwrap();
        assert_eq!(
            entries,
            [
                "=C:=C:\\x".as_bytes(),
                "PATH=C:\\Bin".as_bytes(),
                "CODEX_HOME=C:\\Zoë".as_bytes(),
            ]
        );
        assert_eq!(parse("\0"), Some(Vec::new()));
    }

    #[test]
    fn rejects_a_block_without_its_terminator() {
        assert_eq!(parse("A=1\0"), None);
        assert_eq!(parse("A=1"), None);
        assert_eq!(parse(""), None);
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn reads_a_child_environment_and_command_line() {
        let mut child = std::process::Command::new("cmd")
            .args(["/C", "ping -n 5 127.0.0.1"])
            .env("Lomi_Probe", "yes")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let environment = windows_process::process_environment(child.id());
        let arguments = windows_process::process_arguments(child.id());
        let _ = child.kill();
        let _ = child.wait();
        assert!(environment.unwrap().contains(&b"LOMI_PROBE=yes".to_vec()));
        assert!(arguments.unwrap().contains(&b"/C".to_vec()));
    }

    #[test]
    fn program_names_ignore_case_and_the_exe_suffix() {
        assert_eq!(
            identify(Path::new(r"C:\x\Claude.EXE"), &[]),
            Some(TitleCli::Claude)
        );
        let argv: [&[u8]; 2] = [
            b"node.exe",
            br"C:\x\node_modules\@anthropic-ai\claude-code\cli.js",
        ];
        assert_eq!(
            identify(Path::new(r"C:\x\node.exe"), &argv),
            Some(TitleCli::Claude)
        );
    }
}
