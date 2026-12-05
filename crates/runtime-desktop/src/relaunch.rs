//! Discord's own relaunch, which Ctrl+R takes instead of GPUI's restart
//! script.
//!
//! Discord starts a copy of itself as `Discord.exe --phoenix-relaunch <pid>`.
//! That copy waits for `<pid>` to exit and starts the client again, so nothing
//! injects Sunbird into the new one. Discord's `CreateProcessW` import is
//! swapped for a function that starts the Sunbird launcher with
//! `--wait-pid <pid>` in its place, and passes every other call through.

use std::{
   ffi::{
      OsStr,
      c_void,
   },
   os::windows::ffi::OsStrExt,
   panic::{
      self,
      AssertUnwindSafe,
   },
   path::{
      Path,
      PathBuf,
   },
   sync::atomic::{
      AtomicUsize,
      Ordering,
   },
};

use phoenix_hook::image::Image;

/// The flag of the copy Discord starts to relaunch itself.
const FLAG: &str = "--phoenix-relaunch";
/// Set by the launcher that started this Discord.
const LAUNCHER: &str = "SUNBIRD_RESTART_EXE";
/// The launcher's own leading arguments, ending in `--`.
const LAUNCHER_ARGS: &str = "SUNBIRD_RESTART_ARGS";

#[link(name = "kernel32")]
unsafe extern "system" {
   fn GetModuleHandleW(name: *const u16) -> *mut c_void;
}

type CreateProcessW = unsafe extern "system" fn(
   application: *const u16,
   command: *mut u16,
   process_attributes: *const c_void,
   thread_attributes: *const c_void,
   inherit_handles: i32,
   flags: u32,
   environment: *const c_void,
   directory: *const u16,
   startup: *const c_void,
   info: *mut c_void,
) -> i32;

/// Discord's own `CreateProcessW`, which [`create_process`] calls through.
static ORIGINAL: AtomicUsize = AtomicUsize::new(0);

pub fn install(image: &Image<'static>) {
   // SAFETY: a null name is the module this process started from, Discord.
   let base = unsafe { GetModuleHandleW(std::ptr::null()) } as usize;
   // SAFETY: `base` is a mapped PE image, whose headers and import tables stay
   // mapped for as long as it is.
   let Some(slot) = (unsafe { import_slot(base, b"CreateProcessW") }) else {
      log::warn!("relaunch: Discord does not import CreateProcessW, Ctrl+R restarts without Sunbird");
      return;
   };
   // SAFETY: `slot` is an entry of the import address table, which the loader
   // filled in before Discord started.
   let original = unsafe { (slot as *const usize).read() };
   ORIGINAL.store(original, Ordering::Release);
   // SAFETY: `slot` is a pointer-aligned word in Discord's import table, and
   // every call through it works with either function: the detour hands each
   // call it does not redirect to the original.
   match unsafe { image.swap_words(&[(slot, create_process as *const () as usize)]) } {
      Ok(_) => log::info!("relaunch: Discord's own relaunch restarts through Sunbird"),
      Err(err) => log::warn!("relaunch: {err}"),
   }
}

/// Where `name` sits in the import address table of the PE64 image at `base`,
/// whichever DLL it comes from.
///
/// # Safety
///
/// `base` is a mapped PE image.
unsafe fn import_slot(base: usize, name: &[u8]) -> Option<usize> {
   /// Descriptors and names a damaged table would run through before this
   /// gives up.
   const LIMIT: usize = 1 << 16;
   const PE32_PLUS: u16 = 0x020B;
   const IMPORT_DIRECTORY: usize = 112 + 8;

   // SAFETY: the DOS and NT headers sit in the first mapped page.
   let nt = base + unsafe { read::<u32>(base + 0x3C) } as usize;
   // SAFETY: as above.
   if unsafe { read::<u32>(nt) } != 0x0000_4550 || unsafe { read::<u16>(nt + 24) } != PE32_PLUS {
      return None;
   }
   // SAFETY: the data directories follow the optional header.
   let table = unsafe { read::<u32>(nt + 24 + IMPORT_DIRECTORY) } as usize;
   if table == 0 {
      return None;
   }
   for descriptor in 0..LIMIT {
      let at = base + table + descriptor * 20;
      // SAFETY: an import descriptor is five 32-bit words, and the table ends
      // with an all-zero one.
      let (names, dll, slots) = unsafe {
         (
            read::<u32>(at) as usize,
            read::<u32>(at + 12) as usize,
            read::<u32>(at + 16) as usize,
         )
      };
      if dll == 0 {
         return None;
      }
      // A loaded image resolves the slot table to addresses, so only a
      // separate name table still holds name RVAs; skip descriptors without
      // one and keep scanning.
      if names == 0 {
         continue;
      }
      let names = base + names;
      for index in 0..LIMIT {
         // SAFETY: the name table ends with a zero entry.
         let entry = unsafe { read::<u64>(names + index * 8) };
         if entry == 0 {
            break;
         }
         // The top bit marks an import by ordinal, which has no name.
         if entry >> 63 == 0 {
            // A hint (two bytes) precedes the NUL-terminated name.
            let at = base + usize::try_from(entry & 0x7FFF_FFFF).ok()? + 2;
            // SAFETY: the name is inside the image.
            if unsafe { name_is(at, name) } {
               return Some(base + slots + index * 8);
            }
         }
      }
   }
   None
}

/// # Safety
///
/// `at` is mapped and holds a `T`.
const unsafe fn read<T: Copy>(at: usize) -> T {
   // SAFETY: forwarded from the caller.
   unsafe { (at as *const T).read_unaligned() }
}

/// # Safety
///
/// `at` is mapped for the length of `name` and the NUL after it.
unsafe fn name_is(at: usize, name: &[u8]) -> bool {
   // SAFETY: a mismatch stops at the first differing byte, and a NUL ends the
   // name being read.
   name.iter().enumerate().all(|(i, &byte)| unsafe { read::<u8>(at + i) } == byte)
      && unsafe { read::<u8>(at + name.len()) } == 0
}

/// Discord's `CreateProcessW`. Starts the Sunbird launcher in place of the
/// relaunch copy Discord asks for, with the arguments Discord gave for
/// everything else, and passes every other call through.
unsafe extern "system" fn create_process(
   application: *const u16,
   command: *mut u16,
   process_attributes: *const c_void,
   thread_attributes: *const c_void,
   inherit_handles: i32,
   flags: u32,
   environment: *const c_void,
   directory: *const u16,
   startup: *const c_void,
   info: *mut c_void,
) -> i32 {
   // SAFETY: `install` stored Discord's own function before this took its
   // place.
   let original = unsafe {
      std::mem::transmute::<usize, CreateProcessW>(ORIGINAL.load(Ordering::Acquire))
   };
   // SAFETY: `application` and `command` are the caller's, and `redirect` only
   // reads them.
   let redirect =
      panic::catch_unwind(AssertUnwindSafe(|| unsafe { redirect(application, command) }))
         .ok()
         .flatten();
   if let Some((launcher, mut line)) = redirect {
      // SAFETY: the caller's own arguments, with the launcher and its
      // NUL-terminated command line, which outlive the call.
      let started = unsafe {
         original(
            launcher.as_ptr(),
            line.as_mut_ptr(),
            process_attributes,
            thread_attributes,
            inherit_handles,
            flags,
            environment,
            directory,
            startup,
            info,
         )
      };
      if started != 0 {
         log::info!("relaunch: started the Sunbird launcher in place of Discord's relaunch");
         return started;
      }
      log::warn!("relaunch: the Sunbird launcher did not start, Discord restarts without it");
   }
   // SAFETY: the caller's own arguments.
   unsafe {
      original(
         application,
         command,
         process_attributes,
         thread_attributes,
         inherit_handles,
         flags,
         environment,
         directory,
         startup,
         info,
      )
   }
}

/// The launcher's path and command line, both NUL-terminated, when
/// `application` or `command` names Discord relaunching itself and a launcher
/// started this Discord.
///
/// # Safety
///
/// `application` and `command` are null or NUL-terminated UTF-16 strings.
unsafe fn redirect(application: *const u16, command: *const u16) -> Option<(Vec<u16>, Vec<u16>)> {
   // SAFETY: forwarded from the caller.
   let line = unsafe { text(command) }?;
   if !line.contains(FLAG) {
      return None;
   }
   let exe = std::env::current_exe().ok()?;
   let launcher = PathBuf::from(std::env::var_os(LAUNCHER)?);
   if !launcher.is_file() {
      return None;
   }
   let args = std::env::var_os(LAUNCHER_ARGS);
   // SAFETY: forwarded from the caller.
   let named = unsafe { text(application) };
   let command = plan(
      &line,
      named.as_deref(),
      &exe,
      &launcher,
      args.as_deref(),
      std::process::id(),
   )?;
   let application = launcher.as_os_str().encode_wide().chain([0]).collect();
   Some((application, command))
}

/// The UTF-16 text at `at`, up to its NUL.
///
/// # Safety
///
/// `at` is null or a NUL-terminated UTF-16 string.
unsafe fn text(at: *const u16) -> Option<String> {
   /// Windows caps a command line at 32,767 units.
   const LIMIT: usize = 32_768;

   if at.is_null() {
      return None;
   }
   let mut len = 0;
   // SAFETY: stops at the NUL the caller promised.
   while len < LIMIT && unsafe { *at.add(len) } != 0 {
      len += 1;
   }
   // SAFETY: `len` units were just read.
   Some(String::from_utf16_lossy(unsafe {
      std::slice::from_raw_parts(at, len)
   }))
}

/// The launcher's command line, NUL-terminated, when `line` starts `exe` with
/// the relaunch flag: `--wait-pid` the pid Discord named, or this process when
/// it named none, then the leading arguments the launcher passed Discord.
/// `application` is the executable `CreateProcessW` was given, if any, which
/// selects the executable over `line`'s first token.
fn plan(
   line: &str,
   application: Option<&str>,
   exe: &Path,
   launcher: &Path,
   args: Option<&OsStr>,
   own_pid: u32,
) -> Option<Vec<u16>> {
   let parts = split(line);
   let (first, rest) = parts.split_first()?;
   let at = rest.iter().position(|arg| arg == FLAG)?;
   // CreateProcessW starts `application` when it is given, and the first token
   // of `line` otherwise; the other may name anything.
   let named = application.unwrap_or(first.as_str());
   // A relaunch into another folder, as an update starts, is not this Discord.
   if !same_path(named, exe) {
      return None;
   }
   let pid = rest
      .get(at + 1)
      .and_then(|pid| pid.parse::<u32>().ok())
      .unwrap_or(own_pid);
   let mut command = vec![u16::from(b'"')];
   command.extend(launcher.as_os_str().encode_wide());
   command.push(u16::from(b'"'));
   command.extend(format!(" --wait-pid {pid}").encode_utf16());
   if let Some(args) = args.filter(|args| !args.is_empty()) {
      command.push(u16::from(b' '));
      command.extend(args.encode_wide());
   }
   command.push(0);
   Some(command)
}

/// `line`'s arguments, split as Windows does: at spaces outside double quotes,
/// while a backslash escapes the quote after it.
fn split(line: &str) -> Vec<String> {
   let mut parts = Vec::new();
   let mut part = String::new();
   let mut quoted = false;
   let mut started = false;
   let mut backslashes = 0;
   for ch in line.chars() {
      match ch {
         '\\' => {
            backslashes += 1;
            started = true;
         },
         '"' => {
            part.extend(std::iter::repeat_n('\\', backslashes / 2));
            if backslashes % 2 == 0 {
               quoted = !quoted;
            } else {
               part.push('"');
            }
            backslashes = 0;
            started = true;
         },
         ch => {
            part.extend(std::iter::repeat_n('\\', backslashes));
            backslashes = 0;
            if ch.is_whitespace() && !quoted {
               if started {
                  parts.push(std::mem::take(&mut part));
                  started = false;
               }
            } else {
               part.push(ch);
               started = true;
            }
         },
      }
   }
   part.extend(std::iter::repeat_n('\\', backslashes));
   if started {
      parts.push(part);
   }
   parts
}

/// Whether `a` names `b`, ignoring case, the `\\?\` prefix, slash direction
/// and `.` or `..` components, as Windows does.
fn same_path(a: &str, b: &Path) -> bool {
   let normal = |path: &str| {
      let path = path.trim_start_matches(r"\\?\").replace('/', r"\");
      let mut parts: Vec<&str> = Vec::new();
      for part in path.split('\\') {
         match part {
            "" | "." => {},
            ".." => match parts.last() {
               // `..` above a drive root stays at the root.
               Some(last) if last.ends_with(':') => {},
               Some(_) => {
                  parts.pop();
               },
               None => parts.push(part),
            },
            part => parts.push(part),
         }
      }
      parts.join(r"\").to_lowercase()
   };
   normal(a) == normal(&b.to_string_lossy())
}

#[cfg(test)]
mod tests {
   use std::{
      ffi::OsStr,
      path::Path,
   };

   const EXE: &str = r"C:\Users\A\AppData\Local\DiscordPhoenix\app\Discord.exe";
   const LAUNCHER: &str = r"C:\Users\A\AppData\Local\Sunbird\sunbird.exe";

   fn plan(line: &str, args: Option<&str>) -> Option<String> {
      plan_with(None, line, args)
   }

   fn plan_with(application: Option<&str>, line: &str, args: Option<&str>) -> Option<String> {
      let command = super::plan(
         line,
         application,
         Path::new(EXE),
         Path::new(LAUNCHER),
         args.map(OsStr::new),
         7,
      )?;
      assert_eq!(command.last(), Some(&0));
      Some(String::from_utf16(&command[..command.len() - 1]).unwrap())
   }

   #[test]
   fn starts_the_launcher_in_place_of_the_relaunch_copy() {
      assert_eq!(
         plan(&format!(r#""{EXE}" --phoenix-relaunch 14668"#), Some("--")).as_deref(),
         Some(r#""C:\Users\A\AppData\Local\Sunbird\sunbird.exe" --wait-pid 14668 --"#),
      );
      assert_eq!(
         plan(&format!(r#""{EXE}" --phoenix-relaunch 14668"#), None).as_deref(),
         Some(r#""C:\Users\A\AppData\Local\Sunbird\sunbird.exe" --wait-pid 14668"#),
      );
   }

   #[test]
   fn keeps_the_leading_arguments_of_the_launcher() {
      assert_eq!(
         plan(
            &format!(r#""{EXE}" --phoenix-relaunch 14668"#),
            Some(r#"--no-runtime "C:\a b\phoenix.dll" --"#),
         )
         .as_deref(),
         Some(
            r#""C:\Users\A\AppData\Local\Sunbird\sunbird.exe" --wait-pid 14668 --no-runtime "C:\a b\phoenix.dll" --"#
         ),
      );
   }

   #[test]
   fn waits_for_this_process_when_no_pid_follows() {
      assert_eq!(
         plan(&format!(r#""{EXE}" --phoenix-relaunch"#), Some("--")).as_deref(),
         Some(r#""C:\Users\A\AppData\Local\Sunbird\sunbird.exe" --wait-pid 7 --"#),
      );
   }

   #[test]
   fn leaves_every_other_start_alone() {
      assert_eq!(plan(&format!(r#""{EXE}""#), Some("--")), None);
      assert_eq!(plan(r"C:\x\other.exe --phoenix-relaunch 1", Some("--")), None);
      assert_eq!(
         plan(
            r#""C:\Users\A\AppData\Local\DiscordPhoenix\app-2\Discord.exe" --phoenix-relaunch 1"#,
            Some("--"),
         ),
         None,
      );
      assert_eq!(plan("", Some("--")), None);
   }

   #[test]
   fn identifies_the_executable_by_the_application_when_given() {
      // `application` selects the executable, so the command line's first
      // token may name something else.
      assert_eq!(
         plan_with(
            Some(EXE),
            r#""C:\x\other.exe" --phoenix-relaunch 14668"#,
            None
         )
         .as_deref(),
         Some(r#""C:\Users\A\AppData\Local\Sunbird\sunbird.exe" --wait-pid 14668"#),
      );
      assert_eq!(
         plan_with(
            Some(r"C:\x\other.exe"),
            &format!(r#""{EXE}" --phoenix-relaunch 14668"#),
            None
         ),
         None,
      );
   }

   #[test]
   fn splits_quoted_arguments() {
      assert_eq!(
         super::split(r#""C:\a b\x.exe"  --flag "" y"#),
         [r"C:\a b\x.exe", "--flag", "", "y"],
      );
      assert_eq!(super::split("  "), Vec::<String>::new());
   }

   #[test]
   fn keeps_escaped_quotes_inside_an_argument() {
      assert_eq!(
         super::split(r#"--note "x\" --phoenix-relaunch 42 \"y""#),
         ["--note", r#"x" --phoenix-relaunch 42 "y"#],
      );
      assert_eq!(
         plan(
            &format!(r#""{EXE}" --note "x\" --phoenix-relaunch 42 \"y""#),
            Some("--"),
         ),
         None,
      );
   }

   #[test]
   fn compares_paths_as_windows_does() {
      assert!(super::same_path(r"\\?\c:\users\a\x.exe", Path::new(r"C:\Users\A\x.exe")));
      assert!(super::same_path("C:/Users/A/x.exe", Path::new(r"C:\Users\A\x.exe")));
      assert!(super::same_path(r"C:\Users\A\.\x.exe", Path::new(r"C:\Users\A\x.exe")));
      assert!(super::same_path(
         r"C:\Users\A\b\..\x.exe",
         Path::new(r"C:\Users\A\x.exe")
      ));
      assert!(!super::same_path(r"C:\Users\B\x.exe", Path::new(r"C:\Users\A\x.exe")));
   }
}
