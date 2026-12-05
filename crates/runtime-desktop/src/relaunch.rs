//! Discord's own relaunch, which Ctrl+R takes instead of GPUI's restart
//! script.
//!
//! Discord starts a copy of itself as `Discord.exe --phoenix-relaunch <pid>`.
//! That copy waits for `<pid>` to exit and starts the client again, so nothing
//! injects Sunbird into the new one. Discord's `CreateProcessW` import is
//! swapped for a function that starts the Sunbird launcher with
//! `--wait-pid <pid>` in its place, and passes every other call through. The
//! launcher waits for `<pid>` however long it takes to exit, then starts the
//! client, so a slow shutdown doesn't leave Discord closed.
//!
//! [`install`] runs unless `launcher.conf` sets `relaunch_hook=false`, which
//! `restart::install` checks.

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
   log::info!(
      "relaunch: CreateProcessW import slot at +{:#x}, currently {original:#x}",
      slot - base
   );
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
/// The import directory is read only when the optional header is long enough
/// to hold it, and every descriptor, thunk, name and slot after it lies inside
/// the `SizeOfImage` bytes the headers declare. An image without the directory,
/// a table that leaves the image, or a slot that is not an aligned word inside
/// it gives `None`. A descriptor without a name table is skipped, and the scan
/// goes on.
///
/// # Safety
///
/// `base` is zero or a mapped PE image: its first page, and whatever its
/// headers place inside `SizeOfImage`, is readable.
unsafe fn import_slot(base: usize, name: &[u8]) -> Option<usize> {
   /// Descriptors and names a damaged table would run through before this
   /// gives up.
   const LIMIT: usize = 1 << 16;
   const PE32_PLUS: u16 = 0x020B;
   /// A loaded image maps at least its first page, which holds the DOS header
   /// and the NT headers it points to.
   const HEADER_PAGE: usize = 0x1000;
   /// Offsets from the NT headers, whose signature and file header take 24
   /// bytes before the optional header.
   const SIZE_OF_OPTIONAL: usize = 20;
   const SIZE_OF_IMAGE: usize = 24 + 56;
   const DIRECTORY_COUNT: usize = 24 + 108;
   const IMPORT_DIRECTORY: usize = 24 + 112 + 8;
   /// How far into the optional header the import directory entry, the second
   /// of the data directories, ends.
   const IMPORT_END: usize = 112 + 2 * 8;
   const DESCRIPTOR: usize = 20;
   const THUNK: usize = 8;

   if base == 0 {
      return None;
   }
   // SAFETY: the DOS header sits in the first mapped page.
   let lfanew = unsafe { read::<u32>(base + 0x3C) } as usize;
   // Everything read from the NT headers below must sit inside that page.
   if !(0x40..=HEADER_PAGE - (IMPORT_DIRECTORY + 8)).contains(&lfanew) {
      return None;
   }
   let nt = base + lfanew;
   // SAFETY: the reads are inside the first page, checked above.
   let (signature, optional, magic) = unsafe {
      (
         read::<u32>(nt),
         read::<u16>(nt + SIZE_OF_OPTIONAL),
         read::<u16>(nt + 24),
      )
   };
   if signature != 0x0000_4550 || magic != PE32_PLUS {
      return None;
   }
   // A shorter optional header ends before the import directory entry, and
   // what follows it is the section table, not a data directory.
   if usize::from(optional) < IMPORT_END {
      return None;
   }
   // SAFETY: the optional header holds these fields, checked above, and its
   // start through the import directory entry sits in the first page.
   let (size, count, table) = unsafe {
      (
         read::<u32>(nt + SIZE_OF_IMAGE) as usize,
         read::<u32>(nt + DIRECTORY_COUNT),
         read::<u32>(nt + IMPORT_DIRECTORY) as usize,
      )
   };
   // The header must also declare the import directory, the second of the data
   // directories, and point it somewhere.
   if count < 2 || table == 0 {
      return None;
   }
   // Whether `len` bytes from the RVA `rva` lie inside the image.
   let inside = |rva: usize, len: usize| rva.checked_add(len).is_some_and(|end| end <= size);
   for descriptor in 0..LIMIT {
      let at = table + descriptor * DESCRIPTOR;
      if !inside(at, DESCRIPTOR) {
         return None;
      }
      // SAFETY: an import descriptor is five 32-bit words, inside the image as
      // checked above, and the table ends with an all-zero one.
      let (names, dll, slots) = unsafe {
         (
            read::<u32>(base + at) as usize,
            read::<u32>(base + at + 12) as usize,
            read::<u32>(base + at + 16) as usize,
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
      // The slots are what gets patched: an aligned word table, never the
      // headers.
      if slots == 0 || !(base + slots).is_multiple_of(THUNK) {
         return None;
      }
      for index in 0..LIMIT {
         let thunk = names + index * THUNK;
         if !inside(thunk, THUNK) {
            return None;
         }
         // SAFETY: the name table entry is inside the image, checked above, and
         // the table ends with a zero entry.
         let entry = unsafe { read::<u64>(base + thunk) };
         if entry == 0 {
            break;
         }
         // The top bit marks an import by ordinal, which has no name.
         if entry >> 63 == 0 {
            // A hint (two bytes) precedes the NUL-terminated name. An RVA wider
            // than the image is out of range, never truncated to fit.
            let hint = usize::try_from(entry).ok()?;
            if !inside(hint, 2) {
               return None;
            }
            let text = hint + 2;
            // SAFETY: `size - text` bytes from `text` are inside the image.
            if unsafe { name_is(base + text, size - text, name) } {
               let slot = slots + index * THUNK;
               if !inside(slot, THUNK) {
                  return None;
               }
               return Some(base + slot);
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

/// Whether the text at `at` is `name` and a NUL, which a text that does not fit
/// in `room` bytes is not.
///
/// # Safety
///
/// `room` bytes from `at` are mapped.
unsafe fn name_is(at: usize, room: usize, name: &[u8]) -> bool {
   name.len() < room
      // SAFETY: every index is below `name.len()`, which is below `room`, and
      // a mismatch stops at the first differing byte.
      && name.iter().enumerate().all(|(i, &byte)| unsafe { read::<u8>(at + i) } == byte)
      // SAFETY: `name.len()` is below `room` too.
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
/// `application` or `command` names Discord relaunching itself and the launcher
/// that started this Discord can start it again.
///
/// Anything else is none of this hook's business and gives `None` quietly. A
/// relaunch of this Discord that cannot go through the launcher gives `None`
/// after a warning, and the caller falls back to Discord's own relaunch, so
/// Sunbird is lost for that restart and the log says so.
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
   let Ok(exe) = std::env::current_exe() else {
      log::warn!("relaunch: cannot tell which executable this is, Discord restarts without Sunbird");
      return None;
   };
   // SAFETY: forwarded from the caller.
   let named = unsafe { text(application) };
   // Whether this is Discord relaunching itself comes first: only such a
   // request needs the launcher, and only it is worth a warning.
   let Some(pid) = old_pid(&line, named.as_deref(), &exe, std::process::id()) else {
      // The flag is there but this is not a relaunch of the running
      // executable, which is the one case that would otherwise be silent.
      log::info!(
         "relaunch: left a {FLAG} start alone, it names {} and this is {}",
         named.as_deref().unwrap_or_else(|| line.split('"').nth(1).unwrap_or(&line)),
         exe.display()
      );
      return None;
   };
   let Some(launcher) = std::env::var_os(LAUNCHER).map(PathBuf::from) else {
      log::warn!("relaunch: {LAUNCHER} is not set, Discord restarts without Sunbird");
      return None;
   };
   if !launcher.is_file() {
      log::warn!(
         "relaunch: the Sunbird launcher {} is gone, Discord restarts without Sunbird",
         launcher.display()
      );
      return None;
   }
   let args = std::env::var_os(LAUNCHER_ARGS);
   let command = launcher_command(&launcher, pid, args.as_deref());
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

/// The pid to wait for, when `line` starts `exe` with the relaunch flag: the
/// pid Discord named, or `own_pid` when it named none. `application` is the
/// executable `CreateProcessW` was given, if any, which selects the executable
/// over `line`'s first token.
fn old_pid(line: &str, application: Option<&str>, exe: &Path, own_pid: u32) -> Option<u32> {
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
   Some(
      rest
         .get(at + 1)
         .and_then(|pid| pid.parse::<u32>().ok())
         .unwrap_or(own_pid),
   )
}

/// The launcher's command line, NUL-terminated: `--wait-pid` the pid of the
/// client being replaced, then the leading arguments the launcher passed
/// Discord.
fn launcher_command(launcher: &Path, pid: u32, args: Option<&OsStr>) -> Vec<u16> {
   let mut command = vec![u16::from(b'"')];
   command.extend(launcher.as_os_str().encode_wide());
   command.push(u16::from(b'"'));
   command.extend(format!(" --wait-pid {pid}").encode_utf16());
   if let Some(args) = args.filter(|args| !args.is_empty()) {
      command.push(u16::from(b' '));
      command.extend(args.encode_wide());
   }
   command.push(0);
   command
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
            if backslashes.is_multiple_of(2) {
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

/// Whether `a` and `b` name the same executable. Each is resolved to the file
/// it identifies, through `.` and `..`, symlinks, junctions, short names and
/// the case on disk, so a path that reaches this Discord another way is
/// recognised and one that reaches another installation is not. A path that
/// cannot be resolved is compared as written: one that does not exist, or a
/// relative one, which Windows does not resolve against the working directory
/// first.
fn same_path(a: &str, b: &Path) -> bool {
   normal(&resolve(Path::new(a))) == normal(&resolve(b))
}

/// `path` as the file system names it, or as given when it cannot be resolved.
fn resolve(path: &Path) -> String {
   path
      .is_absolute()
      .then(|| std::fs::canonicalize(path).ok())
      .flatten()
      .unwrap_or_else(|| path.to_path_buf())
      .to_string_lossy()
      .into_owned()
}

/// `path` written so that two spellings of one location are equal: without
/// the `\\?\` prefix and `.` or `..` components, in one slash direction and
/// one case, as Windows compares them.
fn normal(path: &str) -> String {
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
      let pid = super::old_pid(line, application, Path::new(EXE), 7)?;
      let command = super::launcher_command(Path::new(LAUNCHER), pid, args.map(OsStr::new));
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
   fn recognises_the_old_client_without_needing_a_launcher() {
      let line = format!(r#""{EXE}" --phoenix-relaunch 14668"#);
      assert_eq!(super::old_pid(&line, None, Path::new(EXE), 7), Some(14668));
      assert_eq!(
         super::old_pid(&format!(r#""{EXE}" --phoenix-relaunch"#), None, Path::new(EXE), 7),
         Some(7),
      );
      assert_eq!(
         super::old_pid(r"C:\x\other.exe --phoenix-relaunch 1", None, Path::new(EXE), 7),
         None,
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

   const IMAGE: usize = 0x2000;

   #[repr(align(8))]
   struct Aligned([u8; IMAGE]);

   fn put<const N: usize>(image: &mut Aligned, at: usize, bytes: [u8; N]) {
      image.0[at..at + N].copy_from_slice(&bytes);
   }

   fn descriptor(image: &mut Aligned, index: usize, names: u32, dll: u32, slots: u32) {
      let at = 0x400 + index * 20;
      put(image, at, names.to_le_bytes());
      put(image, at + 12, dll.to_le_bytes());
      put(image, at + 16, slots.to_le_bytes());
   }

   /// A PE64 image of `IMAGE` bytes that imports `ExitProcess` and then
   /// `CreateProcessW` from one DLL, whose slots start at 0x700.
   fn image() -> Box<Aligned> {
      let mut image = Box::new(Aligned([0; IMAGE]));
      put(&mut image, 0x3C, 0x80u32.to_le_bytes());
      put(&mut image, 0x80, 0x4550u32.to_le_bytes());
      put(&mut image, 0x94, 0xF0u16.to_le_bytes());
      put(&mut image, 0x98, 0x020Bu16.to_le_bytes());
      put(&mut image, 0x98 + 56, 0x2000u32.to_le_bytes());
      put(&mut image, 0x98 + 108, 16u32.to_le_bytes());
      put(&mut image, 0x98 + 120, 0x400u32.to_le_bytes());
      descriptor(&mut image, 0, 0x600, 0x500, 0x700);
      put(&mut image, 0x600, 0x800u64.to_le_bytes());
      put(&mut image, 0x608, 0x820u64.to_le_bytes());
      put(&mut image, 0x802, *b"ExitProcess\0");
      put(&mut image, 0x822, *b"CreateProcessW\0");
      image
   }

   /// The offset of `CreateProcessW`'s slot from the start of `image`.
   fn find(image: &Aligned) -> Option<usize> {
      let base = std::ptr::from_ref(image).addr();
      // SAFETY: `image` is a whole image of `IMAGE` bytes, alive for the call.
      unsafe { super::import_slot(base, b"CreateProcessW") }.map(|slot| slot - base)
   }

   #[test]
   fn finds_the_import_slot() {
      assert_eq!(find(&image()), Some(0x708));
      // SAFETY: a zero base is rejected before anything is read.
      assert_eq!(unsafe { super::import_slot(0, b"CreateProcessW") }, None);
   }

   #[test]
   fn skips_descriptors_without_a_name_table() {
      let mut image = image();
      descriptor(&mut image, 0, 0, 0x500, 0x780);
      descriptor(&mut image, 1, 0x600, 0x500, 0x700);
      assert_eq!(find(&image), Some(0x708));
   }

   #[test]
   fn rejects_a_name_table_outside_the_image() {
      for names in [0x1FFC, 0x2000, 0xFFFF_0000] {
         let mut image = image();
         descriptor(&mut image, 0, names, 0x500, 0x700);
         assert_eq!(find(&image), None, "{names:#x}");
      }
   }

   #[test]
   fn stops_at_the_end_of_a_name_table_without_a_terminator() {
      let mut image = image();
      for at in (0x1F00..IMAGE).step_by(8) {
         put(&mut image, at, 0x800u64.to_le_bytes());
      }
      descriptor(&mut image, 0, 0x1F00, 0x500, 0x700);
      assert_eq!(find(&image), None);
   }

   #[test]
   fn rejects_a_name_outside_the_image() {
      for name in [0x2000u64, 0x1FFF, 0x8000_0000, 0x1_0000_0000] {
         let mut image = image();
         put(&mut image, 0x608, name.to_le_bytes());
         assert_eq!(find(&image), None, "{name:#x}");
      }
   }

   #[test]
   fn rejects_slots_that_are_missing_misaligned_or_outside_the_image() {
      for slots in [0, 0x704, 0x1FF8, 0x2000] {
         let mut image = image();
         descriptor(&mut image, 0, 0x600, 0x500, slots);
         assert_eq!(find(&image), None, "{slots:#x}");
      }
   }

   #[test]
   fn rejects_headers_that_do_not_describe_an_import_table() {
      let mut image = image();
      put(&mut image, 0x3C, 0x2000u32.to_le_bytes());
      assert_eq!(find(&image), None);
      let mut image = self::image();
      put(&mut image, 0x98 + 108, 1u32.to_le_bytes());
      assert_eq!(find(&image), None);
      // An optional header that ends before the import directory entry leaves
      // the bytes there to the section table.
      for optional in [0u16, 0x70, 0x7F] {
         let mut image = self::image();
         put(&mut image, 0x94, optional.to_le_bytes());
         // What a section table would put at the directory's place.
         put(&mut image, 0x98 + 120, 0x400u32.to_le_bytes());
         assert_eq!(find(&image), None, "{optional:#x}");
      }
      let mut image = self::image();
      put(&mut image, 0x94, 0x80u16.to_le_bytes());
      assert_eq!(find(&image), Some(0x708));
      let mut image = self::image();
      put(&mut image, 0x98, 0x010Bu16.to_le_bytes());
      assert_eq!(find(&image), None);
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

   #[test]
   fn resolves_paths_to_the_executable_they_identify() {
      let root = std::env::temp_dir().join(format!("sunbird-relaunch-{}", std::process::id()));
      let (app, other) = (root.join("app"), root.join("other"));
      std::fs::create_dir_all(&app).unwrap();
      std::fs::create_dir_all(&other).unwrap();
      std::fs::write(app.join("Discord.exe"), b"").unwrap();
      std::fs::write(other.join("Discord.exe"), b"").unwrap();
      let exe = app.join("Discord.exe");
      let named = |path: &Path| path.to_string_lossy().into_owned();
      // A `.` or `..` component, or another case, reaches the same file.
      assert!(super::same_path(&named(&app.join(".").join("Discord.exe")), &exe));
      assert!(super::same_path(
         &named(&other.join("..").join("app").join("Discord.exe")),
         &exe
      ));
      assert!(super::same_path(&named(&app.join("DISCORD.EXE")), &exe));
      // Another installation stays different, however it is spelled.
      assert!(!super::same_path(&named(&other.join("Discord.exe")), &exe));
      assert!(!super::same_path(
         &named(&app.join("..").join("other").join("Discord.exe")),
         &exe
      ));
      std::fs::remove_dir_all(&root).unwrap();
   }
}
