//! `launcher.conf` in Sunbird's home: `key=value` lines that the launchers
//! read too (`crates/inject`, `scripts/sunbird-{linux,macos}.sh`), so it stays
//! plain enough for `/bin/sh` and needs no parser crate there.

use std::{
   path::PathBuf,
   sync::{
      Mutex,
      PoisonError,
   },
};

use phoenix_ui_desktop::Autostart;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// The launcher.conf keys are flags by design; the launchers read them as
// plain booleans.
#[expect(clippy::struct_excessive_bools, reason = "the config's keys are all flags")]
pub struct LauncherConfig {
   /// The first-launch modal was answered or dismissed.
   pub onboarded:          bool,
   /// The OS starts Sunbird's launcher at login.
   pub auto_start:         bool,
   /// Windows opens Discord in the tray at login.
   pub start_minimized:    bool,
   /// The launcher downloads a newer loader before each start.
   pub auto_update:        bool,
   /// The loader rewrites `build_expiry`'s state so the build never reads
   /// as expired. On by default; an alpha install outlives its build stamp.
   pub patch_build_expiry: bool,
   /// Unlocks unsupported developer tools (like installing any Discord build
   /// from manifests on Windows) and marks `/debug` reports accordingly.
   pub developer_mode:     bool,
   /// The loader also redirects Discord's own relaunch (Ctrl+R) through the
   /// launcher, so Sunbird loads again. On by default; `relaunch_hook=false`
   /// leaves Discord's import table alone.
   pub relaunch_hook:      bool,
}

impl Default for LauncherConfig {
   fn default() -> Self {
      Self {
         onboarded:          false,
         auto_start:         true,
         start_minimized:    false,
         auto_update:        true,
         patch_build_expiry: true,
         developer_mode:     false,
         relaunch_hook:      true,
      }
   }
}

impl LauncherConfig {
   /// Reads `text`, keeping the default for every key it lacks or can't read.
   #[must_use]
   pub fn parse(text: &str) -> Self {
      let mut config = Self::default();
      for line in text.lines() {
         let Some((key, value)) = line.split_once('=') else {
            continue;
         };
         let value = match value.trim() {
            "true" => true,
            "false" => false,
            _ => continue,
         };
         match key.trim() {
            "onboarded" => config.onboarded = value,
            "auto_start" => config.auto_start = value,
            "start_minimized" => config.start_minimized = value,
            "auto_update" => config.auto_update = value,
            "patch_build_expiry" => config.patch_build_expiry = value,
            "developer_mode" => config.developer_mode = value,
            "relaunch_hook" => config.relaunch_hook = value,
            _ => {},
         }
      }
      config
   }

   #[must_use]
   pub fn render(self) -> String {
      format!(
         "onboarded={}\nauto_start={}\nstart_minimized={}\nauto_update={}\npatch_build_expiry={}\ndeveloper_mode={}\nrelaunch_hook={}\n",
         self.onboarded,
         self.auto_start,
         self.start_minimized,
         self.auto_update,
         self.patch_build_expiry,
         self.developer_mode,
         self.relaunch_hook
      )
   }

   const fn autostart(self) -> Autostart {
      match (self.auto_start, self.start_minimized) {
         (false, _) => Autostart::Disabled,
         (true, false) => Autostart::Normal,
         (true, true) => Autostart::Minimized,
      }
   }
}

fn path() -> Option<PathBuf> {
   phoenix_runtime::state().map(|state| state.home.join("launcher.conf"))
}

/// The config in `home`, for the startup paths that run before the runtime's
/// state exists: the defaults when no config exists yet, `None` when one
/// exists but cannot be read.
#[must_use]
pub fn read(home: &std::path::Path) -> Option<LauncherConfig> {
   match std::fs::read_to_string(home.join("launcher.conf")) {
      Ok(text) => Some(LauncherConfig::parse(&text)),
      Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
         Some(LauncherConfig::default())
      },
      Err(_) => None,
   }
}

/// The file as last read or written, since the settings page reads it every
/// frame.
static CURRENT: Mutex<Option<LauncherConfig>> = Mutex::new(None);

/// Keeps config and login entry writes in order across save workers.
static SAVE: Mutex<()> = Mutex::new(());

/// Set when the config file exists but could not be read, so save refuses to
/// overwrite a file whose contents were never seen.
static UNREADABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The saved config, or the defaults when there is none yet.
pub fn load() -> LauncherConfig {
   *CURRENT
      .lock()
      .unwrap_or_else(PoisonError::into_inner)
      .get_or_insert_with(load_from_disk)
}

fn load_from_disk() -> LauncherConfig {
   path().map_or_else(LauncherConfig::default, |path| {
      match std::fs::read_to_string(&path) {
         Ok(text) => LauncherConfig::parse(&text),
         Err(err) if err.kind() == std::io::ErrorKind::NotFound => LauncherConfig::default(),
         Err(err) => {
            log::warn!("launcher.conf could not be read: {err}");
            UNREADABLE.store(true, std::sync::atomic::Ordering::Relaxed);
            LauncherConfig::default()
         },
      }
   })
}

/// Changes the config [`load`] returns from now on, without saving it.
pub fn update(change: impl FnOnce(&mut LauncherConfig)) {
   let mut current = CURRENT.lock().unwrap_or_else(PoisonError::into_inner);
   change(current.get_or_insert_with(load_from_disk));
}

/// Writes the current config and updates the OS login entry to match it.
fn save() -> Result<(), String> {
   let _writing = SAVE.lock().unwrap_or_else(PoisonError::into_inner);
   let config = load();
   if UNREADABLE.load(std::sync::atomic::Ordering::Relaxed) {
      return Err("launcher.conf could not be read, leaving it untouched".to_owned());
   }
   let path = path().ok_or("the runtime has not started")?;
   // Written aside and moved, so a crash mid-write never leaves a partial
   // config a next start would read without its keys.
   let tmp = path.with_extension("conf.tmp");
   std::fs::write(&tmp, config.render())
      .and_then(|()| std::fs::rename(&tmp, &path))
      .map_err(|err| format!("{}: {err}", path.display()))?;
   phoenix_ui_desktop::set_autostart(config.autostart()).map_err(|err| err.to_string())
}

/// Saves the current config, logging and toasting what failed.
pub fn save_or_report() {
   if let Err(err) = save() {
      log::warn!("launcher.conf: {err}");
      phoenix_ui_desktop::toast(&format!("Could not save Sunbird's startup settings: {err}"));
   }
}

#[cfg(test)]
mod tests {
   use super::LauncherConfig;

   #[test]
   fn missing_file_means_defaults() {
      assert_eq!(LauncherConfig::parse(""), LauncherConfig::default());
      let defaults = LauncherConfig::default();
      assert!(
         !defaults.onboarded
            && defaults.auto_start
            && !defaults.start_minimized
            && defaults.auto_update
            && defaults.patch_build_expiry
            && !defaults.developer_mode
            && defaults.relaunch_hook
      );
   }

   #[test]
   fn the_relaunch_hook_is_on_unless_the_file_turns_it_off() {
      assert!(LauncherConfig::parse("onboarded=true\n").relaunch_hook);
      assert!(LauncherConfig::parse("relaunch_hook=yes\n").relaunch_hook);
      assert!(!LauncherConfig::parse("relaunch_hook=false\n").relaunch_hook);
      assert!(LauncherConfig::parse("relaunch_hook = true\r\n").relaunch_hook);
   }

   #[test]
   fn round_trips_and_skips_junk() {
      let config = LauncherConfig {
         onboarded:          true,
         auto_start:         false,
         start_minimized:    true,
         auto_update:        false,
         patch_build_expiry: false,
         developer_mode:     true,
         relaunch_hook:      false,
      };
      assert_eq!(LauncherConfig::parse(&config.render()), config);
      let parsed = LauncherConfig::parse(
         "# comment\r\nauto_update = false\r\nonboarded=yes\nother=true\nauto_start\n",
      );
      assert_eq!(parsed, LauncherConfig {
         auto_update: false,
         ..LauncherConfig::default()
      });
   }
}
