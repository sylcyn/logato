//! Names that `SQLite` would otherwise keep only in memory. On its own because it changes the
//! current folder.
#![cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]

use score::{Keys, Score, ScoreError};

#[test]
fn a_log_is_kept_in_a_real_file_or_refused() -> Result<(), ScoreError> {
    let failed = |e: std::io::Error| ScoreError::Storage(e.to_string());
    let start = std::env::current_dir().map_err(failed)?;
    let folder = std::env::temp_dir().join(format!("score-paths-{}", std::process::id()));
    std::fs::create_dir_all(&folder).map_err(failed)?;
    std::env::set_current_dir(&folder).map_err(failed)?;
    for name in [
        ":memory:",
        "file:a.db?mode=memory",
        "file::memory:",
        "",
        "audit.db",
    ] {
        let keys = Keys::generate()?;
        let Ok(log) = Score::open(name, "app", keys.clone()) else {
            assert_ne!(name, "audit.db");
            continue;
        };
        log.info("app.started")?;
        drop(log);
        assert_eq!(
            Score::open(name, "app", keys)?.verify()?.tip_seq,
            1,
            "{name}"
        );
    }
    std::env::set_current_dir(start).map_err(failed)?;
    std::fs::remove_dir_all(folder).map_err(failed)
}
