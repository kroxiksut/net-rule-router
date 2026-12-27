//! Who on this machine currently has a live login — the Linux answer to
//! "whose policy should be in effect".
//!
//! Windows answers it by watching for a tray connection: the tray runs in the
//! user's session, so its presence means the person is there. Linux has no tray
//! yet, and would not be well served by one either — a user can log in over SSH,
//! start work under `screen`, and disconnect the terminal while the work keeps
//! running. Their traffic does not stop when their terminal closes, so neither
//! should their routing.
//!
//! `logind` already tracks exactly this and nothing else does. It is asked
//! through `loginctl`, the same way nftables is driven through `nft` — a stable
//! documented interface instead of a private one. `/run/systemd/users/<uid>`
//! holds the same facts and says so itself: *"This is private data. Do not
//! parse."*
//!
//! ## What counts as live
//!
//! - `active` / `online` — a session exists, attached or not.
//! - `lingering` — no session, but the user enabled linger
//!   (`loginctl enable-linger`), so their services keep running. This is the
//!   `screen`-after-logout case working as intended.
//! - `closing` — signed out, but processes left in their sessions (`tmux`,
//!   `nohup`, a download) still run, as they do wherever `KillUserProcesses=no`.
//!   Counted: dropping the user there would release that traffic from their
//!   protection onto the main link. logind removes the user once the last of
//!   those processes exits.

#![cfg(target_os = "linux")]

use std::collections::HashMap;

use serde::Deserialize;

mod managed_census;
pub use managed_census::{managed_login_census, ManagedLogindPrincipals};

/// A user with a live login, as logind sees them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveUser {
    pub uid: u32,
    /// Account name, for logs. Never used for identity — the uid is.
    pub name: String,
    /// `true` when the user has no session but linger keeps their services
    /// running. Worth distinguishing in a log line: "nobody is logged in but we
    /// are still enforcing for them" is surprising until it is explained.
    pub lingering: bool,
    /// Signed out, with processes still running in their closed sessions.
    pub leaving: bool,
}

/// One row of `loginctl list-users --json=short`.
#[derive(Debug, Deserialize)]
struct LoginctlUser {
    uid: u32,
    #[serde(default)]
    user: String,
    #[serde(default)]
    linger: bool,
    /// Absent before systemd 254: that `list-users` names a user without a
    /// state, which [`user_states`] then asks for in one call.
    #[serde(default)]
    state: Option<String>,
}

/// How the user list is asked for, newest spelling first.
///
/// Neither flag works everywhere, and each is silent about the other's job:
/// systemd 259 takes `--json=` and ACCEPTS-AND-IGNORES `--output=json`, then
/// prints its plain table; systemd 255 does not know `--json=` at all and
/// answers JSON to `--output=json`. Asking with one spelling only left every
/// tick at "could not determine who is logged in" — on a machine with a user
/// sitting at it — so both are tried in turn.
const LIST_USERS_SPELLINGS: [&[&str]; 2] = [
    &["list-users", "--json=short", "--no-legend"],
    &["list-users", "--output=json", "--no-legend"],
];

/// Everyone logind currently considers logged in.
///
/// An empty vector is a legitimate answer (nobody is logged in). `Err` means
/// the question could not be asked at all — no `loginctl`, or it failed — which
/// is NOT the same as "nobody", and the caller must not treat it as such:
/// enforcing nothing because the question failed would silently drop every
/// user's protection.
pub fn live_users() -> Result<Vec<LiveUser>, LogindError> {
    let first = match live_users_via(LIST_USERS_SPELLINGS[0]) {
        Ok(users) => return Ok(users),
        // Nothing to ask with: a second spelling of a missing program is still
        // missing, and the error already says so.
        Err(e @ LogindError::Unavailable(_)) => return Err(e),
        Err(e) => e,
    };
    // The older spelling. Its own failure is not the one worth reporting: the
    // machine is far likelier to be current, so the first error is kept —
    // unless it says logind is not here at all, which outranks a flag.
    live_users_via(LIST_USERS_SPELLINGS[1]).map_err(|e| match e {
        LogindError::Unavailable(_) => e,
        _ => first,
    })
}

fn live_users_via(args: &[&str]) -> Result<Vec<LiveUser>, LogindError> {
    // Budgeted: this runs on EVERY enforcement tick, and a `loginctl` blocked on
    // an unreachable D-Bus used to stop the apply loop for good.
    let out = crate::command::output_with_timeout(
        "loginctl",
        args,
        crate::command::DEFAULT_COMMAND_TIMEOUT,
    )
    .map_err(|e| LogindError::Unavailable(e.to_string()))?;
    if !out.status.success() {
        return Err(failure(
            out.status.to_string(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    parse_live_users(&String::from_utf8_lossy(&out.stdout), user_states)
}

/// A failed `loginctl`, told apart: with no systemd as init or no system bus
/// (a container, a WSL image without systemd) logind is absent, which is not
/// a failure of logind.
fn failure(status: String, stderr: String) -> LogindError {
    const ABSENT: [&str; 2] = ["not been booted with systemd", "Failed to connect to bus"];
    if ABSENT.iter().any(|sign| stderr.contains(sign)) {
        LogindError::Unavailable(stderr)
    } else {
        LogindError::Failed { status, stderr }
    }
}

/// The states of users a `list-users` named without one, in one call: this runs
/// every enforcement tick, and a process per user woke an idle machine N times.
/// A user missing from the answer left between the two calls; `loginctl` then
/// fails for them but still prints the others, so its status is not read.
fn user_states(uids: &[u32]) -> HashMap<u32, String> {
    let uids: Vec<String> = uids.iter().map(u32::to_string).collect();
    let mut args = vec!["show-user"];
    args.extend(uids.iter().map(String::as_str));
    args.extend(["--property=UID", "--property=State"]);
    crate::command::output_with_timeout("loginctl", &args, crate::command::DEFAULT_COMMAND_TIMEOUT)
        .map(|out| parse_show_user_states(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or_default()
}

/// `UID=…`/`State=…` blocks, one per user, as `show-user` prints them.
fn parse_show_user_states(stdout: &str) -> HashMap<u32, String> {
    let mut states = HashMap::new();
    for block in stdout.split("\n\n") {
        let mut uid = None;
        let mut state = None;
        for line in block.lines() {
            match line.split_once('=') {
                Some(("UID", value)) => uid = value.trim().parse::<u32>().ok(),
                Some(("State", value)) => state = Some(value.trim().to_string()),
                _ => {}
            }
        }
        if let (Some(uid), Some(state)) = (uid, state) {
            states.insert(uid, state);
        }
    }
    states
}

/// How one live user is signed in, as far as choosing between users needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SignInFacts {
    /// Their session is the active one on a seat: the person at the machine.
    at_seat: bool,
    /// Monotonic start of their earliest live user session, in microseconds.
    signed_in_at: Option<u64>,
}

/// The properties [`parse_session_facts`] reads.
const SESSION_PROPERTIES: [&str; 6] = [
    "--property=User",
    "--property=Seat",
    "--property=Active",
    "--property=State",
    "--property=Class",
    "--property=TimestampMonotonic",
];

/// Seat and sign-in facts for `uids` from their `user*` sessions: two
/// `loginctl` calls. `None` when unreadable, which leaves logind's own order to
/// decide and nobody filtered out.
fn sign_in_facts(uids: &[u32]) -> Option<HashMap<u32, SignInFacts>> {
    let uids: Vec<String> = uids.iter().map(u32::to_string).collect();
    let mut args = vec!["show-user"];
    args.extend(uids.iter().map(String::as_str));
    args.push("--property=Sessions");
    let out = crate::command::output_with_timeout(
        "loginctl",
        &args,
        crate::command::DEFAULT_COMMAND_TIMEOUT,
    )
    .ok()?;
    let sessions = parse_session_ids(&String::from_utf8_lossy(&out.stdout));
    // `show-session` with no id describes the caller's own session.
    if sessions.is_empty() {
        return Some(HashMap::new());
    }
    let mut args = vec!["show-session"];
    args.extend(sessions.iter().map(String::as_str));
    args.extend(SESSION_PROPERTIES);
    crate::command::output_with_timeout("loginctl", &args, crate::command::DEFAULT_COMMAND_TIMEOUT)
        .ok()
        .map(|out| parse_session_facts(&String::from_utf8_lossy(&out.stdout)))
}

/// The people among `users`. A display manager's greeter is an online user in
/// logind (`fly-dm`, `gdm`, `lightdm` on the seat), and counted as present it
/// gets a table and can be picked as the owner of the system one over the
/// administrator signed in over SSH. A person has a `user*` session, linger, or
/// processes left behind at sign-out (a closing greeter is still nobody);
/// facts are asked for only when there is somebody to choose between or a
/// system account to tell apart, so the usual tick costs nothing more.
fn people(
    users: Vec<LiveUser>,
    sys_uid_max: u32,
    facts_of: impl FnOnce(&[u32]) -> Option<HashMap<u32, SignInFacts>>,
) -> (Vec<LiveUser>, HashMap<u32, SignInFacts>) {
    let system_account = |u: &LiveUser| u.uid != 0 && u.uid <= sys_uid_max && !u.lingering;
    if users.len() < 2 && !users.iter().any(system_account) {
        return (users, HashMap::new());
    }
    let Some(facts) = facts_of(&users.iter().map(|u| u.uid).collect::<Vec<_>>()) else {
        return (users, HashMap::new());
    };
    let people = users
        .into_iter()
        .filter(|u| u.lingering || (u.leaving && !system_account(u)) || facts.contains_key(&u.uid))
        .collect();
    (people, facts)
}

fn live_people() -> Result<People, LogindError> {
    Ok(people(
        live_users()?,
        crate::service_account_uids::read_sys_uid_max(),
        sign_in_facts,
    ))
}

/// How long one answer serves every caller: the enforcement tick and the DNS
/// observation tick both ask, and each unshared ask is a `loginctl` process.
const PEOPLE_FRESH_FOR: std::time::Duration = std::time::Duration::from_millis(1500);

type People = (Vec<LiveUser>, HashMap<u32, SignInFacts>);

/// [`live_people`], shared for [`PEOPLE_FRESH_FOR`]. Only an answer is kept,
/// never a failure, so a broken `loginctl` is asked again at the next call.
fn live_people_shared() -> Result<People, LogindError> {
    static LAST: std::sync::Mutex<Option<(std::time::Instant, People)>> =
        std::sync::Mutex::new(None);
    // Held across the call: a second caller waits for the answer instead of
    // starting its own.
    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((at, people)) = last.as_ref() {
        if at.elapsed() < PEOPLE_FRESH_FOR {
            return Ok(people.clone());
        }
    }
    let people = live_people()?;
    *last = Some((std::time::Instant::now(), people.clone()));
    Ok(people)
}

/// `Sessions=2 5 c1` lines, one per user, as `show-user` prints them.
fn parse_session_ids(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|line| line.strip_prefix("Sessions="))
        .flat_map(str::split_whitespace)
        .map(str::to_owned)
        .collect()
}

/// One block per session, as `show-session` prints them, folded per user.
///
/// Only `user*` classes count: a greeter, a lock screen, a background job or the
/// per-user service manager is nobody signing in, and the manager session of a
/// lingering account would otherwise date from boot.
fn parse_session_facts(stdout: &str) -> HashMap<u32, SignInFacts> {
    let mut facts: HashMap<u32, SignInFacts> = HashMap::new();
    for block in stdout.split("\n\n") {
        let mut uid = None;
        let mut seat = "";
        let mut active = false;
        let mut state = "";
        let mut class = "";
        let mut started = None;
        for line in block.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key {
                "User" => uid = value.parse::<u32>().ok(),
                "Seat" => seat = value,
                "Active" => active = value == "yes",
                "State" => state = value,
                "Class" => class = value,
                "TimestampMonotonic" => started = value.parse::<u64>().ok().filter(|t| *t > 0),
                _ => {}
            }
        }
        let Some(uid) = uid else { continue };
        if !class.starts_with("user") || state == "closing" {
            continue;
        }
        let entry = facts.entry(uid).or_default();
        entry.at_seat |= active && !seat.is_empty();
        entry.signed_in_at = match (entry.signed_in_at, started) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
    facts
}

/// Everything that can go wrong asking the question.
#[derive(Debug)]
pub enum LogindError {
    /// `loginctl` is not installed or not on `PATH` — a system without logind,
    /// or a container built without it.
    Unavailable(String),
    /// It ran and failed. Carries the exit status and whatever it said.
    Failed { status: String, stderr: String },
    /// It answered in a shape this build cannot read. The usual cause is a
    /// systemd that does not take `--json=` on `list-users` and prints the
    /// table instead. Deliberately NOT falling back to parsing that table: its
    /// column count changed between versions and its footer line
    /// ("2 users listed.") reads as a uid to any parser naive enough to take
    /// the first field — which is exactly the bug the first version of this
    /// module shipped with, caught by its own test.
    Unreadable(String),
}

impl std::fmt::Display for LogindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(e) => write!(f, "loginctl is not available: {e}"),
            Self::Failed { status, stderr } => {
                write!(f, "loginctl failed ({status}): {stderr}")
            }
            Self::Unreadable(e) => write!(
                f,
                "loginctl answered in an unreadable shape (systemd too old for \
                 `list-users --json=short`?): {e}"
            ),
        }
    }
}

impl std::error::Error for LogindError {}

/// Rows in, live users out. Pure over the bytes and `state_of`, so it is
/// tested on every OS.
fn parse_live_users(
    stdout: &str,
    states_of: impl FnOnce(&[u32]) -> HashMap<u32, String>,
) -> Result<Vec<LiveUser>, LogindError> {
    let text = stdout.trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let rows: Vec<LoginctlUser> =
        serde_json::from_str(text).map_err(|e| LogindError::Unreadable(e.to_string()))?;
    let missing: Vec<u32> = rows
        .iter()
        .filter(|row| row.state.is_none())
        .map(|row| row.uid)
        .collect();
    let mut asked = if missing.is_empty() {
        HashMap::new()
    } else {
        states_of(&missing)
    };
    Ok(rows
        .into_iter()
        .filter_map(|mut row| {
            let state = match row.state.take() {
                Some(state) => state,
                None => asked.remove(&row.uid)?,
            };
            to_live_user(row, &state)
        })
        .collect())
}

/// Which states mean "enforce for this user".
///
/// - `active` / `online` — a session exists, attached or not.
/// - `lingering` — no session, but linger keeps their services running.
/// - `closing` — signed out, their left-behind processes still running.
/// - anything else — not counted. A state this version does not know is not
///   evidence of presence.
fn to_live_user(row: LoginctlUser, state: &str) -> Option<LiveUser> {
    let state = state.to_ascii_lowercase();
    let live = matches!(
        state.as_str(),
        "active" | "online" | "lingering" | "closing"
    );
    live.then(|| LiveUser {
        uid: row.uid,
        name: row.user,
        lingering: row.linger || state == "lingering",
        leaving: state == "closing",
    })
}

/// The [`ActivePrincipalSource`] the daemon consults on Linux.
///
/// Thin on purpose: the judgement about which logind states count as present
/// lives in `to_live_user`, and the judgement about what to do with the answer
/// lives in the neutral policy above the port. This only maps uid to principal.
pub struct LogindActivePrincipals;

impl nrr_platform_api::active_principals::ActivePrincipalSource for LogindActivePrincipals {
    fn active_principals(
        &self,
    ) -> Result<
        Vec<nrr_platform_api::enforcement::UserPrincipal>,
        nrr_platform_api::active_principals::ActivePrincipalError,
    > {
        let (users, _) = live_people_shared().map_err(|e| {
            nrr_platform_api::active_principals::ActivePrincipalError::new(e.to_string())
        })?;
        Ok(users
            .into_iter()
            .map(|u| nrr_platform_api::enforcement::UserPrincipal::from_linux_uid(u.uid))
            .collect())
    }

    fn present_principals(
        &self,
    ) -> Result<
        Vec<nrr_platform_api::active_principals::PresentPrincipal>,
        nrr_platform_api::active_principals::ActivePrincipalError,
    > {
        let (users, facts) = live_people_shared().map_err(|e| {
            nrr_platform_api::active_principals::ActivePrincipalError::new(e.to_string())
        })?;
        Ok(users
            .into_iter()
            .map(|u| {
                let f = facts.get(&u.uid).copied().unwrap_or_default();
                nrr_platform_api::active_principals::PresentPrincipal {
                    principal: nrr_platform_api::enforcement::UserPrincipal::from_linux_uid(u.uid),
                    at_seat: f.at_seat,
                    signed_in_at: f.signed_in_at,
                }
            })
            .collect())
    }

    fn authority(&self) -> &'static str {
        "logind"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live(uid: u32, lingering: bool) -> LiveUser {
        LiveUser {
            uid,
            name: format!("u{uid}"),
            lingering,
            leaving: false,
        }
    }

    fn leaving(uid: u32) -> LiveUser {
        LiveUser {
            leaving: true,
            ..live(uid, false)
        }
    }

    /// A user signed out with `tmux` still running has no live session, so no
    /// facts; beside another person they stay present, or their processes
    /// would leave their protection. A closing greeter is still nobody.
    #[test]
    fn a_user_signed_out_with_processes_left_stays_a_person() {
        let users = vec![leaving(1001), live(1000, false), leaving(102)];
        let (found, facts) = people(users, 999, |_| {
            Some(HashMap::from([(1000, SignInFacts::default())]))
        });
        assert_eq!(uids(&found), [1001, 1000]);
        assert!(
            !facts.contains_key(&1001),
            "no sign-in time to own the system table"
        );
        let (alone, _) = people(vec![leaving(102)], 999, |_| Some(HashMap::new()));
        assert!(alone.is_empty());
    }

    fn uids(users: &[LiveUser]) -> Vec<u32> {
        users.iter().map(|u| u.uid).collect()
    }

    /// The greeter on the seat is online in logind but signs nobody in; the
    /// administrator over SSH is the person.
    #[test]
    fn a_greeter_is_not_a_person() {
        let users = vec![live(102, false), live(1000, false)];
        let (found, _) = people(users, 999, |asked| {
            assert_eq!(asked, [102, 1000]);
            Some(HashMap::from([(1000, SignInFacts::default())]))
        });
        assert_eq!(uids(&found), [1000]);
        let (alone, _) = people(vec![live(102, false)], 999, |_| Some(HashMap::new()));
        assert!(alone.is_empty(), "a login screen alone is nobody signed in");
    }

    /// One ordinary user asks nothing more; root and a lingering account are
    /// people without a seat session; unreadable facts filter nobody.
    #[test]
    fn the_usual_tick_asks_nothing_and_doubt_keeps_everyone() {
        let ask_nothing = |_: &[u32]| -> Option<HashMap<u32, SignInFacts>> {
            unreachable!("one ordinary user needs no facts")
        };
        assert_eq!(
            uids(&people(vec![live(1000, false)], 999, ask_nothing).0),
            [1000]
        );
        assert_eq!(uids(&people(vec![live(0, false)], 999, ask_nothing).0), [0]);
        assert_eq!(
            uids(&people(vec![live(500, true)], 999, ask_nothing).0),
            [500]
        );
        let (kept, _) = people(vec![live(102, false), live(1000, false)], 999, |_| None);
        assert_eq!(uids(&kept), [102, 1000]);
    }

    /// A current systemd: every row carries its state, nothing is looked up.
    fn listed(stdout: &str) -> Result<Vec<LiveUser>, LogindError> {
        parse_live_users(stdout, |uids| {
            unreachable!("{uids:?} came with their states")
        })
    }

    #[test]
    fn a_list_without_states_asks_for_each_one() {
        // systemd 253 (RHEL 9 family) prints no `state` in `list-users`.
        let text = r#"[{"uid":1000,"user":"a","linger":false},
                       {"uid":1001,"user":"b","linger":false},
                       {"uid":1002,"user":"c","linger":false}]"#;
        let users = parse_live_users(text, |uids| {
            assert_eq!(uids, [1000, 1001, 1002], "one call for all of them");
            HashMap::from([(1000, "active".to_string()), (1001, "closing".to_string())])
        })
        .expect("parses");
        assert_eq!(uids(&users), [1000, 1001], "a vanished user is not live");
        assert!(users[1].leaving);
    }

    #[test]
    fn show_user_prints_a_block_per_user() {
        let states =
            parse_show_user_states("UID=1000\nState=active\n\nUID=1001\nState=lingering\n");
        assert_eq!(
            states,
            HashMap::from([
                (1000, "active".to_string()),
                (1001, "lingering".to_string())
            ])
        );
        assert!(parse_show_user_states("").is_empty());
    }

    #[test]
    fn an_attached_session_counts() {
        let users = listed(r#"[{"uid":1000,"user":"alice","linger":false,"state":"active"}]"#)
            .expect("parses");
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].uid, 1000);
        assert_eq!(users[0].name, "alice");
        assert!(!users[0].lingering);
    }

    #[test]
    fn a_detached_session_still_counts() {
        // The case this module exists for: the terminal is gone, the work is
        // not. `online` means sessions exist without one being in the
        // foreground.
        let users = listed(r#"[{"uid":1000,"user":"alice","linger":false,"state":"online"}]"#)
            .expect("parses");
        assert_eq!(users.len(), 1);
    }

    #[test]
    fn linger_without_a_session_counts_and_is_flagged() {
        let users = listed(r#"[{"uid":900,"user":"svc","linger":true,"state":"lingering"}]"#)
            .expect("parses");
        assert!(
            users[0].lingering,
            "the caller logs this differently: nobody is logged in, yet we enforce"
        );
    }

    /// Signed out with `nohup` or `tmux` still running and no linger: logind
    /// holds the user in `closing` while those processes live, and so does
    /// their protection.
    #[test]
    fn a_user_whose_processes_outlive_the_logout_still_counts() {
        let users = listed(r#"[{"uid":1000,"user":"alice","linger":false,"state":"closing"}]"#)
            .expect("parses");
        assert_eq!(uids(&users), [1000]);
        assert!(users[0].leaving && !users[0].lingering);
    }

    #[test]
    fn an_unknown_state_does_not_count() {
        let users = listed(r#"[{"uid":1000,"user":"alice","linger":false,"state":"whatever"}]"#)
            .expect("parses");
        assert!(users.is_empty());
    }

    #[test]
    fn nobody_logged_in_is_an_answer_not_an_error() {
        assert!(listed("[]").expect("parses").is_empty());
        assert!(listed("").expect("empty output").is_empty());
    }

    #[test]
    fn several_users_are_all_reported() {
        let users = listed(
            r#"[{"uid":1000,"user":"a","linger":false,"state":"active"},
                {"uid":1001,"user":"b","linger":false,"state":"online"},
                {"uid":1002,"user":"c","linger":false,"state":"closing"}]"#,
        )
        .expect("parses");
        assert_eq!(uids(&users), [1000, 1001, 1002]);
        assert!(!users[1].leaving && users[2].leaving);
    }

    #[test]
    fn a_machine_without_systemd_has_no_logind_rather_than_a_broken_one() {
        let absent = failure(
            "exit status: 1".into(),
            "System has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down".into(),
        );
        assert!(matches!(absent, LogindError::Unavailable(_)));
        let broken = failure(
            "exit status: 1".into(),
            "/usr/bin/loginctl: unrecognized option '--json=short'".into(),
        );
        assert!(matches!(broken, LogindError::Failed { .. }));
    }

    /// The flag IS the bug, and a parser test cannot see it: each spelling is
    /// the one the other systemd ignores, so dropping either leaves a whole
    /// range of releases answering a table nobody can read.
    #[test]
    fn both_json_spellings_are_asked_for() {
        assert!(LIST_USERS_SPELLINGS[0].contains(&"--json=short"));
        assert!(LIST_USERS_SPELLINGS[1].contains(&"--output=json"));
        for spelling in LIST_USERS_SPELLINGS {
            assert_eq!(spelling[0], "list-users");
        }
    }

    #[test]
    fn show_user_sessions_are_listed_across_users() {
        let ids = parse_session_ids("Sessions=2 5\n\nSessions=c1\n\nSessions=\n");
        assert_eq!(ids, ["2", "5", "c1"]);
    }

    #[test]
    fn the_active_session_on_a_seat_marks_the_person_at_the_machine() {
        let facts = parse_session_facts(concat!(
            "User=1000\nSeat=seat0\nActive=yes\nState=active\nClass=user\nTimestampMonotonic=900\n\n",
            "User=1001\nSeat=\nActive=yes\nState=active\nClass=user\nTimestampMonotonic=100\n\n",
            "User=1002\nSeat=seat0\nActive=no\nState=online\nClass=user\nTimestampMonotonic=50\n",
        ));
        assert_eq!(
            facts[&1000],
            SignInFacts {
                at_seat: true,
                signed_in_at: Some(900)
            }
        );
        assert!(!facts[&1001].at_seat, "a remote session has no seat");
        assert!(
            !facts[&1002].at_seat,
            "a seat session switched away from is not active"
        );
    }

    #[test]
    fn the_earliest_live_user_session_dates_the_sign_in() {
        let facts = parse_session_facts(concat!(
            "User=1000\nSeat=\nActive=no\nState=online\nClass=user\nTimestampMonotonic=700\n\n",
            "User=1000\nSeat=\nActive=no\nState=online\nClass=user\nTimestampMonotonic=300\n\n",
            "User=1000\nSeat=\nActive=no\nState=closing\nClass=user\nTimestampMonotonic=10\n\n",
            "User=1000\nSeat=\nActive=no\nState=online\nClass=manager\nTimestampMonotonic=5\n",
        ));
        assert_eq!(facts[&1000].signed_in_at, Some(300));
    }

    #[test]
    fn a_greeter_or_a_manager_alone_is_no_sign_in() {
        let facts = parse_session_facts(concat!(
            "User=120\nSeat=seat0\nActive=yes\nState=active\nClass=greeter\nTimestampMonotonic=5\n\n",
            "User=900\nSeat=\nActive=no\nState=online\nClass=manager\nTimestampMonotonic=6\n",
        ));
        assert!(facts.is_empty());
    }

    #[test]
    fn a_table_instead_of_json_is_refused_not_guessed() {
        // What an older systemd prints. Its footer ("2 users listed.") reads as
        // uid 2 to a first-field parser — a fabricated user is worse than a
        // refusal, so this must be an error.
        let err = listed(
            "1000 alice no active
2 users listed.
",
        )
        .expect_err("a table is not JSON");
        assert!(matches!(err, LogindError::Unreadable(_)));
    }
}
