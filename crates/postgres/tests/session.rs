//! `DATABASE_URL` names a PostgreSQL whose user signs in with a password. Leaves nothing behind.

use nuthatch_postgres::{Error, Nonblocking, Outcome, Refused, Session, Target};
use rustix::event::{PollFd, PollFlags, poll};

fn url() -> String {
    std::env::var("DATABASE_URL").expect("DATABASE_URL names a PostgreSQL for tests")
}

fn open() -> Session {
    Session::open(&Target::parse(&url()).unwrap(), &[("application_name", "a test")]).unwrap()
}

/// As a loop does: watch socket, give it a turn.
fn answered(s: &mut Nonblocking) -> Result<Result<Vec<Outcome>, Refused>, Error> {
    loop {
        if let Some(answer) = s.answered()? {
            return Ok(answer.map(Iterator::collect));
        }
        let flags = if s.wants_write() { PollFlags::IN | PollFlags::OUT } else { PollFlags::IN };
        poll(&mut [PollFd::new(&*s, flags)], None).unwrap();
        s.turn()?;
    }
}

fn number(b: &[u8]) -> i64 {
    i64::from_be_bytes(b.try_into().unwrap())
}

#[test]
fn settings_hold_and_the_version_is_known() {
    let mut s = open();
    let row = &s
        .run("SELECT current_setting('application_name'), current_setting('server_version_num')")
        .unwrap()[0];
    assert_eq!(&row[0][..], b"a test");
    let version: u32 = str::from_utf8(&row[1]).unwrap().parse().unwrap();
    assert_eq!(version / 10_000, s.version());
}

#[test]
fn statements_of_a_batch_are_answered_in_order() {
    let mut s = open();
    s.prepare("series", "SELECT i, NULL::text FROM generate_series(1, $1::bigint) i").unwrap();
    for n in [3, 0, 1i64] {
        s.ask("series", &[&[&n.to_be_bytes()]]).unwrap();
    }
    s.send().unwrap();
    let done: Vec<_> = s.wait().unwrap().unwrap().collect();
    assert_eq!(done.iter().map(|outcome| outcome.touched).collect::<Vec<_>>(), [3, 0, 1]);
    let rows: Vec<_> = done[0].rows.iter().map(|row| (number(&row[0]), row[1].len())).collect();
    assert_eq!(rows, [(1, 0), (2, 0), (3, 0)]);
}

#[test]
fn a_refused_batch_leaves_nothing_and_the_next_one_works() {
    let mut s = open();
    s.run("CREATE TEMP TABLE t (n bigint PRIMARY KEY)").unwrap();
    s.prepare("put", "INSERT INTO t VALUES ($1)").unwrap();
    // all on their way at once
    for batch in [&[1i64, 2][..], &[3, 2, 4], &[5]] {
        for n in batch {
            s.ask("put", &[&[&n.to_be_bytes()]]).unwrap();
        }
        s.send().unwrap();
    }
    assert_eq!(s.wait().unwrap().unwrap().len(), 2);
    let why = s.wait().unwrap().err().unwrap();
    assert!(why.to_string().contains("(23505)") && !Error::from(why).is_transient());
    assert_eq!(s.wait().unwrap().unwrap().len(), 1);
    let left: Vec<_> =
        s.run("SELECT n FROM t ORDER BY n").unwrap().iter().map(|row| number(&row[0])).collect();
    assert_eq!(left, [1, 2, 5]);
    // of one statement too
    assert!(matches!(s.run("SELECT 1/0"), Err(Error::Refused(_))));
    assert_eq!(s.run("SELECT 7::bigint").unwrap()[0][0][..], 7i64.to_be_bytes());
}

#[test]
fn a_nonblocking_session_never_waits() {
    let mut s = open();
    s.prepare("echo", "SELECT $1::bytea").unwrap();
    let mut s = s.into_nonblocking().unwrap();
    // nothing asked, nothing there
    s.turn().unwrap();
    assert!(s.answered().unwrap().is_none());
    // more than any socket takes at once, in two parts
    let half = vec![7; 20 << 20];
    s.ask("echo", &[&[&half, &half]]).unwrap();
    s.send().unwrap();
    assert!(s.wants_write());
    s.ask("echo", &[&[b"small"]]).unwrap();
    s.send().unwrap();
    let done = answered(&mut s).unwrap().unwrap();
    assert!(done[0].rows[0][0].len() == 40 << 20 && done[0].rows[0][0].iter().all(|b| *b == 7));
    drop(done);
    assert_eq!(&answered(&mut s).unwrap().unwrap()[0].rows[0][0][..], b"small");
    assert!(!s.wants_write() && s.answered().unwrap().is_none());
    assert!(s.held() < 1 << 20, "{} bytes stay", s.held());
}

#[test]
fn a_lost_session_says_why() {
    let (mut s, mut other) = (open(), open());
    let pid = i32::from_be_bytes(s.run("SELECT pg_backend_pid()").unwrap()[0][0][..].try_into().unwrap());
    let mut s = s.into_nonblocking().unwrap();
    other.run(&format!("SELECT pg_terminate_backend({pid})")).unwrap();
    let why = answered(&mut s).unwrap_err();
    assert!(why.to_string().contains("(57P01)") && why.is_transient(), "{why}");
}

#[test]
fn who_cannot_sign_in_is_told() {
    let url = url();
    let (start, rest) = url.split_once("://").unwrap();
    let (user, place) = rest.split_once('@').unwrap();
    let (name, _) = user.split_once(':').unwrap();
    let wrong = |url: &str| Session::open(&Target::parse(url).unwrap(), &[]).err().unwrap();
    let why = wrong(&format!("{start}://{name}:wrong@{place}"));
    assert!(why.to_string().contains("(28P01)") && !why.is_transient(), "{why}");
    let why = wrong("postgres://a@127.0.0.1:1/x");
    assert!(matches!(why, Error::Io(_)) && why.is_transient(), "{why}");
}
