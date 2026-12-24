use percent_encoding::percent_decode_str;
use std::fmt;

/// Where database is and who asks. Shown without password.
pub struct Target {
    pub user: String,
    pub password: String,
    /// name, address, or directory of Unix socket
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) database: String,
}

impl Target {
    /// `postgres://user:password@host:port/database`, `?host=` for directory of Unix socket.
    pub fn parse(url: &str) -> Option<Target> {
        let text = |s: &str| percent_decode_str(s).decode_utf8().ok().map(String::from);
        let rest = url.strip_prefix("postgres://").or_else(|| url.strip_prefix("postgresql://"))?;
        let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
        let (place, database) = rest.split_once('/')?;
        let (user, place) = place.rsplit_once('@').unwrap_or(("", place));
        let (user, password) = user.split_once(':').unwrap_or((user, ""));
        // IPv6 address is in brackets, with colons of its own
        let (host, port) = match place.rsplit_once(':') {
            Some((host, port)) if !port.ends_with(']') => (host, port.parse().ok()?),
            _ => (place, 5432),
        };
        let mut host = text(host.trim_start_matches('[').trim_end_matches(']'))?;
        for option in query.split('&').filter(|o| !o.is_empty()) {
            // other option could ask for what this client cannot do, such as TLS
            host = text(option.strip_prefix("host=")?)?;
        }
        let (user, password, database) = (text(user)?, text(password)?, text(database)?);
        let is_whole = !user.is_empty() && !host.is_empty() && !database.is_empty();
        is_whole.then_some(Target { user, password, host, port, database })
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{} at {}:{}", self.database, self.host, self.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_url_names_a_database() {
        let read = |url| Target::parse(url).map(|t| format!("{}|{}|{t}", t.user, t.password));
        assert_eq!(read("postgres://a:b%40c@db:5433/x").unwrap(), "a|b@c|x at db:5433");
        assert_eq!(read("postgresql://a@[::1]/x").unwrap(), "a||x at ::1:5432");
        assert_eq!(read("postgres://a@[::1]:1/x").unwrap(), "a||x at ::1:1");
        assert_eq!(read("postgres://a@/x?host=/run/postgresql").unwrap(), "a||x at /run/postgresql:5432");
        for bad in ["mysql://a@b/x", "postgres://a@b", "postgres://b/x", "postgres://a@b/x?sslmode=require"] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }
}
