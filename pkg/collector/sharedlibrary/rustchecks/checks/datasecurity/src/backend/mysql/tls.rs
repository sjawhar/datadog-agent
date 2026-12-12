// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

use std::path::PathBuf;

use anyhow::{Result, bail};
use mysql_async::SslOpts;

use crate::config::{Connection, SslMode};

/// The `ssl_root_cert` value selecting the system CA store, like libpq's `sslrootcert=system`.
const SYSTEM_ROOT_CERT: &str = "system";

/// TLS options for the connection's `ssl` mode, or `None` for `disable`. A root certificate file
/// is the only trusted CA.
pub(super) fn ssl_opts(conn: &Connection) -> Result<Option<SslOpts>> {
    let ssl_root_cert = conn
        .ssl_root_cert
        .as_deref()
        .filter(|path| !path.is_empty());
    let system = ssl_root_cert == Some(SYSTEM_ROOT_CERT);
    if system && !matches!(conn.ssl, SslMode::VerifyCa | SslMode::VerifyFull) {
        bail!(
            "ssl_root_cert `system` requires ssl `verify-ca` or `verify-full`, as weaker modes \
             are insecure"
        );
    }
    if conn.ssl == SslMode::Disable {
        return Ok(None);
    }
    if conn.ssl_cert.is_some() || conn.ssl_key.is_some() {
        bail!("ssl_cert and ssl_key are not supported for mysql");
    }
    let root_cert = ssl_root_cert
        .filter(|_| !system)
        .map(PathBuf::from)
        .filter(|path| path.exists());
    let opts = SslOpts::default();
    let only_root = |opts: SslOpts, path: PathBuf| {
        opts.with_root_certs(vec![path.into()])
            .with_disable_built_in_roots(true)
    };
    let opts = match (conn.ssl, root_cert) {
        (SslMode::Allow | SslMode::Prefer, _) | (SslMode::Require, None) => opts
            .with_danger_accept_invalid_certs(true)
            .with_danger_skip_domain_validation(true),
        (SslMode::Require | SslMode::VerifyCa, Some(path)) => {
            only_root(opts, path).with_danger_skip_domain_validation(true)
        }
        (SslMode::VerifyFull, Some(path)) => only_root(opts, path),
        (SslMode::VerifyCa, None) if system => opts.with_danger_skip_domain_validation(true),
        (SslMode::VerifyFull, None) if system => opts,
        _ => bail!(
            "root certificate file {} does not exist: set ssl_root_cert (`system` for the \
             system CA store with verify-ca or verify-full) or use another ssl mode",
            ssl_root_cert.unwrap_or("(unset)")
        ),
    };
    Ok(Some(opts))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `a == b`, with `b` converted to the type of `a` (the crate doesn't export `PathOrBuf`).
    fn same<T: PartialEq>(a: &T, b: T) -> bool {
        *a == b
    }

    /// TLS settings of `ssl_opts`: the only trusted root certificate (`None` for the system CA
    /// store), accept invalid certificates, skip the host name check.
    fn tls(ssl: SslMode, ssl_root_cert: Option<&str>) -> Option<(Option<PathBuf>, bool, bool)> {
        let conn = Connection {
            ssl,
            ssl_root_cert: ssl_root_cert.map(str::to_string),
            ..Default::default()
        };
        ssl_opts(&conn).unwrap().map(|opts| {
            let root = match opts.root_certs() {
                [] => None,
                [cert] => {
                    let path = PathBuf::from(ssl_root_cert.unwrap());
                    assert!(same(cert, path.clone().into()));
                    Some(path)
                }
                other => panic!("unexpected root certificates {other:?}"),
            };
            assert_eq!(opts.disable_built_in_roots(), root.is_some());
            (
                root,
                opts.accept_invalid_certs(),
                opts.skip_domain_validation(),
            )
        })
    }

    #[test]
    fn ssl_modes_map_to_tls_options() {
        let root = std::env::temp_dir().join("datasecurity-mysql-root.crt");
        std::fs::write(&root, "not parsed here").unwrap();
        let root_str = root.to_str().unwrap();
        let missing = "/nonexistent/root.crt";

        assert_eq!(tls(SslMode::Disable, Some(root_str)), None);
        for mode in [SslMode::Allow, SslMode::Prefer] {
            assert_eq!(
                tls(mode, Some(root_str)),
                Some((None, true, true)),
                "{mode:?}"
            );
        }
        assert_eq!(tls(SslMode::Require, None), Some((None, true, true)));
        assert_eq!(
            tls(SslMode::Require, Some(missing)),
            Some((None, true, true))
        );
        for mode in [SslMode::Require, SslMode::VerifyCa] {
            assert_eq!(
                tls(mode, Some(root_str)),
                Some((Some(root.clone()), false, true)),
                "{mode:?}"
            );
        }
        assert_eq!(
            tls(SslMode::VerifyFull, Some(root_str)),
            Some((Some(root.clone()), false, false))
        );
        assert_eq!(
            tls(SslMode::VerifyCa, Some("system")),
            Some((None, false, true))
        );
        assert_eq!(
            tls(SslMode::VerifyFull, Some("system")),
            Some((None, false, false))
        );
    }

    #[test]
    fn ssl_settings_refused() {
        let refused = |ssl, ssl_root_cert: Option<&str>, ssl_cert: Option<&str>| {
            let conn = Connection {
                ssl,
                ssl_root_cert: ssl_root_cert.map(str::to_string),
                ssl_cert: ssl_cert.map(str::to_string),
                ..Default::default()
            };
            ssl_opts(&conn).err().unwrap().to_string()
        };
        // Verifying modes need a root certificate.
        for mode in [SslMode::VerifyCa, SslMode::VerifyFull] {
            assert!(
                refused(mode, Some("/nonexistent/root.crt"), None)
                    .starts_with("root certificate file /nonexistent/root.crt does not exist"),
                "{mode:?}"
            );
        }
        for mode in [
            SslMode::Disable,
            SslMode::Allow,
            SslMode::Prefer,
            SslMode::Require,
        ] {
            assert_eq!(
                refused(mode, Some("system"), None),
                "ssl_root_cert `system` requires ssl `verify-ca` or `verify-full`, as weaker \
                 modes are insecure",
                "{mode:?}"
            );
        }
        assert_eq!(
            refused(SslMode::Require, None, Some("client.crt")),
            "ssl_cert and ssl_key are not supported for mysql"
        );
    }
}
