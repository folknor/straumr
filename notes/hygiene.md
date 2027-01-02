# Remaining hygiene work

## 02. Live peers

Run `brokkr run straumr-live -- audit` and `brokkr run straumr-live -- all`
on the release host in `reference/releasing.md`. Record versions and results,
including both GCM sizes against OpenSSH and Go. Keep straumr#245 open
until Linux with OpenSSH 10.7 has run all 34 SFTP cases, bare-host
revocation and the procfs case with `-O allow-procfs`. A recording alone
cannot establish fresh peer acceptance.
