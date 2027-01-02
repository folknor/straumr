# straumr-ssh

A caller-driven SSH client for a single SFTP subsystem. The application connects
the stream and supplies the intended server, frozen trust and an explicit login
plan. See the [SFTP example](https://github.com/folknor/straumr/blob/main/crates/straumr-sftp/examples/sftp_upload.rs).

The client requires strict key exchange, mlkem768x25519-sha256 and OpenSSH
AES-GCM. It supports P-384 and RSA keys of at least 3072 bits with SHA-2
signatures. This restricted profile excludes some mandatory algorithms of
RFC 4253. There is no algorithm downgrade or host certificate support.
A bare known_hosts entry applies to port 22. Use a separate bracketed entry
for each other port, including revocations.

Both blocking and optional Tokio clients retain the connection between calls.
Drive maintain to service a parked connection and use next_deadline to schedule
the next wake. Neither driver starts a background task.
