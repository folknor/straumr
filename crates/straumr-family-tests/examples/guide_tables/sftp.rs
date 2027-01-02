use super::{Tables, bytes, count, time};
use straumr_sftp::{ChunkSize, SessionOptions, TransferWindow, proto, session};
use straumr_ssh::limits;

pub(super) fn tables(out: &mut Tables) {
    let options = SessionOptions::default();
    let table = format!(
        "| Setting | Default | What it counts |
| --- | --- | --- |
| `connect_timeout` | {connect} | From connected stream handoff through SSH handshake, login, subsystem startup and SFTP version and limits negotiation. |
| `idle_timeout` | {idle} | Wait without a complete reply or a complete SSH packet of SFTP output written to the stream. SSH control traffic does not count as progress. Local file I/O and time between calls are free. |
| `shutdown_timeout` | {shutdown} | Flushing output and waiting for the peer after settling outstanding requests in `close`. The session deadline can shorten this wait. On expiry the driver drops the transport. This alone does not fail `close` because every request already has an answer. |
| `last_words_timeout` | {last_words} | Waiting for subsystem exit and stderr after channel EOF during close. The remaining shutdown budget also applies. |",
        connect = time(options.connect_timeout.get()),
        idle = time(options.idle_timeout.get()),
        shutdown = time(options.shutdown_timeout.get()),
        last_words = time(options.last_words_timeout.get()),
    );
    out.push(("sftp", table));

    let table = format!(
        "| Setting | Default | What it limits |
| --- | --- | --- |
| `chunk_size` | {chunk} | Data per read or write request. Accepts up to {max_chunk}. Peer limits and packet space can reduce the effective size. |
| `window` | {window} | Requests in flight per transfer. Accepts up to {max_window}. |
| `max_entries` | {entries} | Entries in one directory listing. |
| `max_listing_bytes` | {listing} | Entry structures, filenames and extended attributes in one listing, excluding spare capacity and allocator overhead. |",
        chunk = bytes(options.chunk_size.get()),
        max_chunk = bytes(ChunkSize::MAX),
        window = count(options.window.get()),
        max_window = count(TransferWindow::MAX),
        entries = count(options.max_entries.get()),
        listing = bytes(options.max_listing_bytes.get()),
    );
    out.push(("sftp-transfer", table));

    let table = format!(
        "| SFTP limit | Value | What it counts |
| --- | --- | --- |
| `session::MAX_OUTSTANDING` | {requests} | Request slots, including uncollected replies. Cleanup has a separate reserve. |
| `session::REPLY_BYTES` | {replies} | Checked replies waiting for collection. |
| `session::MAX_OPEN_FILES` | {files} | High-level file handles awaiting release. |
| `proto::MAX_PACKET` | {packet} | Message size excluding the length prefix. |
| `proto::MAX_HANDLE` | {handle} | Handle size. |",
        requests = count(session::MAX_OUTSTANDING),
        replies = bytes(session::REPLY_BYTES),
        files = count(session::MAX_OPEN_FILES),
        packet = bytes(proto::MAX_PACKET),
        handle = bytes(proto::MAX_HANDLE),
    );
    out.push(("sftp-limits", table));

    let table = format!(
        "| SSH limit | Value | When it applies |
| --- | --- | --- |
| `HANDSHAKE` | {handshake} | Initial identification and key exchange through host verification. |
| `LOGIN` | {login} | From starting login until the SFTP channel is ready, including time in the signer. |
| `SIGNER_RETRY` | {retry} | The blocking driver polls a pending signer again after this interval. |
| `KEY_AGE` | {age} | Key renewal becomes due. After a long idle period the next turn starts renewal. |
| `REKEY_BYTES` | {volume} | Wire bytes under one key in either direction that trigger renewal. Packet counters or a peer request may trigger it sooner. |
| `REKEY` | {rekey} | Time to complete a renewal once it starts. |",
        handshake = time(limits::HANDSHAKE),
        login = time(limits::LOGIN),
        retry = time(limits::SIGNER_RETRY),
        age = time(limits::KEY_AGE),
        volume = bytes(limits::REKEY_BYTES),
        rekey = time(limits::REKEY),
    );
    out.push(("ssh", table));

    let table = format!(
        "| SSH limit | Value | What it counts |
| --- | --- | --- |
| `ATTEMPTS` | {attempts} | Credentials in one login plan. |
| `PACKET` | {packet} | SSH packet length including padding, excluding the length field and authentication tag. |
| `WINDOW` | {window} | Initial receive window in bytes, shared by channel data and stderr. |
| `CHANNEL_DATA` | {data} | Channel data in one SSH message. |
| `STDERR_TAIL` | {stderr} | Most recent stderr retained for diagnostics. |",
        attempts = count(limits::ATTEMPTS),
        packet = bytes(limits::PACKET),
        window = bytes(limits::WINDOW),
        data = bytes(limits::CHANNEL_DATA),
        stderr = bytes(limits::STDERR_TAIL),
    );
    out.push(("ssh-limits", table));
}
