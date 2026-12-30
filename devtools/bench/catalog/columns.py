"""Wire types for static handles and indexed families of report columns."""
from collections import defaultdict

UNITS = dict(Count='count', Bytes='bytes', Bits='bits', Kib='KiB', Ticks='ticks',
             Seconds='s', Millis='ms', Micros='us', Nanos='ns', Ratio='ratio',
             PerSecond='per_s', PerConnectionSecond='per_connection_s',
             MbPerSecond='MB_per_s', MibPerSecond='MiB_per_s', GibPerSecond='GiB_per_s',
             PerMib='per_MiB', BytesPerConnection='bytes_per_connection',
             KibPerBody='KiB_per_body', Cores='cores')


def wire(fields):
    types = defaultdict(set)

    def add(keys, origin='observed', unit='count'):
        for key in keys.split():
            types[key].add(f'{origin}_{unit}')

    for definition in fields.values():
        key, origin, unit = definition.split()
        add(key, origin.lower(), 'label' if unit == 'Label' else UNITS[unit])
    add('cancelled retired reads writes empty_reads flushes records read_pending handshake_polls signatures '
        'signer_resumes verifier_calls verifier_most_at_once verifier_threads')
    add('history direction local publish target', 'asked', 'label')
    add('interval', 'asked', 'ms')
    add('burst', 'asked')
    add('reads_per_message writes_per_message empty_reads_per_message client_busiest_thread', 'derived', 'ratio')
    add('answered closed survivors refused_503 late_408 held_complete held_heads held_answered held_refused_503 '
        'peer_checked exchanges_due exchanges_done keepalive_pings neglected_connections')
    add('held_sent_kib held_connection_credit_kib held_stream_credit_kib', unit='KiB')
    add('client_cpu_ms drain_ms first_done_ms snapshot_to_release_ms', unit='ms')
    add('mean_us connect_p50_us handshake_p50_us request_p50_us', 'derived', 'us')
    for prefix in ('', 'burst_', 'handshake_', 'latency_', 'round_', 'first_answer_', 'last_answer_'):
        for point in ('p50', 'p90', 'p99', 'p999', 'max'):
            add(f'{prefix}{point}_us', 'derived', 'us')
    for end in ('client', 'server'):
        for key in ('app_writes app_writes_again app_reads app_reads_again app_flushes app_flushes_again '
                    'reads read_pending writes partial_writes write_pending flushes flush_pending records '
                    'both_pending key_updates').split():
            add(f'{end}_{key}')
        add(f'{end}_read_wire_bytes {end}_write_wire_bytes', unit='bytes')
    for phase in ('all', 'before', 'dropped', 'half', 'quiet'):
        add(f'rss_{phase}_kib anon_{phase}_kib', unit='KiB')
    for index in range(1, 6):
        add(f'broadcast_{index}_ms', unit='ms')
    add('dns_a dns_aaaa dns_other dns_names starts_gsettings starts_active starts_methods starts_profile starts_other')
    add('peer_received peer_sent', unit='bytes')
    add('peer_accepted peer_data_in peer_data_out peer_goaways_error peer_late_old peer_late_sent peer_requests '
        'peer_resets peer_responses peer_updates_connection peer_updates_stream')
    return types
