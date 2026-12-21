//! `sftp-decode --arm decoder`: a fixed stream of DATA replies through
//! `straumr_sftp::proto::Decoder`, fed in slices of `--feed` bytes, every
//! complete message drained after each feed and its buffer recycled, as the
//! session does with what the driver reads.
//!
//! The stream is one cycle of packets, built in setup and fed `--bytes`
//! over (rounded up to whole cycles). A cycle starts and ends on a packet
//! boundary and is a whole number of feeds long, so every feed is one
//! contiguous slice of it and every cycle meets the decoder in the same
//! state.
//!
//! What a feed costs depends on where the packet boundaries fall. On entry
//! `feed` drops the prefix the last drain consumed: with nothing after it
//! that moves no bytes; with a partial packet after it, the partial packet's
//! bytes are moved to the front. A feed after a drain that completed nothing
//! only appends. `--offset aligned` ends packets on feed boundaries, so no
//! feed moves bytes; `--offset straddle` keeps every boundary inside a
//! packet (bar one per cycle, where the cycle ends), so every feed that
//! follows a completed message moves the partial one after it. The
//! instrument works out from the layout how many feeds of each kind the run
//! makes and how many bytes they move (`planned_*`), and the evidence build
//! counts what the decoder did (`decoder_*`).

use std::time::Duration;

use straumr_sftp::proto::{Decoder, MAX_PACKET, Message, Reply, kinds};

use super::{Counters, DECODER_KEYS};
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report};

/// Length prefix, kind, request id and the data's own length.
const HEADER: usize = 13;
/// The largest packet with its length prefix.
const MAX_TOTAL: usize = MAX_PACKET + 4;
/// The largest DATA payload a packet holds.
const MAX_PAYLOAD: usize = MAX_TOTAL - HEADER;
/// About how long one cycle is, so a mix repeats its sizes many times over
/// while the cycle stays small next to the caches it is fed from.
const CYCLE: usize = 16 * 1024 * 1024;

/// Runs the decoder arm.
pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let feed = usize::try_from(args.u64_or("feed", 65_536)?).map_err(|e| e.to_string())?;
    let packet = args.string("packet")?;
    let offset = args.choice("offset", &["aligned", "straddle"])?;
    let bytes = args.u64("bytes")?;
    if !(64..=1024 * 1024).contains(&feed) {
        return Err(format!("--feed {feed}: expected 64 to 1048576 bytes"));
    }
    let payloads = payloads(&packet)?;
    let straddle = offset == "straddle";

    let mut phases = Phases::start(markers);
    let totals = layout(feed, &payloads, straddle)?;
    let stream = build(&totals)?;
    let cycle = stream.len();
    let cycles = bytes.div_ceil(cycle as u64).max(1);
    let plan = plan(&totals, feed);
    let feeds_per_cycle = (cycle / feed) as u64;
    let payload_per_cycle: u64 = totals.iter().map(|t| (t - HEADER) as u64).sum();
    let mut decoder = Decoder::default();
    let counters = Counters::start();

    phases.open_window();
    let mut messages = 0u64;
    let mut payload = 0u64;
    for _ in 0..cycles {
        for slice in stream.chunks(feed) {
            decoder.feed(slice);
            while let Some(message) = decoder.next_message().map_err(|e| e.to_string())? {
                match message {
                    Message::Reply {
                        reply: Reply::Data(data),
                        ..
                    } => {
                        messages += 1;
                        payload += data.len() as u64;
                        decoder.recycle(data);
                    }
                    other => return Err(format!("the decoder returned {other:?}")),
                }
            }
        }
    }
    let window = phases.close_window();
    counters.put(report, DECODER_KEYS);

    let expected = totals.len() as u64 * cycles;
    if messages != expected || payload != payload_per_cycle * cycles {
        return Err(format!(
            "decoded {messages} messages of {payload} bytes, built {expected} of {}",
            payload_per_cycle * cycles
        ));
    }
    let fed = cycle as u64 * cycles;
    report.put("feed", feed);
    report.put("packet", packet);
    report.put("offset", offset);
    report.put("bytes", fed);
    report.put("payload_bytes", payload);
    report.put("messages", messages);
    report.put("feeds", feeds_per_cycle * cycles);
    report.put("cycle_bytes", cycle);
    report.put("cycle_packets", totals.len());
    report.put("cycles", cycles);
    // The first feed of the run meets an empty decoder, where every later
    // cycle's first feed follows the cycle before it.
    report.put("planned_appends", plan.appends * cycles + 1);
    report.put("planned_zero_survivor_drains", plan.zero * cycles - 1);
    report.put("planned_compactions", plan.moving * cycles);
    report.put("planned_surviving_bytes_moved", plan.moved * cycles);
    report.put("gib_per_s", format!("{:.3}", gib_per_s(fed, window)));
    phases.finish(report);
    Ok(())
}

/// The DATA payload sizes a packet mix cycles through.
fn payloads(name: &str) -> Result<Vec<usize>, Failure> {
    let sizes = match name {
        "small" => vec![1024],
        // The driver's default read.
        "chunk" => vec![32 * 1024],
        "large" => vec![128 * 1024],
        "max" => vec![MAX_PAYLOAD],
        "mix" => vec![64, 1024, 32 * 1024, MAX_PAYLOAD, 4096, 128 * 1024, 300, 64 * 1024],
        _ => {
            let size: usize = name
                .parse()
                .map_err(|_| format!("--packet {name:?}: expected small, chunk, large, max, mix or a size"))?;
            if size > MAX_PAYLOAD {
                return Err(format!(
                    "--packet {size}: a DATA payload fits at most {MAX_PAYLOAD} bytes"
                ));
            }
            vec![size]
        }
    };
    Ok(sizes)
}

/// The packets of one cycle, each as its length with the prefix: a whole
/// number of feeds, starting and ending on a packet boundary.
fn layout(feed: usize, payloads: &[usize], straddle: bool) -> Result<Vec<usize>, Failure> {
    let target = CYCLE.div_ceil(feed).max(4) * feed;
    let mut totals = Vec::new();
    let mut pos = 0;
    let mut sizes = payloads.iter().cycle();
    while pos < target {
        let natural = HEADER + sizes.next().ok_or("no packet sizes")?;
        let boundary = (pos / feed + 1) * feed;
        if straddle {
            let mut total = natural;
            if (pos + total).is_multiple_of(feed) {
                total = if total < MAX_TOTAL { total + 1 } else { total - 1 };
            }
            totals.push(total);
            pos += total;
        } else if pos + natural <= boundary {
            totals.push(natural);
            pos += natural;
        } else {
            // A packet that would cross a boundary ends on one instead: the
            // next for one shorter than a feed, the nearest for a longer.
            let gap = boundary - pos;
            let candidate = if natural >= feed {
                ((pos + natural + feed / 2) / feed * feed).max(boundary) - pos
            } else {
                gap
            };
            if (HEADER..=MAX_TOTAL).contains(&candidate) {
                totals.push(candidate);
                pos += candidate;
            } else {
                fill(&mut totals, &mut pos, boundary)?;
            }
        }
    }
    let end = pos.div_ceil(feed) * feed;
    fill(&mut totals, &mut pos, end)?;
    Ok(totals)
}

/// Adds packets until `pos` reaches `end`, which a packet already ends
/// before. A gap too short for a packet goes to the one before it.
fn fill(totals: &mut Vec<usize>, pos: &mut usize, end: usize) -> Outcome {
    while *pos < end {
        let gap = end - *pos;
        if gap < HEADER {
            let last = totals.last_mut().ok_or("a gap before any packet")?;
            if *last + gap <= MAX_TOTAL {
                *last += gap;
                *pos += gap;
            } else {
                let cut = HEADER - gap;
                *last -= cut;
                totals.push(HEADER);
                *pos += gap;
            }
            continue;
        }
        let mut total = gap.min(MAX_TOTAL);
        if (1..HEADER).contains(&(gap - total)) {
            total = gap - HEADER;
        }
        totals.push(total);
        *pos += total;
    }
    Ok(())
}

/// The bytes of one cycle: DATA replies with ids counting up from zero.
fn build(totals: &[usize]) -> Result<Vec<u8>, Failure> {
    let mut stream = Vec::with_capacity(totals.iter().sum());
    for (id, &total) in totals.iter().enumerate() {
        let length = u32::try_from(total - 4).map_err(|e| e.to_string())?;
        let payload = total - HEADER;
        stream.extend_from_slice(&length.to_be_bytes());
        stream.push(kinds::DATA);
        stream.extend_from_slice(&u32::try_from(id).map_err(|e| e.to_string())?.to_be_bytes());
        stream.extend_from_slice(&u32::try_from(payload).map_err(|e| e.to_string())?.to_be_bytes());
        stream.extend((0..payload).map(|i| i.wrapping_mul(31).wrapping_add(id).to_le_bytes()[0]));
    }
    Ok(stream)
}

/// What the feeds of one cycle do on entry, the cycle preceded by another.
#[derive(Default)]
struct Plan {
    /// The last drain completed nothing: the feed only appends.
    appends: u64,
    /// It completed messages and left nothing: a drain that moves nothing.
    zero: u64,
    /// It completed messages and left a partial one, whose bytes move.
    moving: u64,
    /// The bytes those feeds move.
    moved: u64,
}

fn plan(totals: &[usize], feed: usize) -> Plan {
    let mut plan = Plan::default();
    let cycle: usize = totals.iter().sum();
    // Where each packet ends; the cycle before ends on a packet at zero.
    let mut ends = Vec::with_capacity(totals.len() + 1);
    ends.push(0);
    let mut pos = 0;
    for total in totals {
        pos += total;
        ends.push(pos);
    }
    let mut next = 0;
    // The feed entering at `entry` sees what the drain after the bytes up to
    // `entry` completed: the packets ending after the last entry, up to it.
    for k in 0..cycle / feed {
        let entry = k * feed;
        let mut last = None;
        while next < ends.len() && ends[next] <= entry {
            last = Some(ends[next]);
            next += 1;
        }
        match last {
            None => plan.appends += 1,
            Some(end) if end == entry => plan.zero += 1,
            Some(end) => {
                plan.moving += 1;
                plan.moved += (entry - end) as u64;
            }
        }
    }
    plan
}

/// GiB a second over the window.
pub(super) fn gib_per_s(bytes: u64, window: Duration) -> f64 {
    bytes as f64 / f64::from(1u32 << 30) / window.as_secs_f64().max(1e-9)
}
