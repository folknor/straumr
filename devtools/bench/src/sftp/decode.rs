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
//! What a message costs depends on where the feed boundaries fall. A body that
//! lies within one feed is decoded where it is; one that a boundary cuts is
//! first joined in the decoder's own buffer, which copies it once more.
//! `--offset aligned` ends packets on feed boundaries, so only a packet longer
//! than a feed is joined; `--offset straddle` keeps every boundary inside a
//! packet (bar one per cycle, where the cycle ends). Aligning changes packet
//! sizes to fit the feeds, so the pair compares two layouts and does not isolate the
//! copy. The instrument works out from the layout how many bodies of each kind
//! the run has and how long they are (`planned_*`); it does not see which way
//! the decoder took.

use std::time::Duration;

use straumr_sftp::proto::{Decoder, MAX_PACKET, Message, Reply, kinds};

use crate::common::{Args, Failure, Markers, Outcome, Phases, Report};

/// The length prefix.
const PREFIX: usize = 4;
/// Length prefix, kind, request id and the data's own length.
const HEADER: usize = 13;
/// The largest packet with its length prefix.
const MAX_TOTAL: usize = MAX_PACKET + PREFIX;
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

    phases.open_window();
    let mut messages = 0u64;
    let mut payload = 0u64;
    for _ in 0..cycles {
        for mut slice in stream.chunks(feed) {
            while let Some(message) = decoder
                .next_message(&mut slice)
                .map_err(|e| e.to_string())?
            {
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
    report.put("planned_bodies_in_place", plan.in_place * cycles);
    report.put("planned_bytes_in_place", plan.bytes_in_place * cycles);
    report.put("planned_bodies_joined", plan.joined * cycles);
    report.put("planned_bytes_joined", plan.bytes_joined * cycles);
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
        "mix" => vec![
            64,
            1024,
            32 * 1024,
            MAX_PAYLOAD,
            4096,
            128 * 1024,
            300,
            64 * 1024,
        ],
        _ => {
            let size: usize = name.parse().map_err(|_| {
                format!("--packet {name:?}: expected small, chunk, large, max, mix or a size")
            })?;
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
                total = if total < MAX_TOTAL {
                    total + 1
                } else {
                    total - 1
                };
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
        stream.extend_from_slice(
            &u32::try_from(payload)
                .map_err(|e| e.to_string())?
                .to_be_bytes(),
        );
        stream.extend((0..payload).map(|i| i.wrapping_mul(31).wrapping_add(id).to_le_bytes()[0]));
    }
    Ok(stream)
}

/// How the bodies of one cycle meet the feeds. The four bytes of length before
/// each are not counted.
#[derive(Default)]
struct Plan {
    /// Bodies that lie within one feed.
    in_place: u64,
    bytes_in_place: u64,
    /// Bodies cut by at least one feed boundary.
    joined: u64,
    bytes_joined: u64,
}

fn plan(totals: &[usize], feed: usize) -> Plan {
    let mut plan = Plan::default();
    let mut start = 0;
    for total in totals {
        let (body, end) = (start + PREFIX, start + total);
        let length = (end - body) as u64;
        if body / feed == (end - 1) / feed {
            plan.in_place += 1;
            plan.bytes_in_place += length;
        } else {
            plan.joined += 1;
            plan.bytes_joined += length;
        }
        start = end;
    }
    plan
}

/// GiB a second over the window.
pub(super) fn gib_per_s(bytes: u64, window: Duration) -> f64 {
    bytes as f64 / f64::from(1u32 << 30) / window.as_secs_f64().max(1e-9)
}
