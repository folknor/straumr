//! `hpack-decode`: one field block decoded over and over, without a connection.

use crate::common::{Args, Markers, Outcome, Phases, Report};
use std::hint::black_box;
use straumr_http_core::h2::hpack::{Decoder, HeaderList, huffman};

/// The dynamic table that a peer may use unless it is told otherwise.
const TABLE: usize = 4096;
/// More than the largest block here decodes to.
const BUDGET: usize = 1 << 20;
/// What the values are made of. Their codes are of 5 to 7 bits.
const ASCII: &[u8; 40] = b"abcdefghijklmnopqrstuvwxyz0123456789-/=.";

/// A string literal (RFC 7541 section 5.2).
fn string(out: &mut Vec<u8>, text: &[u8], coded: bool) {
    let mut len = if coded {
        huffman::encoded_len(text)
    } else {
        text.len()
    };
    let kind = if coded { 0x80 } else { 0 };
    let byte = |n: usize| u8::try_from(n).unwrap_or(u8::MAX);
    if len < 127 {
        out.push(kind | byte(len));
    } else {
        out.push(kind | 127);
        len -= 127;
        while len >= 128 {
            out.push(byte(len % 128) | 0x80);
            len /= 128;
        }
        out.push(byte(len));
    }
    if coded {
        huffman::encode(text, out);
    } else {
        out.extend_from_slice(text);
    }
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let names = args.choice("names", &["spelled", "static", "dynamic"])?;
    let huffman = args.choice("huffman", &["yes", "no"])?;
    let index = args.choice("index", &["yes", "no"])?;
    let text = args.choice("text", &["ascii", "high"])?;
    let (fields, len) = (args.u64("fields")?, args.u64("value-bytes")?);
    let blocks = args.u64("blocks")?;
    args.finish()?;
    if !(1..=100).contains(&fields) || !(1..=100).contains(&len) || blocks == 0 {
        return Err(args.reject("--fields and --value-bytes go from 1 to 100, --blocks from 1"));
    }
    let (count, coded) = (
        usize::try_from(fields).map_err(|e| e.to_string())?,
        huffman == "yes",
    );

    let mut phases = Phases::start(markers);
    // The name of the newest entry whenever a field of the block refers to it.
    let name = b"x-bench-field";
    let mut seed = vec![0x40];
    string(&mut seed, name, false);
    string(&mut seed, b"seed", false);
    let mut block = Vec::new();
    let mut values = Vec::new();
    for field in 0..fields {
        let (kind, most) = if index == "yes" { (0x40, 63) } else { (0, 15) };
        match names.as_str() {
            "spelled" => {
                block.push(kind);
                string(&mut block, name, coded);
            }
            // `content-type`, or the newest entry of the dynamic table.
            at => {
                let at = if at == "static" { 31 } else { 62u8 };
                if at < most {
                    block.push(kind | at);
                } else {
                    block.extend_from_slice(&[kind | most, at - most]);
                }
            }
        }
        let value: Vec<u8> = (0..len)
            .map(|at| {
                let at = u8::try_from((at * 7 + field) % 40).unwrap_or(0);
                if text == "high" {
                    0x80 + at
                } else {
                    ASCII[usize::from(at)]
                }
            })
            .collect();
        string(&mut block, &value, coded);
        values.push(value);
    }

    let mut decoder = Decoder::new(
        straumr_http_core::h2::hpack::TableSize::new(TABLE).expect("valid HPACK table size"),
    );
    let mut list = HeaderList::new(BUDGET);
    for block in [&seed, &block] {
        decoder
            .decode(block, &mut list)
            .map_err(|e| e.to_string())?;
    }
    let expected = if names == "static" {
        &b"content-type"[..]
    } else {
        name
    };
    if list.len() != count
        || list
            .iter()
            .zip(&values)
            .any(|(field, value)| field.name != expected || field.value != value)
    {
        return Err("the block does not decode to its fields".to_owned());
    }

    phases.open_window();
    for _ in 0..blocks {
        let decoded = decoder.decode(black_box(&block), &mut list);
        decoded.map_err(|e| e.to_string())?;
        let found = black_box(&list).len();
        if found != count {
            return Err(format!("{found} fields, not {count}"));
        }
    }
    let window = phases.close_window();

    report.put("names", names);
    report.put("huffman", huffman);
    report.put("index", index);
    report.put("text", text);
    report.put("fields", fields);
    report.put("value_bytes", len);
    report.put("blocks", blocks);
    report.put("block_bytes", block.len());
    let each = window.as_secs_f64() * 1e9 / blocks as f64 / fields as f64;
    report.put("ns_per_field", format!("{each:.2}"));
    phases.finish(report);
    Ok(())
}
