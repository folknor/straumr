//! `hpack-decode`: one field block decoded over and over, without a connection.

use crate::common::{Args, Markers, Outcome, Phases, Report};
use crate::hpack::{integer, string};
use std::hint::black_box;
use straumr_http_core::h2::hpack::{Decoder, HeaderList};

/// The dynamic table that a peer may use unless it is told otherwise.
const TABLE: usize = 4096;
/// More than the largest block here decodes to.
const BUDGET: usize = 1 << 20;
/// What the values are made of. Their codes are of 5 to 7 bits.
const ASCII: &[u8; 40] = b"abcdefghijklmnopqrstuvwxyz0123456789-/=.";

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
        let (kind, bits) = if index == "yes" { (0x40, 6) } else { (0, 4) };
        match names.as_str() {
            "spelled" => {
                block.push(kind);
                string(&mut block, name, coded);
            }
            // `content-type`, or the newest entry of the dynamic table.
            at => {
                let at = if at == "static" { 31 } else { 62 };
                integer(&mut block, kind, bits, at);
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
    let section = list.complete().ok_or("the field list exceeds the budget")?;
    if section.len() != count
        || section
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
