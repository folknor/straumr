use super::*;
/// This says nothing about bytes after the first gap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EarliestGap {
    pub start: ByteOffset,
}

/// Graph can report multiple gaps. Resume at the earliest one.
pub fn next_expected(json: &serde_json::Value, total: CompleteLength) -> Result<EarliestGap> {
    let gaps = json["nextExpectedRanges"].as_array();
    let start = |gap: &serde_json::Value| {
        let (a, b) = gap.as_str()?.split_once('-')?;
        let start = decimal(a)?;
        let ends = b.is_empty() || (start..total.0).contains(&decimal(b)?);
        (start < total.0 && ends).then_some(start)
    };
    gaps.and_then(|gaps| {
        gaps.iter().try_fold(None, |next: Option<u64>, gap| {
            let start = start(gap)?;
            Some(Some(next.map_or(start, |next| next.min(start))))
        })
    })
    .flatten()
    .map(|start| EarliestGap {
        start: ByteOffset(start),
    })
    .ok_or_else(|| failed(ResumeError::Offset))
}
