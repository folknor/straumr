//! The one stream of a brotli body. The decoder is called directly: a layer over it would make an
//! I/O error of whatever it says, without the reason.
use super::*;
use brotli_decompressor::{
    BrotliDecoderErrorCode as Code, BrotliDecompressStream, BrotliResult, BrotliState,
    StandardAlloc,
};

pub(super) struct Brotli {
    /// It takes windows of RFC 7932 alone. One of the larger ones that RFC 9841 has could ask for
    /// a gigabyte in a few bytes, and is not in the content coding `br`.
    state: Box<BrotliState<StandardAlloc, StandardAlloc, StandardAlloc>>,
    step: Step,
}
enum Step {
    Feeding,
    /// The last call filled the output, so there can be more without any more input. The decoder
    /// can ask for input all the same.
    Draining,
    /// The stream is whole. Neither anything behind it nor a body that is cut short may pass.
    CheckingEnd,
    /// What went wrong behind bytes that had to be handed over first.
    Failed(Fault),
    Ended,
}

impl Brotli {
    pub(super) fn new() -> Self {
        Self {
            state: Box::new(BrotliState::new_strict(
                StandardAlloc::default(),
                StandardAlloc::default(),
                StandardAlloc::default(),
            )),
            step: Step::Feeding,
        }
    }
}

impl Decoder for Brotli {
    fn poll_decode(
        &mut self,
        input: &mut Input,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<std::result::Result<usize, Fault>> {
        loop {
            let bytes = match &self.step {
                Step::Feeding => ready!(input.poll_fill(cx))?,
                Step::Draining => &[],
                Step::CheckingEnd => {
                    if !ready!(input.poll_fill(cx))?.is_empty() {
                        return Poll::Ready(Err(
                            DecodeError::TrailingData(ContentCoding::Br).into()
                        ));
                    }
                    self.step = Step::Ended;
                    return Poll::Ready(Ok(0));
                }
                Step::Failed(_) => {
                    if let Step::Failed(fault) = std::mem::replace(&mut self.step, Step::Ended) {
                        return Poll::Ready(Err(fault));
                    }
                    continue;
                }
                Step::Ended => return Poll::Ready(Ok(0)),
            };
            let feeding = matches!(self.step, Step::Feeding);
            let ended = feeding && bytes.is_empty();
            let (mut read, mut written) = (0, 0);
            let result = BrotliDecompressStream(
                &mut bytes.len(),
                &mut read,
                bytes,
                &mut out.len(),
                &mut written,
                out,
                &mut 0,
                &mut self.state,
            );
            input.consume(read);
            self.step = match result {
                BrotliResult::ResultSuccess => Step::CheckingEnd,
                BrotliResult::ResultFailure => Step::Failed(fault(self.state.error_code)),
                _ if written == out.len() => Step::Draining,
                BrotliResult::NeedsMoreInput if ended && written == 0 => {
                    Step::Failed(DecodeError::EndsEarly(ContentCoding::Br).into())
                }
                // It has room, and took and gave nothing.
                _ if feeding && read == 0 && written == 0 => {
                    Step::Failed(Error::invariant().into())
                }
                _ => Step::Feeding,
            };
            if written > 0 {
                return Poll::Ready(Ok(written));
            }
        }
    }
}

/// Why the decoder gave up. What cannot come of the bytes is a fault on this side.
fn fault(code: Code) -> Fault {
    use Code::*;
    match code {
        BROTLI_DECODER_ERROR_FORMAT_EXUBERANT_NIBBLE
        | BROTLI_DECODER_ERROR_FORMAT_RESERVED
        | BROTLI_DECODER_ERROR_FORMAT_EXUBERANT_META_NIBBLE
        | BROTLI_DECODER_ERROR_FORMAT_SIMPLE_HUFFMAN_ALPHABET
        | BROTLI_DECODER_ERROR_FORMAT_SIMPLE_HUFFMAN_SAME
        | BROTLI_DECODER_ERROR_FORMAT_CL_SPACE
        | BROTLI_DECODER_ERROR_FORMAT_HUFFMAN_SPACE
        | BROTLI_DECODER_ERROR_FORMAT_CONTEXT_MAP_REPEAT
        | BROTLI_DECODER_ERROR_FORMAT_BLOCK_LENGTH_1
        | BROTLI_DECODER_ERROR_FORMAT_BLOCK_LENGTH_2
        | BROTLI_DECODER_ERROR_FORMAT_TRANSFORM
        | BROTLI_DECODER_ERROR_FORMAT_DICTIONARY
        | BROTLI_DECODER_ERROR_FORMAT_WINDOW_BITS
        | BROTLI_DECODER_ERROR_FORMAT_PADDING_1
        | BROTLI_DECODER_ERROR_FORMAT_PADDING_2
        | BROTLI_DECODER_ERROR_FORMAT_DISTANCE
        | BROTLI_DECODER_ERROR_FORMAT_BLOCK_SWITCH => {
            DecodeError::Corrupt(ContentCoding::Br).into()
        }
        BROTLI_DECODER_ERROR_ALLOC_CONTEXT_MODES
        | BROTLI_DECODER_ERROR_ALLOC_TREE_GROUPS
        | BROTLI_DECODER_ERROR_ALLOC_CONTEXT_MAP
        | BROTLI_DECODER_ERROR_ALLOC_RING_BUFFER_1
        | BROTLI_DECODER_ERROR_ALLOC_RING_BUFFER_2
        | BROTLI_DECODER_ERROR_ALLOC_BLOCK_TYPE_TREES => Fault::allocation(),
        // The dictionaries of these two are attached by the caller, and none is here.
        BROTLI_DECODER_ERROR_COMPOUND_DICTIONARY
        | BROTLI_DECODER_ERROR_DICTIONARY_NOT_SET
        | BROTLI_DECODER_ERROR_INVALID_ARGUMENTS
        | BROTLI_DECODER_ERROR_UNREACHABLE
        // And these are no failures.
        | BROTLI_DECODER_NO_ERROR
        | BROTLI_DECODER_SUCCESS
        | BROTLI_DECODER_NEEDS_MORE_INPUT
        | BROTLI_DECODER_NEEDS_MORE_OUTPUT => Error::invariant().into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_broken_format_is_the_fault_of_the_body() {
        let local = |code| match fault(code) {
            Fault::Failed(error) => Some(error.kind()),
            Fault::Rejected(_) => None,
        };
        assert_eq!(local(Code::BROTLI_DECODER_ERROR_FORMAT_DISTANCE), None);
        let kind = |kind| Some(ErrorKind::Local(kind));
        assert_eq!(
            local(Code::BROTLI_DECODER_ERROR_ALLOC_RING_BUFFER_1),
            kind(crate::LocalKind::DecoderAllocation)
        );
        assert_eq!(
            local(Code::BROTLI_DECODER_ERROR_UNREACHABLE),
            kind(crate::LocalKind::Invariant)
        );
    }
}
