use crate::{ClientHandshake, HeadReadError, HeadReader, OpeningResponse, ResponseRejected, head};

impl HeadReader<ResponseRejected> {
    /// Reads a server's response head from `bytes` (the same buffer as on
    /// the previous call, grown at the end) and verifies it against
    /// `handshake`: `Ok(None)` until the head is complete, then what was
    /// verified and the total length including informational responses.
    ///
    /// # Errors
    ///
    /// As [`ClientHandshake::verify_head`];
    /// [`HeadReadError::BufferShrank`] when `bytes` is shorter than what
    /// was already scanned.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ClientHandshake, HeadReader};
    ///
    /// let client = ClientHandshake::with_nonce(*b"the sample nonce");
    /// let response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
    ///     Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    /// let mut reader = HeadReader::new();
    /// assert_eq!(reader.client(&client, &response[..20])?, None);
    /// let (answer, len) = reader.client(&client, response)?.expect("complete");
    /// let straumr_ws::OpeningResponse::Opened { protocol } = answer else { panic!("refused") };
    /// assert_eq!((protocol, len), (None, response.len()));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn client<'c>(
        &mut self,
        handshake: &'c ClientHandshake,
        bytes: &[u8],
    ) -> Result<Option<(OpeningResponse<'c>, usize)>, HeadReadError<ResponseRejected>> {
        self.read(bytes.len(), |reader| reader.read_client(handshake, bytes))
    }

    pub(crate) fn read_client<'c>(
        &mut self,
        handshake: &'c ClientHandshake,
        bytes: &[u8],
    ) -> Result<Option<(OpeningResponse<'c>, usize)>, ResponseRejected> {
        loop {
            // The public reader checks length before scanning. Drivers
            // own the buffer and only append between calls.
            let remaining = &bytes[self.interim..];
            let budget = head::MAX_HEAD - self.interim;
            let Some(head) = head::split_with_limit(&mut self.scan, remaining, budget)? else {
                return Ok(None);
            };
            let status = head::status_line(head.first).ok_or(ResponseRejected::MalformedHead)?;
            if let Some(answer) = handshake.verify(status, head.fields())? {
                return Ok(Some((answer, self.interim + head.len)));
            }
            self.interim += head.len;
            self.scan = head::Scan::default();
        }
    }
}
