use super::*;

impl Conversation<'_> {
    /// What holds at each moment.
    pub(super) fn judge(&mut self) {
        if !self.subject.is_handshake_complete() {
            assert!(!self.completed, "a complete handshake is undone");
            assert!(self.subject.recv().is_empty(), "data too early");
            assert!(exported(&self.subject).is_none(), "an exporter too early");
            assert!(self.subject.peer_certificates().is_none());
        } else if !self.completed {
            self.completed = true;
            self.is_complete();
            self.agreed = server::agreed(&self.talk);
        }
    }

    /// Behind `error` nothing goes on.
    pub(super) fn is_over(&mut self, error: &Error) {
        let subject = &mut self.subject;
        let state = Err(Error::InappropriateState);
        assert_eq!(
            subject.feed(&[HANDSHAKE.0, 3, 3]),
            state,
            "behind {error:?}"
        );
        assert_eq!(subject.drive().err(), state.clone().err());
        assert_eq!(subject.send(b"x"), state.map(drop));
        assert!(exported(subject).is_none());
        assert!(subject.signature_request().is_none());
        assert!(subject.pop().is_empty());
    }

    /// The peer's messages through its first Finished. Those that mean nothing are left out.
    fn handshake(&self) -> Vec<&Heard> {
        let tls13 = self.talk.is_tls13();
        let end = self
            .sender
            .heard
            .iter()
            .position(|heard| heard.is(kind::FINISHED))
            .map_or(self.sender.heard.len(), |at| at + 1);
        let counts = |heard: &&Heard| {
            if tls13 {
                heard.raw.is_some()
            } else {
                !(self.engine.role == Endpoint::Client && heard.is(kind::HELLO_REQUEST))
            }
        };
        self.sender.heard[..end].iter().filter(counts).collect()
    }

    /// The handshake may be complete now.
    fn is_complete(&self) {
        let messages = self.handshake();
        let mut rest = &messages[..];
        let tls13 = self.talk.is_tls13();
        let mut next = |kind: Option<wire::MessageKind>, level: Level| {
            let (first, behind) = rest.split_first().expect("complete too early");
            assert_eq!(first.kind(), kind, "another message was due");
            assert_eq!(first.levels, [level; 2], "{kind:?} under another key");
            rest = behind;
            *first
        };
        let retried = self.retried();
        if self.engine.role == Endpoint::Client {
            // The rest of what a server says before its Finished is looked at in there.
            self.server_is_known();
            if retried {
                next(Some(kind::SERVER_HELLO), Level::Plain);
            }
        }
        let own = Level::Handshake;
        let mut shown = false;
        let Parties { client, server, .. } = self.parties();
        let mut shown_by = self.parties().of(self.peer());
        match (self.engine.role == Endpoint::Client, tls13) {
            (true, true) => {
                next(Some(kind::SERVER_HELLO), Level::Plain);
                next(Some(kind::ENCRYPTED_EXTENSIONS), own);
                if messages
                    .iter()
                    .any(|heard| heard.is(kind::CERTIFICATE_REQUEST))
                {
                    next(Some(kind::CERTIFICATE_REQUEST), own);
                }
                next(Some(kind::CERTIFICATE), own);
                next(Some(kind::CERTIFICATE_VERIFY), own);
            }
            (true, false) => {
                next(Some(kind::SERVER_HELLO), Level::Plain);
                next(Some(kind::CERTIFICATE), Level::Plain);
                if messages
                    .iter()
                    .any(|heard| heard.is(kind::CERTIFICATE_STATUS))
                {
                    next(Some(kind::CERTIFICATE_STATUS), Level::Plain);
                }
                next(Some(kind::SERVER_KEY_EXCHANGE), Level::Plain);
                if messages
                    .iter()
                    .any(|heard| heard.is(kind::CERTIFICATE_REQUEST))
                {
                    next(Some(kind::CERTIFICATE_REQUEST), Level::Plain);
                }
                next(Some(kind::SERVER_HELLO_DONE), Level::Plain);
                next(None, Level::Plain);
            }
            (false, _) => {
                next(Some(kind::CLIENT_HELLO), Level::Plain);
                if retried {
                    next(Some(kind::CLIENT_HELLO), Level::Plain);
                }
                let level = if tls13 { own } else { Level::Plain };
                if let Some(required) = self.setup.client_auth {
                    let certificate = next(Some(kind::CERTIFICATE), level);
                    let chain = wire::certificates(certificate.raw(), self.talk.version()).unwrap();
                    shown = !chain.is_empty();
                    assert!(shown || !required, "nobody was shown");
                    if shown {
                        shown_by = if chain[0] == client.certificate {
                            client
                        } else {
                            // It is for a client as well.
                            assert!(chain[0] == server.certificate, "somebody else");
                            server
                        };
                    }
                }
                if !tls13 {
                    next(Some(kind::CLIENT_KEY_EXCHANGE), Level::Plain);
                }
                if shown {
                    let verify = next(Some(kind::CERTIFICATE_VERIFY), level);
                    self.is_signed_by(verify, shown_by);
                }
                if !tls13 {
                    next(None, Level::Plain);
                }
            }
        }
        let finished = next(Some(kind::FINISHED), own);
        assert!(rest.is_empty());
        let (_, hashed) = self.talk.transcript(finished.behind).unwrap();
        let expected = self.talk.finished(self.peer(), &hashed);
        assert_eq!(Some(&finished.raw()[4..]), expected.as_deref(), "Finished");

        self.hellos_agree();
        self.staple_is_right();
        self.report_is_right((shown || self.engine.role == Endpoint::Client).then_some(shown_by));
    }

    pub(super) fn retried(&self) -> bool {
        self.talk.said.iter().any(|(client, raw)| {
            *client == Endpoint::Server && Hello::read(raw).is_some_and(|hello| hello.is_retry())
        })
    }

    /// A server has shown its certificate and signed for this conversation, before the message
    /// that a client answers. What is behind that in one record comes too late to matter.
    pub(super) fn server_is_known(&self) {
        let tls13 = self.talk.is_tls13();
        let last = if tls13 {
            kind::FINISHED
        } else {
            kind::SERVER_HELLO_DONE
        };
        let end = self.sender.heard.iter().position(|heard| heard.is(last));
        let flight = &self.sender.heard[..end.expect("an answer before it is due")];
        let find = |kind| {
            let mut found = flight.iter().filter(|heard| heard.is(kind));
            let one = found.next().expect("the server has not said who it is");
            assert!(found.next().is_none(), "the server says it twice");
            one
        };
        let server = &self.parties().server;
        let certificate = find(kind::CERTIFICATE);
        let chain = wire::certificates(certificate.raw(), self.talk.version()).unwrap();
        assert!(chain[0] == server.certificate, "another server");
        if tls13 {
            let verify = find(kind::CERTIFICATE_VERIFY);
            assert_eq!(verify.behind, certificate.behind + 1);
            self.is_signed_by(verify, server);
        } else {
            let exchange = find(kind::SERVER_KEY_EXCHANGE);
            let (parameters, signature) = wire::key_exchange_parts(&exchange.raw()[4..]).unwrap();
            let content = self.talk.key_exchange_content(parameters);
            assert!(
                wire::is_signed(
                    signature,
                    &server.key,
                    Some(ProtocolVersion::TLSv1_2),
                    &content
                ),
                "no signature"
            );
        }
    }

    /// `verify` is a CertificateVerify by the key of `party`.
    fn is_signed_by(&self, verify: &Heard, party: &Party) {
        let (bytes, hashed) = self.talk.transcript(verify.behind).unwrap();
        let tls13 = self.talk.is_tls13();
        let content = if tls13 {
            wire::verify_content(self.peer(), &hashed)
        } else {
            bytes
        };
        let signature = &verify.raw()[4..];
        assert!(
            wire::is_signed(signature, &party.key, self.talk.version(), &content),
            "no signature"
        );
    }

    /// The server chose from what the client offered, and the subject says so.
    fn hellos_agree(&self) {
        let said = &self.talk.said;
        let is = |kind| move |(_, raw): &&(Endpoint, Vec<u8>)| wire::MessageKind(raw[0]) == kind;
        let (_, client) = said.iter().rfind(is(kind::CLIENT_HELLO)).unwrap();
        let (_, server) = said.iter().rfind(is(kind::SERVER_HELLO)).unwrap();
        let client = Hello::read(client).unwrap();
        let server = Hello::read(server).unwrap();
        assert!(client.suites.contains(&server.suites[0]), "the suite");
        let info = self.subject.handshake_info().unwrap();
        assert_eq!(info.cipher_suite().codepoint(), server.suites[0]);
        assert_eq!(info.retried(), self.retried());

        let offers13 = client.extension(wire::SUPPORTED_VERSIONS);
        let offers13 = offers13.is_some_and(|list| {
            let (versions, _) = list.get(1..).unwrap_or_default().as_chunks::<2>();
            versions.contains(&[3, 4])
        });
        let chosen = server.extension(wire::SUPPORTED_VERSIONS);
        if self.talk.is_tls13() {
            assert_eq!(info.version(), ProtocolVersion::TLSv1_3);
            assert!(offers13);
            assert_eq!(chosen, Some(&[3, 4][..]));
            assert_eq!(server.session, client.session);
            return;
        }
        assert_eq!(info.version(), ProtocolVersion::TLSv1_2);
        assert_eq!(chosen, None);
        assert!(!self.retried());
        let bound = |hello: &Hello<'_>| hello.extension(wire::EXTENDED_MASTER_SECRET).is_some();
        assert!(bound(&client) && bound(&server), "an unbound master secret");
        let lowered = matches!(&server.random[24..], b"DOWNGRD\0" | b"DOWNGRD\x01");
        assert!(!(offers13 && lowered), "somebody lowered the version");
    }

    /// A server staples only what it was asked for, and a client reports what it was given.
    fn staple_is_right(&self) {
        let tls13 = self.talk.is_tls13();
        let carried = self.staple();
        if self.engine.role == Endpoint::Client {
            assert_eq!(
                self.subject.peer_ocsp_response(straumr_pki::OcspIndex(0)),
                carried,
                "the staple"
            );
            let revoked = Staple::Revoked.der();
            assert!(carried != Some(&revoked[..]), "a revoked certificate");
            return;
        }
        let mut said = self.talk.said.iter().rev();
        let hello = said.find(|(client, raw)| {
            *client == Endpoint::Client && wire::MessageKind(raw[0]) == kind::CLIENT_HELLO
        });
        let asked = wire::extension_of(&hello.unwrap().1, wire::STATUS_REQUEST);
        match asked {
            None => assert_eq!(carried, None, "nobody asked"),
            Some([1, 0, 0, 0, 0]) => {
                let own = self.setup.staple.map(Staple::der);
                assert_eq!(carried, own.as_deref(), "the staple, TLS 1.3: {tls13}");
            }
            // It names another kind of status, or responders.
            Some(_) => {}
        }
    }

    /// What the server has stapled.
    pub(super) fn staple(&self) -> Option<&[u8]> {
        let said = self
            .talk
            .said
            .iter()
            .filter(|(client, _)| *client == Endpoint::Server);
        said.into_iter()
            .find_map(|(_, raw)| wire::staple(raw, self.talk.version()))
    }

    /// The scheme that the peer says it has signed by, which the subject has to have offered if it is
    /// a client.
    fn scheme(&self) -> u16 {
        const SIGNATURE_ALGORITHMS: wire::Extension = wire::Extension(13);
        let by = |kind| {
            let found = self.sender.heard.iter().find(|heard| heard.is(kind));
            &found.expect("a signature").raw()[4..]
        };
        let signature = if self.engine.role == Endpoint::Client && !self.talk.is_tls13() {
            wire::key_exchange_parts(by(kind::SERVER_KEY_EXCHANGE))
                .unwrap()
                .1
        } else {
            by(kind::CERTIFICATE_VERIFY)
        };
        let scheme = *signature.first_chunk().unwrap();
        if self.engine.role == Endpoint::Client {
            let mut said = self.talk.said.iter();
            let (_, hello) = said
                .find(|(client, _)| *client == Endpoint::Client)
                .unwrap();
            let offered = wire::extension_of(hello, SIGNATURE_ALGORITHMS).unwrap();
            let (offered, _) = offered[2..].as_chunks::<2>();
            assert!(offered.contains(&scheme), "a scheme that nobody offered");
        }
        u16::from_be_bytes(scheme)
    }

    fn report_is_right(&self, shown: Option<&Party>) {
        let leaf = self.subject.peer_certificates().map(CertChain::leaf);
        let expected = shown.map(|party| &party.certificate[..]);
        assert!(leaf == expected, "another certificate is reported");
        let info = self.subject.handshake_info().unwrap();
        let reported = info.peer_signature_scheme();
        let reported = reported.map(straumr_tls::signature_registry::SignatureScheme::codepoint);
        assert_eq!(reported, shown.map(|_| self.scheme()));

        let last = |kind| {
            let mut said = self.talk.said.iter().rev();
            let found = said.find(|(client, raw)| {
                *client == Endpoint::Server && wire::MessageKind(raw[0]) == kind
            });
            &found.unwrap().1[..]
        };
        let hello = last(kind::SERVER_HELLO);
        let (chosen_in, group) = if self.talk.is_tls13() {
            let share = wire::extension_of(hello, wire::KEY_SHARE).unwrap();
            (last(kind::ENCRYPTED_EXTENSIONS), &share[..2])
        } else {
            // Behind the type for a named curve.
            (hello, &last(kind::SERVER_KEY_EXCHANGE)[5..7])
        };
        assert_eq!(info.group().codepoint().to_be_bytes(), group, "the group");
        // A list of one name, each with its length.
        let chosen = wire::extension_of(chosen_in, wire::ALPN).map(|list| &list[3..]);
        assert_eq!(self.subject.alpn_selected(), chosen, "the protocol");
    }
}
